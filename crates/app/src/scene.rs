//! The sea around the pages of the Ocean look: one column of water, the swell under the title bar, light from the
//! surface and the sea floor under short pages. All of it is still. The water is a few gradient rectangles. The rest are
//! small bitmaps, made once per screen scale in tiles that follow the shape along `x`, so a window of any width shows no
//! repeat and resizing it draws nothing again. Nothing here takes the mouse, and the plain looks get none of it.
use crate::{theme::{mix, Sea, Theme}, ui::BAR, OrcaWire, Page, Service};
use gpui::{canvas, div, fill, linear_color_stop, linear_gradient, point, prelude::*, px, size, AnyElement, Background, Bounds, ContentMask, Corners, Hsla, Pixels, RenderImage, Rgba, ScrollHandle, Window};
use image::{Frame, RgbaImage};
use std::{cell::RefCell, collections::HashMap, sync::Arc};

/// Height of the swell, and of the floor. The floor shows only where at least that much is free.
const SWELL: f32 = 12.;
pub const FLOOR: f32 = 170.;
/// Height of the alert's header.
const BAND: f32 = 36.;
/// How far down light reaches where no graph says so.
const LIGHT: f32 = 240.;
/// Width of a tile in device pixels.
const TILE: u32 = 512;
/// Size of the drawing of the light, which is soft enough to be stretched, and its empty margin.
const RAYS: (u32, u32) = (360, 96);
const MARGIN: u32 = 2;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Piece {
    Swell,
    Floor,
    Rays,
}

/// Lengths that share no common measure, so the sum never comes round again.
fn waves(x: f32, parts: &[(f32, f32, f32)]) -> f32 {
    parts.iter().map(|(length, height, phase)| height * (x / length * std::f32::consts::TAU + phase).sin()).sum()
}

/// How far the swell hangs below the bar at `x`.
fn swell(x: f32) -> f32 {
    3.6 + waves(x, &[(200., 1.5, 6.), (311., 1.15, 5.95), (520., 0.75, 0.36)])
}

/// The crest of a ridge, from the top of the floor. The first one is the furthest away.
fn ridge(i: usize, x: f32) -> f32 {
    const PARTS: [[(f32, f32, f32); 5]; 3] = [
        [(907., 13., 1.49), (1_487., 9., 5.6), (433., 9., 3.42), (211., 3.5, 2.32), (2_741., 5., 1.)],
        [(863., 12., 1.48), (1_361., 9., 0.4), (447., 9., 0.65), (223., 3.5, 2.49), (2_377., 5., 2.)],
        [(941., 12., 3.91), (1_559., 8., 3.2), (421., 8., 4.66), (217., 3., 4.99), (2_539., 5., 4.)],
    ];
    // Hills of one width would show as a pattern on a large screen, so they stretch and shrink along the way.
    let x = x + 780.;
    let x = x + waves(x, &[(3_313., 190., i as f32), (1_973., 70., 0.)]);
    [62., 96., 130.][i] + waves(x, &PARTS[i])
}

/// Lays `ink` over a pixel. Colours are not premultiplied, as GPUI wants them.
fn over(p: &mut [f32; 4], ink: Rgba, a: f32) {
    let under = p[3] * (1. - a);
    let all = a + under;
    if a > 0. {
        for (v, c) in p.iter_mut().zip([ink.b, ink.g, ink.r]) {
            *v = (c * a + *v * under) / all;
        }
        p[3] = all;
    }
}

fn bitmap(w: u32, h: u32, mut column: impl FnMut(u32, &mut [[f32; 4]])) -> Arc<RenderImage> {
    let mut image = RgbaImage::new(w, h);
    let mut line = vec![[0f32; 4]; h as usize];
    for x in 0..w {
        line.fill([0.; 4]);
        column(x, &mut line);
        for (y, p) in line.iter().enumerate() {
            image.put_pixel(x, y as u32, image::Rgba(p.map(|v| (v * 255.).round() as u8)));
        }
    }
    Arc::new(RenderImage::new(vec![Frame::new(image)]))
}

/// How much of a pixel, `d` from its middle, a line one unit thick covers.
fn thin(d: f32, scale: f32) -> f32 {
    (scale * 0.5 + 0.6 - d.abs()).clamp(0., 1.)
}

fn swell_tile(n: u32, scale: f32, t: Theme) -> Arc<RenderImage> {
    let (bar, edge) = (t.bar.into(), t.edge.into());
    bitmap(TILE, (SWELL * scale).ceil() as u32, |x, line| {
        let foot = swell((n * TILE + x) as f32 / scale) * scale;
        for (y, p) in line.iter_mut().enumerate() {
            let y = y as f32 + 0.5;
            over(p, bar, (foot - y + 0.5).clamp(0., 1.));
            over(p, edge, thin(y - foot, scale) * 0.5);
        }
    })
}

fn floor_tile(n: u32, scale: f32, t: Theme, sea: Sea) -> Arc<RenderImage> {
    let inks: [Rgba; 3] = [mix(t.ground, t.bar, 0.35), mix(t.ground, t.bar, 0.75), mix(t.bar, sea.deep, 0.6)].map(Into::into);
    let contour = t.line.into();
    bitmap(TILE, (FLOOR * scale).ceil() as u32, |x, line| {
        let x = (n * TILE + x) as f32 / scale;
        for (i, ink) in inks.into_iter().enumerate() {
            let top = ridge(i, x);
            let apart = 9. * (1. + 0.4 * (x / 170. + i as f32).sin());
            for (y, p) in line.iter_mut().enumerate().skip((top * scale - 2.).max(0.) as usize) {
                let y = y as f32 + 0.5 - top * scale;
                over(p, ink, (y + 0.5).clamp(0., 1.));
                for k in 0..3 {
                    over(p, contour, thin(y - apart * scale * k as f32, scale) * (0.55 - 0.15 * k as f32));
                }
            }
        }
    })
}

/// Shafts of light, slanting and fading as they go down.
fn rays(strength: f32, sea: Sea) -> Arc<RenderImage> {
    /// Where one starts, how wide it is at the top and at the bottom, and how bright, for a window 1080 wide.
    const SHAFTS: [(f32, f32, f32, f32); 6] = [(108., 30., 120., 0.8), (184., 70., 190., 0.5), (432., 20., 90., 0.55), (540., 90., 230., 0.6), (799., 34., 130., 0.7), (929., 16., 70., 0.5)];
    bitmap(RAYS.0 + 2 * MARGIN, RAYS.1 + 2 * MARGIN, |x, line| {
        let x = (x as f32 + 0.5 - MARGIN as f32) * 1080. / RAYS.0 as f32;
        for (y, p) in line.iter_mut().enumerate() {
            let k = ((y as f32 + 0.5 - MARGIN as f32) / RAYS.1 as f32).clamp(0., 1.);
            let light = SHAFTS.iter().map(|&(from, top, foot, light)| {
                let (left, wide, soft) = (from + 0.55 * k * LIGHT, top + (foot - top) * k, 5. + 14. * k);
                light * ((x - left) / soft).clamp(0., 1.) * ((left + wide - x) / soft).clamp(0., 1.)
            }).fold(0., f32::max);
            over(p, sea.ray.into(), light * strength * (1. - k).powf(1.3));
            // Clear pixels have the colour too, or stretching would darken the edges.
            let c: Rgba = sea.ray.into();
            (p[0], p[1], p[2]) = (c.b, c.g, c.r);
        }
    })
}

/// A piece, made when it is first needed. There is one Ocean look, so its colours need no key.
fn piece(kind: Piece, n: u32, scale: f32, t: Theme, sea: Sea) -> Arc<RenderImage> {
    thread_local!(static MADE: RefCell<HashMap<(Piece, u32, u32), Arc<RenderImage>>> = RefCell::default());
    MADE.with_borrow_mut(|m| m.entry((kind, n, scale.to_bits())).or_insert_with(|| match kind {
        Piece::Swell => swell_tile(n, scale, t),
        Piece::Floor => floor_tile(n, scale, t, sea),
        Piece::Rays => rays(n as f32 / 10., sea),
    }).clone())
}

/// Lays tiles side by side from `left` to `right`, pixel on pixel.
fn tiles(kind: Piece, left: Pixels, right: Pixels, top: Pixels, t: Theme, sea: Sea, w: &mut Window) {
    let scale = w.scale_factor();
    let (left, top) = ((f32::from(left) * scale).round(), (f32::from(top) * scale).round());
    for n in 0..((f32::from(right) * scale - left) / TILE as f32).ceil().max(0.) as u32 {
        let image = piece(kind, n, scale, t, sea);
        let high = image.size(0).height.0 as f32;
        // GPUI rounds the corner down and the size up, so rounding errors have to point the other way.
        let at = point(px((left + (n * TILE) as f32 + 0.05) / scale), px((top + 0.05) / scale));
        let _ = w.paint_image(Bounds::new(at, size(px((TILE as f32 - 0.05) / scale), px((high - 0.05) / scale))), Corners::default(), image, 0, false);
    }
}

fn light(b: Bounds<Pixels>, strength: f32, t: Theme, sea: Sea, w: &mut Window) {
    let image = piece(Piece::Rays, (strength * 10.).round() as u32, 1., t, sea);
    // The margin stays outside: at its rim the picture's neighbours in the atlas would show.
    let edge = size(b.size.width * (MARGIN as f32 / RAYS.0 as f32), b.size.height * (MARGIN as f32 / RAYS.1 as f32));
    let whole = Bounds::new(point(b.left() - edge.width, b.top() - edge.height), size(b.size.width + edge.width * 2., b.size.height + edge.height * 2.));
    w.with_content_mask(Some(ContentMask { bounds: b }), |w| {
        let _ = w.paint_image(whole, Corners::default(), image, 0, false);
    });
}

fn down(from: Hsla, to: Hsla) -> Background {
    linear_gradient(180., linear_color_stop(from, 0.), linear_color_stop(to, 1.))
}

/// The water behind a whole page. Goes first into the window, so everything else lies on it.
/// `foot` is where the lit water ends, counted from the top of the window.
pub fn water(t: Theme, foot: f32, strength: f32) -> AnyElement {
    let Some(sea) = t.sea else { return div().absolute().into_any_element() };
    canvas(|_, _, _| (), move |b, _, w, _| {
        let top = b.top() + px(BAR);
        let foot = (b.top() + px(foot)).clamp(top, b.bottom().max(top));
        let band = |from, to| Bounds::from_corners(point(b.left(), from), point(b.right(), to));
        w.paint_quad(fill(band(top, foot), down(sea.lit, t.plot)));
        w.paint_quad(fill(band(foot, b.bottom()), down(mix(t.plot, t.ground, 0.35), t.bar)));
        if strength > 0. {
            // Wider windows get taller light, or it would lie flat.
            let reach = (foot - top).max(px(LIGHT)) * (f32::from(b.size.width) / 1080.).sqrt().max(1.);
            light(band(top, (top + reach).min(b.bottom())), strength, t, sea, w);
        }
        tiles(Piece::Swell, b.left(), b.right(), top, t, sea, w);
    }).absolute().inset_0().into_any_element()
}

/// The sea floor along the bottom of the window, if the page leaves room for it. `end` says where the page's content
/// ends; it is asked while painting, when this frame's sizes are known. Goes after the content, which it never touches.
pub fn floor(t: Theme, end: impl Fn(Bounds<Pixels>) -> Pixels + 'static) -> AnyElement {
    let Some(sea) = t.sea else { return div().absolute().into_any_element() };
    canvas(|_, _, _| (), move |b, _, w, _| {
        let window = w.viewport_size();
        // From the bottom of the window, not of the page: a strip that docks there covers it and moves nothing.
        let top = window.height - px(FLOOR);
        if end(b) <= top {
            tiles(Piece::Floor, px(0.), window.width, top, t, sea, w);
        }
    }).absolute().inset_0().into_any_element()
}

/// The floor under a list of `n` rows.
pub fn floor_under(t: Theme, n: usize) -> AnyElement {
    floor(t, move |b| b.top() + px(n as f32 * crate::ui::ROW))
}

/// The floor under a scrolled page with a single child.
pub fn floor_below(t: Theme, page: &ScrollHandle) -> AnyElement {
    let page = page.clone();
    floor(t, move |b| page.bounds_for_item(0).map_or(b.bottom(), |c| c.bottom()))
}

/// Behind the request alert: its header in the colour of the title bar, with the swell for a lower edge.
pub fn alert(t: Theme) -> AnyElement {
    let Some(sea) = t.sea else { return div().absolute().into_any_element() };
    canvas(|_, _, _| (), move |b, _, w, _| {
        let head = b.top() + px(BAND);
        let below = Bounds::from_corners(point(b.left(), head), b.bottom_right());
        w.paint_quad(fill(Bounds::from_corners(b.origin, point(b.right(), head)), t.bar));
        w.paint_quad(fill(below, down(sea.lit, foot(t))));
        light(Bounds::new(below.origin, size(px(720.), below.size.height)), 0.6, t, sea, w);
        tiles(Piece::Swell, b.left(), b.right(), head, t, sea, w);
    }).absolute().inset_0().into_any_element()
}

/// Where the alert's water ends. A window that is taller than its content for a moment goes on in it.
pub fn foot(t: Theme) -> Hsla {
    if t.sea.is_some() { mix(t.ground, t.plot, 0.2) } else { t.plot }
}

/// The ground of a window too small for a scene.
pub fn shallow(t: Theme) -> Background {
    t.sea.map_or(t.plot.into(), |sea| down(sea.lit, t.ground))
}

impl OrcaWire {
    /// The water for the open page.
    pub fn sea(&self, t: Theme, window: &Window) -> AnyElement {
        let page = 2. * BAR;
        let foot = match (&self.service, self.page) {
            (Service::Running, _) if self.detail.is_some() => BAR + 64. + crate::detail::graph_height(window),
            (Service::Running, Page::Traffic) => page + crate::traffic::plot_height(window),
            (Service::Running, Page::Usage) => page + 80.,
            (Service::Running, _) => page,
            _ => BAR + LIGHT,
        };
        // Without its service OrcaWire sees nothing, and no light comes down.
        water(t, foot, match self.service { Service::Stopped => 0., Service::Running | Service::Connecting => 0.6, _ => 0.8 })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::Look;

    #[test]
    fn the_swell_and_the_floor_keep_to_their_room() {
        for x in (0..200_000).map(|x| x as f32 / 5.) {
            assert!((0.0..=SWELL - 4.).contains(&swell(x)), "{x}: {}", swell(x));
            for i in 0..3 {
                assert!((15.0..FLOOR).contains(&ridge(i, x)), "{x}: {}", ridge(i, x));
            }
        }
    }

    /// No stretch as wide as a small window comes back in the widest one.
    #[test]
    fn nothing_repeats_across_a_large_screen() {
        for shift in 150..3_840 {
            let most = |f: &dyn Fn(f32) -> f32| (0..900).step_by(10).map(|x| (f(x as f32) - f((x + shift) as f32)).abs()).fold(0., f32::max);
            assert!(most(&swell) > 0.8, "{shift}: {}", most(&swell));
            for i in 0..3 {
                assert!(most(&|x| ridge(i, x)) > 4., "{i} {shift}: {}", most(&|x| ridge(i, x)));
            }
        }
    }

    #[test]
    fn tiles_meet_without_a_seam() {
        let t = Theme::new(Look::Ocean);
        for scale in [1., 1.25, 1.5, 2.] {
            for tile in [swell_tile, |n, s, t: Theme| floor_tile(n, s, t, t.sea.unwrap())] {
                let (a, b) = (tile(0, scale, t), tile(1, scale, t));
                let (size, a, b) = (a.size(0), a.as_bytes(0).unwrap().to_vec(), b.as_bytes(0).unwrap().to_vec());
                let (w, h) = (size.width.0 as usize, size.height.0 as usize);
                assert_eq!(w, TILE as usize);
                for y in 0..h {
                    // The coverage of a slope this gentle changes by less than half from one pixel to the next.
                    let (l, r) = (a[(y * w + w - 1) * 4 + 3], b[y * w * 4 + 3]);
                    assert!(l.abs_diff(r) < 128, "{scale} {y}: {l} {r}");
                }
            }
        }
    }

    #[test]
    fn plain_looks_have_no_sea() {
        for look in [Look::Light, Look::Dark] {
            let t = Theme::new(look);
            assert!(t.sea.is_none() && t.behind(t.plot) == t.plot && foot(t) == t.plot && (t.lift, t.push) == (t.hover, t.pressed));
        }
    }
}
