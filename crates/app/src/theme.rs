//! Colour tokens: one cool grey family that sits with the navy and steel blue of the mark. Text, muted
//! and blocked pass 4.5:1 on every surface; edge, down and up pass 3:1. The tests below hold them to it.
use gpui::{rgb, Global, Hsla, Rgba, WindowAppearance};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Look {
    Ocean,
    Light,
    Dark,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Appearance {
    /// The logo's own colours, whatever Windows is set to.
    Ocean,
    System,
    Light,
    Dark,
}

impl Appearance {
    pub fn theme(self, windows: WindowAppearance) -> Theme {
        Theme::new(match self {
            Self::Ocean => Look::Ocean,
            Self::System if !matches!(windows, WindowAppearance::Dark | WindowAppearance::VibrantDark) => Look::Light,
            Self::Light => Look::Light,
            Self::System | Self::Dark => Look::Dark,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Theme {
    pub ground: Hsla,
    /// The title bar, the deepest surface.
    pub bar: Hsla,
    pub plot: Hsla,
    pub hover: Hsla,
    pub pressed: Hsla,
    /// Hairlines between rows.
    pub line: Hsla,
    /// Outlines of controls.
    pub edge: Hsla,
    pub text: Hsla,
    pub muted: Hsla,
    /// What is chosen, open, on or focused. Text on it is `ground`.
    pub accent: Hsla,
    /// The crest of a wave; its body fades into `down_deep` or `up_deep` at the waterline.
    pub down: Hsla,
    pub up: Hsla,
    pub down_deep: Hsla,
    pub up_deep: Hsla,
    pub blocked: Hsla,
    /// Hover and press of a control in a toolbar, which in Ocean lies in the lightest water. No red goes on them.
    pub lift: Hsla,
    pub push: Hsla,
    /// What `scene` draws around the pages. The plain looks have none.
    pub sea: Option<Sea>,
}

#[derive(Clone, Copy)]
pub struct Sea {
    /// Just under the surface.
    pub lit: Hsla,
    /// What light from above turns the water into.
    pub ray: Hsla,
    /// The nearest part of the sea floor.
    pub deep: Hsla,
}
impl Global for Theme {}

impl Theme {
    pub fn new(look: Look) -> Self {
        let c = |ocean: u32, light: u32, dark: u32| -> Hsla { rgb(match look { Look::Ocean => ocean, Look::Light => light, Look::Dark => dark }).into() };
        Self {
            ground: c(0x093755, 0xD6DADE, 0x13181D),
            bar: c(0x062D47, 0xD6DADE, 0x13181D),
            plot: c(0x0E405F, 0xE1E5E8, 0x1B2026),
            hover: c(0x194C6F, 0xCACFD4, 0x242B32),
            pressed: c(0x1D5274, 0xBFC5CC, 0x2E353D),
            line: c(0x2C5C7C, 0xB9BEC4, 0x353D45),
            edge: c(0x8FB9CF, 0x5F6A75, 0x758290),
            text: c(0xEAF7FB, 0x15222E, 0xE2E7EB),
            muted: c(0xB7D6E3, 0x3F4A57, 0xA7B1BB),
            accent: c(0x70E0EA, 0x15222E, 0xE2E7EB),
            down: c(0x4FBEDD, 0x20669E, 0x499BD0),
            up: c(0xFAE496, 0x946006, 0xAB7F2B),
            down_deep: c(0x2B7099, 0x8DAFC9, 0x24506E),
            up_deep: c(0x708371, 0xC4AE86, 0x5A4826),
            blocked: c(0xFDA9A3, 0x951926, 0xF58283),
            lift: c(0x1F577B, 0xCACFD4, 0x242B32),
            push: c(0x245D82, 0xBFC5CC, 0x2E353D),
            sea: (look == Look::Ocean).then(|| Sea { lit: rgb(0x124464).into(), ray: rgb(0x1A4D70).into(), deep: rgb(0x04243A).into() }),
        }
    }

    /// The ground of a part of a page: nothing in Ocean, so that the water shows, and `plain` elsewhere.
    pub fn behind(&self, plain: Hsla) -> Hsla {
        if self.sea.is_some() { gpui::transparent_black() } else { plain }
    }
}

/// `part` of the way from `a` to `b`.
pub fn mix(a: Hsla, b: Hsla, part: f32) -> Hsla {
    let (a, b) = (Rgba::from(a), Rgba::from(b));
    let m = |a: f32, b: f32| a + (b - a) * part;
    Rgba { r: m(a.r, b.r), g: m(a.g, b.g), b: m(a.b, b.b), a: m(a.a, b.a) }.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOOKS: [Look; 3] = [Look::Ocean, Look::Light, Look::Dark];
    type Linear = [f32; 3];

    fn linear(c: Hsla) -> Linear {
        let c = Rgba::from(c);
        [c.r, c.g, c.b].map(|v| if v <= 0.04045 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) })
    }

    fn times(m: [Linear; 3], v: Linear) -> Linear {
        m.map(|r| r[0] * v[0] + r[1] * v[1] + r[2] * v[2])
    }

    fn contrast(a: Hsla, b: Hsla) -> f32 {
        let [a, b] = [a, b].map(|c| times([[0.2126, 0.7152, 0.0722], [0.; 3], [0.; 3]], linear(c))[0] + 0.05);
        a.max(b) / a.min(b)
    }

    /// Lightness and the two colour axes of OKLab.
    fn oklab(v: Linear) -> Linear {
        let lms = times([[0.41222146, 0.53633255, 0.051445995], [0.2119035, 0.6806995, 0.10739696], [0.08830246, 0.28171885, 0.6299787]], v).map(f32::cbrt);
        times([[0.21045426, 0.7936178, -0.004072047], [1.9779985, -2.4285922, 0.4505937], [0.025904037, 0.78277177, -0.80867577]], lms)
    }

    fn apart(a: Linear, b: Linear) -> f32 {
        let (a, b) = (oklab(a), oklab(b));
        100. * (0..3).map(|i| (a[i] - b[i]).powi(2)).sum::<f32>().sqrt()
    }

    #[test]
    fn everything_can_be_read() {
        for look in LOOKS {
            let t = Theme::new(look);
            for (i, on) in [t.ground, t.bar, t.plot, t.hover, t.pressed].into_iter().enumerate() {
                for (name, ink, least) in [("text", t.text, 4.5), ("muted", t.muted, 4.5), ("blocked", t.blocked, 4.5), ("edge", t.edge, 3.), ("accent", t.accent, 3.), ("down", t.down, 3.), ("up", t.up, 3.)] {
                    let c = contrast(ink, on);
                    assert!(c >= least, "{name} on surface {i}, {look:?}: {c}");
                }
            }
            assert!(contrast(t.ground, t.accent) >= 4.5); // Filled buttons.
            assert!(contrast(t.ground, t.text) >= 4.5); // Tooltips.
        }
    }

    /// The water is a gradient, so its lightest and darkest points stand for all of it: light falling on the water just
    /// under the surface, and the nearest part of the sea floor.
    #[test]
    fn everything_can_be_read_on_the_water() {
        let t = Theme::new(Look::Ocean);
        let sea = t.sea.unwrap();
        for (name, ink, least) in [("text", t.text, 4.5), ("muted", t.muted, 4.5), ("blocked", t.blocked, 4.5), ("edge", t.edge, 3.), ("accent", t.accent, 3.), ("down", t.down, 3.), ("up", t.up, 3.)] {
            for (place, on) in [("lit", sea.lit), ("ray", sea.ray), ("deep", sea.deep)] {
                let c = contrast(ink, on);
                assert!(c >= least, "{name} on {place}: {c}");
            }
            // Toolbars hold no red.
            for on in [t.lift, t.push].into_iter().filter(|_| name != "blocked") {
                let c = contrast(ink, on);
                assert!(c >= least, "{name} on a toolbar's button: {c}");
            }
        }
    }

    /// A row or button under the pointer stands out from the water behind it, and pressed from hovered.
    #[test]
    fn hovering_shows_on_the_water() {
        let t = Theme::new(Look::Ocean);
        let sea = t.sea.unwrap();
        let rows = mix(t.plot, t.ground, 0.35);
        for (over, on, least) in [(t.hover, rows, 1.25), (t.hover, t.bar, 1.25), (t.pressed, t.hover, 1.05), (t.lift, sea.lit, 1.3), (t.lift, sea.ray, 1.15), (t.push, t.lift, 1.07)] {
            let c = contrast(over, on);
            assert!(c >= least, "{c} instead of {least}");
        }
    }

    /// Machado, Oliveira and Fernandes (2009), full red or green blindness.
    #[test]
    fn data_colours_stay_apart_for_the_colour_blind() {
        let red_blind = [[0.152286, 1.052583, -0.204868], [0.114503, 0.786281, 0.099216], [-0.003882, -0.048116, 1.051998]];
        let green_blind = [[0.367322, 0.860646, -0.227968], [0.280085, 0.672501, 0.047413], [-0.01182, 0.04294, 0.968881]];
        for look in LOOKS {
            let t = Theme::new(look);
            for (a, b) in [(t.down, t.up), (t.up, t.blocked), (t.down, t.blocked)].map(|(a, b)| (linear(a), linear(b))) {
                assert!(apart(a, b) >= 15., "{look:?}: {}", apart(a, b));
                for m in [red_blind, green_blind] {
                    let d = apart(times(m, a).map(|v| v.clamp(0., 1.)), times(m, b).map(|v| v.clamp(0., 1.)));
                    assert!(d >= 8., "{look:?}: {d}");
                }
            }
        }
    }

    /// The greys are calm: light but never glaring, no surface leaning green or beige.
    #[test]
    fn grey_surfaces_are_calm_and_cool() {
        for look in [Look::Light, Look::Dark] {
            let t = Theme::new(look);
            for s in [t.ground, t.bar, t.plot, t.hover, t.pressed] {
                let ([l, a, b], c) = (oklab(linear(s)), Rgba::from(s));
                assert!(if look == Look::Dark { l < 0.35 } else { (0.8..=0.925).contains(&l) }, "{l}");
                assert!(a.hypot(b) < 0.02 && c.r < c.g && c.g < c.b, "{c:?}");
            }
        }
    }

    /// Water, not night: plainly blue, and lighter than Dark.
    #[test]
    fn ocean_surfaces_are_blue_water() {
        let (t, dark) = (Theme::new(Look::Ocean), Theme::new(Look::Dark));
        for s in [t.ground, t.bar, t.plot, t.hover, t.pressed, t.lift] {
            let ([l, a, b], c) = (oklab(linear(s)), Rgba::from(s));
            assert!(l > oklab(linear(dark.ground))[0] && l < 0.45, "{l}");
            assert!(a.hypot(b) > 0.04 && c.r < c.g && c.g < c.b, "{c:?}");
        }
    }
}
