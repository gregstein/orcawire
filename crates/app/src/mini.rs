//! A small graph that stays on top: the speeds now and the last minute. Dragging moves it, a double
//! click opens OrcaWire.
use crate::{assets::icon, model::nice, motion, popup, prefs, theme::Theme, tray, ui::*, wave::{self, Curve, Pace, Shape, Swell}, OrcaWire, Service};
use gpui::{canvas, div, fill, point, prelude::*, px, size, AnyWindowHandle, App, Bounds, Context, Entity, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, Pixels, Subscription, WeakEntity, Window};
use orcawire_proto::Bytes;

const WIDTH: f32 = 220.;
const HEIGHT: f32 = 72.;
const SECONDS: usize = 60;

pub struct Open {
    window: AnyWindowHandle,
    pub h: isize,
    view: Entity<Mini>,
}

pub struct Mini {
    orcawire: WeakEntity<OrcaWire>,
    h: isize,
    /// Pointer and window position when the drag began.
    drag: Option<((i32, i32), (i32, i32))>,
    over: bool,
    swell: Option<Swell>,
    _watch: [Subscription; 1],
}

impl Mini {
    fn new(orcawire: WeakEntity<OrcaWire>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let h = popup::handle(window);
        popup::dress(h, *cx.global::<Theme>());
        let me = orcawire.clone();
        // However it is closed, the setting follows.
        window.on_window_should_close(cx, move |_, cx| {
            let _ = me.update(cx, |w, cx| w.toggle_mini(cx));
            false
        });
        let watch = [cx.observe_global::<Theme>(|m, cx| {
            popup::outline(m.h, *cx.global::<Theme>());
            cx.notify();
        })];
        Self { orcawire, h, drag: None, over: false, swell: None, _watch: watch }
    }

    fn moved(&mut self, e: &MouseMoveEvent, cx: &mut Context<Self>) {
        popup::soon(self.h);
        let Some((from, at)) = self.drag.filter(|_| e.pressed_button == Some(MouseButton::Left)) else { return };
        let (h, now) = (self.h, popup::cursor());
        cx.spawn(async move |_, _| popup::shift(h, at.0 + now.0 - from.0, at.1 + now.1 - from.1)).detach();
    }

    fn dropped(&mut self, cx: &mut Context<Self>) {
        let Some((from, _)) = self.drag.take() else { return };
        if popup::cursor() == from {
            return;
        }
        let (h, me) = (self.h, self.orcawire.clone());
        // After the last move, which is still on its way.
        cx.spawn(async move |_, cx| {
            let [l, t, r, b] = popup::rect(h);
            let [x, y, ..] = prefs::on_screen([l, t, r - l, b - t]);
            popup::shift(h, x, y);
            let _ = me.update(cx, |w, cx| { w.prefs.mini_at = Some((x, y)); w.keep(cx) });
        }).detach();
    }
}

impl Render for Mini {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = *cx.global::<Theme>();
        let (now, bars, from, running) = self.orcawire.read_with(cx, |w, _| {
            let last = w.model.samples.len().saturating_sub(SECONDS + wave::reach(wave::LIVE));
            let bars: Vec<Bytes> = w.model.samples.range(last..).map(|s| s.total).collect();
            let from = w.model.samples.get(last).map_or(0, |s| s.unix_ms.div_euclid(1000));
            (bars.last().copied().unwrap_or_default(), bars, from, w.service == Service::Running)
        }).unwrap_or_default();
        let shape = shape(&bars, from);
        let swell = self.swell.get_or_insert_with(|| Swell::new(shape.clone()));
        swell.follow(shape, if motion::drifts(window) { Pace::Glide } else { Pace::Exact });
        let waves = swell.show(window, cx);
        let end = from + bars.len() as i64;
        let speed = |glyph, ink, v| div().flex_1().flex().items_center().gap(px(4.)).child(icon(glyph, 14., ink)).child(figure(v, true, t).flex_1());
        div().id("mini").size_full().flex().flex_col().bg(crate::scene::shallow(t)).text_color(t.text).font_family("IBM Plex Sans").text_size(px(14.)).line_height(px(20.))
            .on_hover(cx.listener(|m, over: &bool, _, cx| { m.over = *over; cx.notify(); popup::soon(m.h) }))
            .on_mouse_down(MouseButton::Left, cx.listener(|m, e: &MouseDownEvent, _, cx| {
                if e.click_count == 2 {
                    m.drag = None;
                    cx.spawn(async move |_, _| tray::show()).detach();
                } else {
                    let [l, t, ..] = popup::rect(m.h);
                    m.drag = Some((popup::cursor(), (l, t)));
                }
            }))
            .on_mouse_move(cx.listener(|m, e, _, cx| m.moved(e, cx)))
            .on_mouse_up(MouseButton::Left, cx.listener(|m, _: &MouseUpEvent, _, cx| m.dropped(cx)))
            .on_mouse_up_out(MouseButton::Left, cx.listener(|m, _: &MouseUpEvent, _, cx| m.dropped(cx)))
            .child(div().h(px(30.)).flex_none().px(px(8.)).flex().items_center().gap(px(8.)).map(|d| if running {
                d.child(speed("arrow-down", t.down, now.down)).child(speed("arrow-up", t.up, now.up))
            } else {
                d.child(small(t, "Can't reach OrcaWire's service"))
            }).when(self.over, |d| d.child(div().id("hide").flex_none().p(px(5.)).rounded(px(3.)).cursor_pointer().hover(move |s| s.bg(t.hover)).active(move |s| s.bg(t.pressed)).child(icon("x", 14., t.text))
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_click(cx.listener(|m, _, _, cx| { let _ = m.orcawire.update(cx, |w, cx| w.toggle_mini(cx)); })))))
            .child(canvas(|_, _, _| (), move |b, _, w, _| if running { minute(b, &waves, end, t, w) }).flex_1().w_full())
    }
}

/// Where the waterline sits, and how much of the height one byte per second takes on either side.
fn scale(down: u64, up: u64) -> (f32, f32) {
    let (d, u) = (nice(down), nice(up));
    let share: f32 = if d / 3 >= u { 0.75 } else if u / 3 >= d { 0.25 } else { 0.5 };
    (share, (share / d as f32).min((1. - share) / u as f32))
}

fn shape(bars: &[Bytes], from: i64) -> Shape {
    let curve = |f: fn(&Bytes) -> u64| Curve::new(bars.iter().map(f), wave::LIVE);
    let (down, up) = (curve(|b| b.down), curve(|b| b.up));
    let (share, unit) = scale(down.peak(), up.peak());
    Shape { from, down, up, share, full: 1. / unit }
}

/// The last minute, on the same waterline as the big graph. It ends with second `end`, once the waves have caught up.
fn minute(b: Bounds<Pixels>, (waves, lag): &(Shape, f32), end: i64, t: Theme, w: &mut Window) {
    let room = b.size.height - px(5.);
    let mid = (b.origin.y + room * waves.share).round();
    let unit = room / waves.full;
    // Nothing is known from before the first sample, so nothing is drawn there. Later there are a few samples
    // more than fit: they start outside the window, and keep the wave steady where it leaves.
    let start = (end - waves.from) as f32 - SECONDS as f32 - lag;
    let known = SECONDS as f32 + start.min(0.);
    let b = Bounds::from_corners(point(b.right() - b.size.width * (known / SECONDS as f32), b.origin.y), b.bottom_right());
    let part = (start.max(0.), known);
    w.paint_layer(b, |w| {
        wave::paint_part(b, mid, unit, false, &waves.down, part, t.down, t.down_deep, w);
        wave::paint_part(b, mid + px(1.), unit, true, &waves.up, part, t.up, t.up_deep, w);
        w.paint_quad(fill(Bounds::new(point(b.origin.x, mid), size(b.size.width, px(1.))), t.text));
    });
}

impl OrcaWire {
    pub fn toggle_mini(&mut self, cx: &mut Context<Self>) {
        self.prefs.mini = !self.prefs.mini;
        self.keep(cx);
        cx.notify();
    }

    /// Opens or closes the mini graph to match the setting. Runs after every change.
    pub fn sync_mini(&mut self, cx: &mut Context<Self>) {
        tray::mini(self.prefs.mini);
        if self.prefs.mini && self.mini.is_none() {
            let (me, at) = (cx.weak_entity(), self.prefs.mini_at);
            // Drawing the new window reads this very state, so it waits until this update is over.
            cx.defer(move |cx| if me.read_with(cx, |w, _| w.mini.is_none() && w.prefs.mini).unwrap_or(false) {
                open(me, at, cx);
            });
        } else if let (false, Some(m)) = (self.prefs.mini, &self.mini) {
            let window = m.window;
            self.mini = None;
            cx.defer(move |cx| { let _ = window.update(cx, |_, w, _| w.remove_window()); });
        }
    }

    /// Once a second, whatever the main window shows.
    pub fn tick_mini(&self, cx: &mut Context<Self>) {
        if let Some(m) = &self.mini {
            m.view.update(cx, |_, cx| cx.notify());
        }
    }
}

fn open(me: WeakEntity<OrcaWire>, at: Option<(i32, i32)>, cx: &mut App) {
    let (who, mut view) = (me.clone(), None);
    let window = cx.open_window(popup::options("OrcaWire mini graph", WIDTH, HEIGHT), |window, cx| {
        let v = cx.new(|cx| Mini::new(who, window, cx));
        view = Some(v.clone());
        v
    });
    let (Ok(window), Some(view)) = (window, view) else {
        // Not worth a message, but the setting must not claim it is there.
        let _ = me.update(cx, |w, _| w.prefs.mini = false);
        return;
    };
    let h = view.read(cx).h;
    let _ = me.update(cx, |w, _| w.mini = Some(Open { window: window.into(), h, view }));
    cx.spawn(async move |_| {
        let area = popup::work_area(tray::main());
        let start = at.unwrap_or((area[0], area[1]));
        popup::shift(h, start.0, start.1); // On its screen, it learns that screen's scale.
        let u = |v: f32| (v * popup::scale(h)).round() as i32;
        let (w, tall) = (u(WIDTH), u(HEIGHT));
        // Bottom right until it has been put somewhere else.
        let (x, y) = at.unwrap_or((area[2] - w - u(16.), area[3] - tall - u(16.)));
        let [x, y, w, tall] = prefs::on_screen([x, y, w, tall]);
        popup::show_at(h, [x, y, x + w, y + tall]);
    }).detach();
}

#[cfg(test)]
mod tests {
    #[test]
    fn both_sides_fit() {
        for (d, u) in [(0, 0), (3_000_000, 900_000), (100, 90), (70_000, 3_000_000), (2_100_000, 2_900_000)] {
            let (share, unit) = super::scale(d, u);
            assert!(d as f32 * unit <= share + 1e-4 && u as f32 * unit <= 1. - share + 1e-4, "{d} {u}");
        }
        assert_eq!(super::scale(3_000_000, 10_000).0, 0.75);
    }
}
