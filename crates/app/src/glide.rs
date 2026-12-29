//! The short answers to a click: the underline that travels between tabs, the line under a rule that was just set, the
//! line in the alert that fills until a click counts, and the signal of a scan. Built on `motion`, so at rest none of it
//! costs a frame, and with Windows' animation effects off everything is in its place at once.
use crate::{motion::{self, Value}, theme::Theme};
use gpui::{canvas, div, fill, point, prelude::*, px, quad, size, App, BorderStyle, Bounds, Div, Entity, Pixels, Stateful, Window};
use orcawire_proto::Rule;
use std::time::{Duration, Instant};

const MS: Duration = Duration::from_millis(1);
const TAB: Duration = Duration::from_millis(220);
pub const SWITCH: Duration = Duration::from_millis(140);
const RULE: Duration = Duration::from_millis(460);
/// One hop of the signal. Slow enough for three frames a second.
const HOP: Duration = Duration::from_millis(330);

/// Whether something happened just now. What changed longer ago, or while the window was hidden, is no news: it is shown
/// in its place without a movement.
pub fn just(at: Option<Instant>) -> bool {
    at.is_some_and(|at| at.elapsed() < 500 * MS)
}

fn between(a: f32, b: f32, part: f32) -> f32 {
    a + (b - a) * part
}

/// A stretch from left to right that marks the chosen one of several things side by side.
pub struct Wire {
    chosen: Option<usize>,
    from: [f32; 2],
    to: [f32; 2],
    /// The way from `from` to `to`, 0 to 1.
    way: Value,
    /// `to` still belongs to the choice before.
    lost: bool,
}

impl Wire {
    fn new() -> Self {
        Self { chosen: None, from: [0.; 2], to: [0.; 2], way: Value::new(1.), lost: false }
    }

    /// Sets off for number `i` from wherever it is, or is there at once. Where that is, `aim` says later in the frame.
    fn choose(&mut self, i: usize, time: Option<Duration>) {
        let before = self.chosen.replace(i);
        if before == Some(i) { return }
        self.from = self.now();
        self.way.jump(1.);
        if let (Some(time), true) = (time, before.is_some()) {
            self.way.jump(0.);
            self.way.to(1., time, motion::linear);
        }
        self.lost = true;
    }

    /// Where the chosen one was laid out in this frame. If only its place has changed, the mark is there at once.
    fn aim(&mut self, to: [f32; 2]) {
        if !std::mem::take(&mut self.lost) && self.to != to {
            self.way.jump(1.);
        }
        self.to = to;
    }

    fn now(&self) -> [f32; 2] {
        stretch(self.from, self.to, self.way.now())
    }

    pub fn moving(&self) -> bool {
        self.way.moving()
    }

    /// Where it is in this frame. Call it while laying out, after the chosen one.
    pub fn show(&mut self, window: &Window, cx: &mut App) -> [f32; 2] {
        self.way.show(motion::BRIEF, window, cx);
        self.now()
    }
}

/// The end in front settles, the one behind starts gently, so the stretch grows on the way and never turns inside out.
fn stretch(from: [f32; 2], to: [f32; 2], way: f32) -> [f32; 2] {
    let (front, back) = (motion::out(way), motion::in_out(way));
    let right = to[0] + to[1] > from[0] + from[1];
    let (l, r) = if right { (back, front) } else { (front, back) };
    [between(from[0], to[0], l), between(from[1], to[1], r)]
}

/// The mark of a group, by the group's name in its view. It is forgotten when a frame is drawn without it.
/// `time` is `None` when a change of the choice should not be seen moving.
pub fn wire(name: &'static str, chosen: Option<usize>, time: Option<Duration>, window: &mut Window, cx: &mut App) -> Entity<Wire> {
    let w = window.use_keyed_state(name, cx, |_, _| Wire::new());
    if let Some(i) = chosen {
        w.update(cx, |w, _| w.choose(i, time));
    }
    w
}

/// The mark of a group of tabs.
pub fn tabs(name: &'static str, chosen: Option<usize>, window: &mut Window, cx: &mut App) -> Entity<Wire> {
    wire(name, chosen, Some(TAB), window, cx)
}

/// The same for the pages, which glide only after a click.
pub fn pages(chosen: usize, clicked: Option<Instant>, window: &mut Window, cx: &mut App) -> Entity<Wire> {
    wire("page", Some(chosen), just(clicked).then_some(TAB), window, cx)
}

/// Tells the wire where the chosen thing is.
pub fn aim(wire: &Entity<Wire>) -> impl IntoElement {
    let wire = wire.clone();
    canvas(move |b: Bounds<Pixels>, _, cx| wire.update(cx, |w, _| w.aim([b.left().into(), b.right().into()])), |_, _, _, _| {}).absolute().inset_0()
}

/// The underline of the open tab, with the logo's node on it if `node`. A tab's own is a border, whose place it takes.
pub fn underline(tab: Stateful<Div>, on: bool, wire: &Entity<Wire>, node: bool, t: Theme) -> Stateful<Div> {
    if !on { return tab }
    let wire = wire.clone();
    tab.relative().border_color(gpui::transparent_black()).child(canvas(
        move |b: Bounds<Pixels>, w, cx| wire.update(cx, |x, cx| {
            x.aim([b.left().into(), b.right().into()]);
            x.show(w, cx)
        }),
        move |b, [l, r], w, _| {
            w.paint_quad(fill(Bounds::from_corners(point(px(l), b.bottom()), point(px(r), b.bottom() + px(2.))), t.accent));
            if node {
                let dot = Bounds::new(point(px((l + r) / 2. - 3.), b.bottom() - px(4.)), size(px(6.), px(6.)));
                w.paint_quad(quad(dot, px(3.), t.accent, px(0.), t.accent, BorderStyle::Solid));
            }
        },
    ).absolute().inset_0())
}

/// The line under a rule that was just set. Two ends meet for Allowed and part for Blocked; then it fades.
#[derive(Clone, Copy)]
pub struct Line {
    pub rule: Rule,
    /// How far apart the ends were when it began, and how strong the line was.
    from: (f32, f32),
    way: Value,
}

/// The gap in the middle as a share of the width: before the ends meet, and once they have parted.
const OPEN: f32 = 0.7;
const PARTED: f32 = 0.26;

impl Line {
    /// Goes on from the line that is still there, if any.
    pub fn new(rule: Rule, old: Option<&Line>) -> Self {
        let from = old.filter(|l| l.moving()).map_or((if rule == Rule::Allow { OPEN } else { 0. }, 0.), |l| l.at(l.way.now()));
        let mut way = Value::new(0.);
        way.to(1., RULE, motion::linear);
        Self { rule, from, way }
    }

    pub fn moving(&self) -> bool {
        self.way.moving()
    }

    /// The gap and the strength.
    fn at(&self, way: f32) -> (f32, f32) {
        let to = if self.rule == Rule::Allow { 0. } else { PARTED };
        let gap = between(self.from.0, to, motion::out((way / 0.5).min(1.)));
        let ink = if way < 0.65 { between(self.from.1, 1., (way / 0.12).min(1.)) } else { 1. - (way - 0.65) / 0.35 };
        (gap, ink.clamp(0., 1.))
    }

    /// As large as what it lies in.
    pub fn draw(self, ink: gpui::Hsla) -> impl IntoElement {
        let mut line = self;
        canvas(move |_, w, cx| line.way.show(motion::BRIEF, w, cx), move |b: Bounds<Pixels>, way, w, _| {
            let (gap, strength) = self.at(way);
            let end = b.size.width * ((1. - gap) / 2.);
            for (l, r) in if gap > 0.005 { vec![(b.left(), b.left() + end), (b.right() - end, b.right())] } else { vec![(b.left(), b.right())] } {
                w.paint_quad(fill(Bounds::from_corners(point(l, b.top()), point(r, b.bottom())), ink.opacity(strength)));
            }
        }).size_full()
    }
}

/// How much of a line is filled, in whole device pixels. All of it only when the wait is really over.
fn filled(gone: Duration, whole: Duration, width: f32) -> f32 {
    if gone >= whole { return width }
    (width * (gone.as_secs_f32() / whole.as_secs_f32())).floor().min(width - 1.).max(0.)
}

/// A hairline that is full from `whole` after `since`, by the same clock that says whether a click counts. A frame is
/// seen after it was worked out, so the line is late rather than early. Without animations it is empty, then full.
pub fn wait(since: Option<Instant>, whole: Duration, t: Theme) -> impl IntoElement {
    canvas(move |_, w, cx| {
        let gone = since.map_or(Duration::ZERO, |s| s.elapsed());
        if gone < whole && since.is_some() {
            motion::again(if motion::on() { motion::BRIEF } else { 2 }, w, cx);
        }
        if motion::on() || gone >= whole { gone } else { Duration::ZERO }
    }, move |b: Bounds<Pixels>, gone, w, _| {
        let scale = w.scale_factor();
        let done = px(filled(gone, whole, (f32::from(b.size.width) * scale).floor()) / scale);
        w.paint_quad(fill(b, t.line));
        w.paint_quad(fill(Bounds::new(b.origin, size(done, b.size.height)), t.edge));
    }).size_full()
}

const NODES: usize = 5;
const STEP: f32 = 24.;
/// The room of the nodes, their edges included.
const HOPS: f32 = STEP * (NODES - 1) as f32 + 8.;

/// The node the signal is on.
fn hop(gone: Duration) -> usize {
    (gone.as_millis() / HOP.as_millis()) as usize % NODES
}

/// A signal going from node to node along a wire, for as long as it is drawn. Without animations the wire is still.
pub fn signal(since: Instant, t: Theme) -> impl IntoElement {
    div().flex_none().w(px(HOPS)).h(px(8.)).mr(px(16.)).child(canvas(move |_, w, cx| motion::on().then(|| {
        motion::again(3, w, cx);
        hop(since.elapsed())
    }), move |b: Bounds<Pixels>, lit, w, _| {
        let mid = b.top() + px(4.);
        w.paint_quad(fill(Bounds::new(point(b.left() + px(4.), mid - px(1.)), size(px(HOPS - 8.), px(2.))), t.line));
        for i in 0..NODES {
            let (r, ink) = if lit == Some(i) { (4., t.text) } else { (3., t.edge) };
            let at = point(b.left() + px(4. + STEP * i as f32 - r), mid - px(r));
            w.paint_quad(quad(Bounds::new(at, size(px(2. * r), px(2. * r))), px(r), ink, px(0.), ink, BorderStyle::Solid));
        }
    }).size_full())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wire_starts_and_ends_on_its_tabs_and_never_turns_inside_out() {
        for (a, b) in [([10., 60.], [200., 250.]), ([200., 250.], [10., 60.]), ([10., 60.], [60., 180.]), ([40., 90.], [30., 200.]), ([30., 200.], [50., 60.])] {
            assert_eq!((stretch(a, b, 0.), stretch(a, b, 1.)), (a, b));
            for i in 0..=100 {
                let [l, r] = stretch(a, b, i as f32 / 100.);
                assert!(r - l >= (a[1] - a[0]).min(b[1] - b[0]) - 0.01 && l >= a[0].min(b[0]) - 0.01 && r <= a[1].max(b[1]) + 0.01, "{a:?} {b:?} {i}: {l} {r}");
            }
        }
        // The end in front goes first, whichever way it goes.
        assert!(stretch([0., 10.], [100., 110.], 0.3)[1] - 10. > stretch([0., 10.], [100., 110.], 0.3)[0]);
        assert!(100. - stretch([100., 110.], [0., 10.], 0.3)[0] > 110. - stretch([100., 110.], [0., 10.], 0.3)[1]);
    }

    #[test]
    fn a_wire_glides_to_a_new_choice_and_jumps_when_only_the_place_changes() {
        let long = Some(Duration::from_secs(1000));
        let mut w = Wire::new();
        w.choose(0, long); // The first frame: nothing to come from.
        w.aim([10., 60.]);
        assert!(!w.moving() && w.now() == [10., 60.]);
        w.aim([15., 65.]); // The window was resized.
        assert!(!w.moving() && w.now() == [15., 65.]);
        w.choose(1, None); // By a shortcut.
        w.aim([100., 150.]);
        assert!(!w.moving() && w.now() == [100., 150.]);
        // Until `aim`, in the same frame, it still counts from the old place. Animations may be off on this PC.
        w.choose(2, long);
        w.aim([200., 250.]);
        assert_eq!(w.moving(), motion::on());
        if w.moving() {
            assert!((w.now()[0] - 100.).abs() < 1. && (w.now()[1] - 150.).abs() < 1.);
            w.choose(1, long); // Turning round on the way.
            w.aim([100., 150.]);
            assert!((w.now()[0] - 100.).abs() < 1. && w.moving());
            w.aim([90., 140.]); // Resized on the way: there at once.
        } else {
            w.aim([90., 140.]);
        }
        assert!(!w.moving() && w.now() == [90., 140.]);
    }

    #[test]
    fn a_rule_line_meets_or_parts_and_is_gone_at_the_end() {
        let line = |rule| Line { rule, from: (if rule == Rule::Allow { OPEN } else { 0. }, 0.), way: Value::new(1.) };
        let (allow, block) = (line(Rule::Allow), line(Rule::Block));
        assert_eq!((allow.at(0.), block.at(0.)), ((OPEN, 0.), (0., 0.)));
        assert_eq!((allow.at(0.5), block.at(0.5)), ((0., 1.), (PARTED, 1.)));
        assert!(allow.at(1.).1 == 0. && block.at(1.).1 == 0. && allow.at(1.).0 == 0. && block.at(1.).0 == PARTED);
        // One rule right after another goes on from there.
        let next = Line { rule: Rule::Block, from: allow.at(0.2), way: Value::new(0.) };
        assert_eq!(next.at(0.), allow.at(0.2));
        for i in 1..=100 {
            let (a, b) = (next.at((i - 1) as f32 / 100.), next.at(i as f32 / 100.));
            assert!((a.0 - b.0).abs() < 0.05 && (a.1 - b.1).abs() < 0.1, "{i}: {a:?} {b:?}");
        }
    }

    #[test]
    fn the_wait_is_never_shown_as_over_too_early() {
        let whole = 500 * MS;
        assert_eq!((filled(Duration::ZERO, whole, 360.), filled(250 * MS, whole, 360.), filled(whole, whole, 360.)), (0., 180., 360.));
        for ms in 0..500 {
            let f = filled(ms * MS + MS * 999 / 1000, whole, 360.);
            assert!(f <= 359. && f <= 360. * (ms + 1) as f32 / 500., "{ms}: {f}");
        }
    }

    #[test]
    fn the_signal_goes_round_all_nodes() {
        let at: Vec<usize> = (0..7).map(|n| hop(HOP * n + MS)).collect();
        assert_eq!(at, [0, 1, 2, 3, 4, 0, 1]);
    }

    #[test]
    fn old_news_does_not_move() {
        let now = Instant::now();
        assert!(just(Some(now)) && !just(None));
        assert!(!now.checked_sub(600 * MS).is_some_and(|at| just(Some(at))));
    }
}
