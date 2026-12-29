//! The waterline: downloads rise above it, uploads hang below it, on one scale.
use crate::{assets::icon, model::{human, nice, round, WINDOW}, motion, theme::Theme, time, ui::*, wave::{self, Curve, Pace, Shape, Swell}, OrcaWire};
use gpui::{canvas, div, fill, point, prelude::*, px, quad, size, AnyElement, App, BorderStyle, Bounds, Context, CursorStyle, HitboxBehavior, Hsla, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, Pixels, Window};
use orcawire_proto::*;
use std::{rc::Rc, time::Duration};

/// Room under the plot for times and marks of blocked attempts.
const AXIS: f32 = 22.;
/// Clear of the scale and the range choices.
pub const TOP: f32 = 32.;

/// The dot where the line at the pointer meets a crest, outline included.
const DOT: f32 = 9.;

/// How often the figures follow the pointer; the line itself follows in every frame.
const READ: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, PartialEq)]
pub enum Range {
    Live,
    Hour,
    Day,
    Week,
    Month,
}

impl Range {
    /// Bucket length, number of buckets, and how often the axis has a label, in seconds.
    fn shape(self) -> (i64, usize, i64) {
        match self {
            Range::Live => (1, WINDOW, 60),
            Range::Hour => (60, 60, 600),
            Range::Day => (300, 288, 4 * 3_600),
            Range::Week => (3_600, 168, 86_400),
            Range::Month => (4 * 3_600, 180, 5 * 86_400),
        }
    }

    /// How much the wave is smoothed, in buckets. Figures always come from the buckets themselves.
    fn sigma(self) -> f32 {
        match self {
            Range::Live => wave::LIVE,
            Range::Hour => 0.,
            Range::Day => 1.2,
            Range::Week | Range::Month => 0.8,
        }
    }

    pub fn note(self) -> &'static str {
        match self {
            Range::Live => "",
            Range::Hour => "1-minute averages",
            Range::Day => "5-minute averages",
            Range::Week => "hourly averages",
            Range::Month => "4-hour averages",
        }
    }
}

/// A stretch of stored history, as average bytes per second.
pub struct Past {
    pub from: i64,
    pub step: i64,
    pub count: usize,
    /// `None` until the service answers for the first time.
    pub bars: Option<Vec<Bytes>>,
    /// What the whole stretch adds up to.
    pub total: Bytes,
    asked: i64,
}

impl Past {
    pub fn new(r: Range, now: i64) -> Option<Self> {
        let (step, count, _) = r.shape();
        // Whole buckets, so a bar never mixes two of them. The last one is still filling.
        let to = now - now.rem_euclid(step) + step;
        (r != Range::Live).then_some(Self { from: to - step * count as i64, step, count, bars: None, total: Bytes::default(), asked: now })
    }

    pub fn ask(&self, request: u32, app: Option<AppId>) -> ToService {
        ToService::History { request, from: self.from, to: self.from + self.step * self.count as i64, buckets: self.count as u16, app }
    }

    pub fn fill(&mut self, buckets: Vec<Bytes>) {
        let last = buckets.len().saturating_sub(1);
        let started = self.from + self.step * last as i64;
        self.total = buckets.iter().fold(Bytes::default(), |a, b| Bytes { down: a.down.saturating_add(b.down), up: a.up.saturating_add(b.up) });
        self.bars = Some(buckets.into_iter().enumerate().map(|(i, b)| {
            let secs = if i == last { (self.asked - started).clamp(1, self.step) } else { self.step } as u64;
            Bytes { down: b.down / secs, up: b.up / secs }
        }).collect());
    }

    /// Shows the previous picture, moved to where it belongs, until the new one arrives.
    pub fn keep(&mut self, old: Past) {
        let shift = ((self.from - old.from) / self.step.max(1)).max(0) as usize;
        self.total = old.total;
        self.bars = old.bars.map(|b| b.into_iter().skip(shift).chain(std::iter::repeat(Bytes::default())).take(self.count).collect());
    }
}

/// Everything needed to draw one graph.
pub struct Plot {
    pub bars: Vec<Bytes>,
    /// Buckets from before the first sample. They are unknown, not zero, so nothing is drawn there.
    lead: usize,
    down: Curve,
    up: Curve,
    /// Buckets with blocked attempts, and how many.
    marks: Vec<(usize, u32)>,
    pub from: i64,
    pub step: i64,
    every: i64,
    peak: u64,
    /// Share of the height above the waterline.
    share: f32,
    live: bool,
}

impl Plot {
    fn new(bars: Vec<Bytes>, lead: usize, from: i64, range: Range) -> Self {
        let (step, _, every) = range.shape();
        let curve = |f: fn(&Bytes) -> u64| Curve::new(bars[lead..].iter().map(f), range.sigma());
        let (down_wave, up_wave) = (curve(|b| b.down), curve(|b| b.up));
        let (d, u) = (down_wave.peak(), up_wave.peak());
        let (down, up) = (nice(d), nice(u));
        let fits = |small: u64, big: u64, parts: u64| small.saturating_mul(parts) <= big;
        // Both sides keep one scale; only the line moves, to give the busier side the room.
        let side = |small, big| if fits(small, big, 3) { 0.75 } else if fits(small, big, 2) { 2. / 3. } else { 0.5 };
        let share = if u <= d { side(u, down) } else { 1. - side(d, up) };
        Self { lead, down: down_wave, up: up_wave, bars, marks: vec![], from, step, every, peak: down.max(up), share, live: range == Range::Live }
    }

    pub fn index(&self, at: i64) -> i64 {
        (at - self.from).div_euclid(self.step)
    }

    /// The waterline, and the height of one byte per second, in a plot whose waves have from `top` to `bottom`.
    fn level(&self, top: Pixels, bottom: Pixels) -> (Pixels, Pixels) {
        level(self.share, self.full(), top, bottom)
    }

    fn full(&self) -> f32 {
        self.peak as f32 / self.share.max(1. - self.share)
    }

    fn shape(&self) -> Shape {
        Shape { from: self.from.div_euclid(self.step) + self.lead as i64, down: self.down.clone(), up: self.up.clone(), share: self.share, full: self.full() }
    }

    pub fn time(&self, i: usize) -> i64 {
        self.from + self.step * i as i64
    }

    fn labels(&self, off: i64) -> Vec<(f32, String)> {
        let n = self.bars.len() as f32;
        if self.live {
            return (1..5).map(|m| (1. - m as f32 * 60. / n, format!("{m} min"))).collect();
        }
        let first = (self.from + off).div_euclid(self.every) * self.every + self.every - off;
        let to = self.time(self.bars.len());
        (first..to).step_by(self.every as usize)
            .map(|at| ((at - self.from) as f32 / (to - self.from) as f32, if self.every >= 86_400 { time::day(at, off) } else { time::clock(at, off) }))
            .filter(|(x, _)| *x > 0.04 && *x < 0.96).collect()
    }
}

fn level(share: f32, full: f32, top: Pixels, bottom: Pixels) -> (Pixels, Pixels) {
    let room = bottom - top - px(AXIS + 6.);
    ((top + room * share).round(), room / full)
}

impl Plot {
    fn mark(mut self, blocked: &[BlockedRow]) -> Self {
        let mut m = std::collections::BTreeMap::new();
        for b in blocked {
            if let Some(i) = usize::try_from(self.index(b.at)).ok().filter(|i| *i < self.bars.len()) {
                *m.entry(i).or_insert(0) += b.count;
            }
        }
        self.marks = m.into_iter().collect();
        self
    }
}

impl OrcaWire {
    /// The graph as it stands, worked out once: `drawn` is dropped whenever OrcaWire changes, and the
    /// pointer moving is not such a change.
    fn plot(&mut self) -> Option<Rc<Plot>> {
        if self.drawn.is_none() {
            let p = if let Some(p) = &self.past { Plot::new(p.bars.clone()?, 0, p.from, self.range) } else {
                let samples = &self.view().samples;
                let last = samples.back()?.unix_ms.div_euclid(1000);
                let lead = WINDOW.saturating_sub(samples.len());
                let mut bars = vec![Bytes::default(); lead];
                bars.extend(samples.iter().map(|s| s.total));
                Plot::new(bars, lead, last + 1 - WINDOW as i64, Range::Live)
            };
            self.drawn = Some(Rc::new(p.mark(&self.blocked)));
        }
        self.drawn.clone()
    }

    /// The hovered moment: its speeds, when it was, and how many attempts were blocked.
    pub fn hovered(&mut self) -> Option<(Bytes, String, u32)> {
        let (i, p) = (self.hover?, self.plot()?);
        if i < p.lead { return None }
        let at = p.time(i);
        let when = if p.live { match (p.bars.len() - 1).saturating_sub(i) { 0 => "now".into(), n => format!("{n} s ago") } } else { time::stamp(at, time::now(), time::offset()) };
        Some((*p.bars.get(i)?, when, p.marks.iter().find(|m| m.0 == i).map_or(0, |m| m.1)))
    }

    /// Redraws only what follows the pointer. GPUI joins all moves between two frames into one redraw.
    fn pointed(&mut self, hover: Option<usize>, drag: Option<(usize, usize)>, cx: &mut Context<Self>) {
        if self.drag != drag {
            App::notify(cx, self.graph.entity_id());
        }
        if self.hover.is_none() != hover.is_none() && self.range == Range::Live {
            App::notify(cx, self.graph.entity_id()); // The waves stand still under the pointer.
        }
        if (self.hover, self.drag) != (hover, drag) {
            (self.hover, self.drag) = (hover, drag);
            App::notify(cx, self.pointer.entity_id());
            // Nobody reads figures that change with every frame, and new text is the dearest thing to draw.
            if !std::mem::replace(&mut self.reading, true) {
                cx.spawn(async move |this, cx| {
                    cx.background_executor().timer(READ).await;
                    let _ = this.update(cx, |w, cx| {
                        w.reading = false;
                        App::notify(cx, w.readout.entity_id());
                    });
                }).detach();
            }
        }
    }

    /// Waves, scale and range choices: all that stays put under a moving pointer.
    pub fn graph(&mut self, t: Theme, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let ranges = [("5 min", Range::Live), ("1 hour", Range::Hour), ("24 hours", Range::Day), ("7 days", Range::Week)];
        let wire = crate::glide::tabs("range", ranges.iter().position(|r| r.1 == self.range), window, cx);
        let choices = div().absolute().top(px(2.)).right(px(PAD - 8.)).h(px(26.)).flex().text_size(px(12.)).children(ranges.map(|(n, r)|
            gliding(n, n, self.range == r, &wire, self.keys, t).px(px(8.)).on_click(cx.listener(move |w, _, _, cx| w.set_range(r, cx)))));
        let Some(p) = self.plot() else { return div().relative().size_full().bg(t.behind(t.plot)).child(choices).into_any_element() };
        let at = |time| p.index(time).clamp(0, p.bars.len() as i64) as usize;
        let picked = self.drag.map(|(a, b)| (a.min(b), a.max(b) + 1)).or(self.span.map(|(a, b)| (at(a), at(b))));
        let waves = if p.live {
            let shape = p.shape();
            // Gone with the page, so coming back starts with the waves in place.
            let swell = window.use_keyed_state("swell", cx, |_, _| Swell::new(p.shape()));
            let pace = if self.hover.is_some() || self.drag.is_some() || !motion::front(window) || !motion::drifts(window) { Pace::Exact } else if self.frozen.is_some() { Pace::Hold } else { Pace::Glide };
            swell.update(cx, |s, cx| {
                s.follow(shape, pace);
                s.show(window, cx)
            })
        } else {
            (p.shape(), 0.)
        };
        div().relative().size_full().bg(t.behind(t.plot)).children(frame(&p, self.range, t))
            .child(canvas(|_, _, _| (), move |b, _, w, _| waterline(b, &p, &waves, picked, t, w)).absolute().size_full())
            .child(choices).into_any_element()
    }

    /// The line at the pointer and everything a hand can do with it, in a view above the graph's waves.
    pub fn pointer(&mut self, t: Theme, _: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let Some(p) = self.plot() else { return div().into_any_element() };
        let (me, hover) = (cx.entity().downgrade(), self.hover.filter(|_| self.drag.is_none()));
        canvas(|b, w, _| w.insert_hitbox(b, HitboxBehavior::Normal), move |b, hit, w, _| {
            let n = p.bars.len();
            let step = b.size.width / n as f32;
            if let Some(i) = hover.filter(|i| (p.lead..n).contains(i)) {
                let x = (b.origin.x + step * (i as f32 + 0.5)).round();
                w.paint_quad(fill(Bounds::new(point(x, b.origin.y), size(px(1.), b.size.height - px(AXIS))), t.text));
                let (mid, unit) = p.level(b.origin.y, b.bottom());
                // On the crest as drawn, which is smoothed; the figures are the exact ones.
                let at = (i - p.lead) as f32 + 0.5;
                let (down, up) = (p.down.value(at), p.up.value(at));
                for (v, y, ink) in [(down, mid - unit * down, t.down), (up, mid + px(1.) + unit * up, t.up)] {
                    if v > 0. {
                        let dot = Bounds::centered_at(point(x + px(0.5), y), size(px(DOT), px(DOT)));
                        w.paint_quad(quad(dot, px(DOT / 2.), ink, px(1.5), t.ground, BorderStyle::Solid));
                    }
                }
            }
            w.set_cursor_style(CursorStyle::Crosshair, &hit);
            let index = move |at: Pixels| (((at - b.origin.x) / step).max(0.) as usize).min(n - 1);
            let (who, h) = (me.clone(), hit.clone());
            // Listening on the window keeps a drag going outside the graph.
            w.on_mouse_event(move |e: &MouseMoveEvent, phase, w, cx| if phase.bubble() {
                let over = h.is_hovered(w).then(|| index(e.position.x));
                let _ = who.update(cx, |s, cx| {
                    let drag = s.drag.filter(|_| e.pressed_button == Some(MouseButton::Left)).map(|(a, _)| (a, index(e.position.x)));
                    s.pointed(over, drag, cx);
                });
            });
            let (who, h) = (me.clone(), hit);
            w.on_mouse_event(move |e: &MouseDownEvent, phase, w, cx| if phase.bubble() && e.button == MouseButton::Left && h.is_hovered(w) {
                let i = index(e.position.x);
                let _ = who.update(cx, |s, cx| s.pointed(s.hover, Some((i, i)), cx));
            });
            w.on_mouse_event(move |e: &MouseUpEvent, phase, _, cx| if phase.bubble() && e.button == MouseButton::Left {
                let _ = me.update(cx, |s, cx| if let Some((a, z)) = s.drag.take() {
                    // A click without a drag clears the choice.
                    s.set_span((a != z).then(|| (p.time(a.min(z)), p.time(a.max(z) + 1))), cx);
                });
            });
        }).size_full().into_any_element()
    }

    /// A graph without interaction, for one app.
    pub fn still(past: Option<&Past>, range: Range, t: Theme) -> gpui::Div {
        let d = div().relative().w_full().flex_none().bg(t.behind(t.plot));
        let Some((bars, past)) = past.and_then(|p| Some((p.bars.clone()?, p))) else { return d };
        let p = Plot::new(bars, 0, past.from, range);
        let labels = frame(&p, range, t);
        let sum = |glyph, ink, word, v| div().flex().items_center().gap(px(4.)).child(icon(glyph, 12., ink)).child(small(t, format!("{word} {}", human(v))));
        let waves = (p.shape(), 0.);
        d.child(canvas(|_, _, _| (), move |b, _, w, _| waterline(b, &p, &waves, None, t, w)).size_full()).children(labels)
            .child(div().absolute().top(px(9.)).right(px(PAD)).flex().gap(px(16.))
                .child(sum("arrow-down", t.down, "Downloaded", past.total.down)).child(sum("arrow-up", t.up, "Uploaded", past.total.up)))
    }
}

/// A pointer going over the graph, to measure what that costs. Moves posted from outside will not do:
/// Windows reports the pointer as gone after each, and GPUI then redraws everything.
pub fn sweep(cx: &mut Context<OrcaWire>) {
    cx.spawn(async move |this, cx| for n in 0.. {
        cx.background_executor().timer(Duration::from_millis(8)).await;
        if this.update(cx, |w, cx| { w.pointed(Some(n * 2 % WINDOW), None, cx) }).is_err() { break }
    }).detach();
}

/// The scale and the time axis.
fn frame(p: &Plot, range: Range, t: Theme) -> Vec<AnyElement> {
    let scale = format!("{}/s", round(p.peak));
    let scale = match range {
        // The width of the bell at half its height.
        Range::Live => format!("{scale}, smoothed over {:.0} s", wave::LIVE * 2.355),
        r if r.sigma() > 0. => format!("{scale}, {}, smoothed", r.note()),
        r => format!("{scale}, {}", r.note()),
    };
    let label = div().absolute().left(px(PAD)).top(px(9.)).flex().items_center().gap(px(16.)).child(small(t, scale))
        .when(!p.marks.is_empty(), |d| d.child(div().flex().items_center().gap(px(4.)).child(icon("prohibit", 12., t.blocked)).child(small(t, "Blocked"))));
    let mut out = vec![label.into_any_element()];
    out.extend(p.labels(time::offset()).into_iter().map(|(x, s)| div().absolute().bottom(px(3.)).left(gpui::relative(x)).w(px(0.)).flex().justify_center()
        .child(small(t, s).flex_none().whitespace_nowrap()).into_any_element()));
    out
}

/// One smoothed curve per direction, on the scale of its own crests. Everything is in one
/// layer, because otherwise GPUI compares each rectangle with all the others to find out what overlaps. Gliding
/// waves come with how many buckets they are behind; whatever belongs to a moment moves with them.
fn waterline(b: Bounds<Pixels>, p: &Plot, (waves, lag): &(Shape, f32), picked: Option<(usize, usize)>, t: Theme, window: &mut Window) {
    let top = b.origin.y + px(TOP);
    let (mid, unit) = level(waves.share, waves.full, top, b.bottom());
    let step = b.size.width / p.bars.len() as f32;
    let left = b.origin.x + step * *lag;
    let x = |i: usize| (left + step * i as f32).round().min(b.right());
    let middle = |i: usize| left + step * (i as f32 + 0.5);
    window.paint_layer(b, |w| {
        let mut block = |x0, y0, x1, y1, c: Hsla| w.paint_quad(fill(Bounds::from_corners(point(x0, y0), point(x1, y1)), c));
        let foot = b.bottom() - px(AXIS);
        if let Some((a, z)) = picked {
            block(x(a), top, x(z), foot, t.pressed);
            block(x(a), top, x(a) + px(1.), foot, t.edge);
            block(x(z) - px(1.), top, x(z), foot, t.edge);
        }
        let mut line = |y: Pixels, c| block(b.origin.x, y.round(), b.right(), y.round() + px(1.), c);
        for f in [0.5, 1.] {
            let h = unit * p.peak as f32 * f;
            // While the scale changes, a line may have no room yet.
            if p.share >= 0.5 && mid - h > top - px(1.) { line(mid - h, t.line) }
            if p.share <= 0.5 && mid + h < foot { line(mid + h, t.line) }
        }
        // Whatever is left of the first sample is unknown, so neither waves nor waterline go there.
        let first = if p.lead > 0 { p.lead as f32 + lag } else { 0. };
        let b = Bounds::from_corners(point((b.origin.x + step * first).min(b.right()), b.origin.y), b.bottom_right());
        let part = ((p.from.div_euclid(p.step) - waves.from) as f32 + first - lag, p.bars.len() as f32 - first);
        wave::paint_part(b, mid, unit, false, &waves.down, part, t.down, t.down_deep, w);
        wave::paint_part(b, mid + px(1.), unit, true, &waves.up, part, t.up, t.up_deep, w);
        let mut block = |x0, y0, x1, y1, c: Hsla| w.paint_quad(fill(Bounds::from_corners(point(x0, y0), point(x1, y1)), c));
        block(b.origin.x, mid, b.right(), mid + px(1.), t.text);
        for &(i, _) in &p.marks {
            // Between the lowest wave and the times.
            let x = (middle(i) - px(2.)).round();
            block(x, foot - px(4.), x + px(4.), foot + px(4.), t.blocked);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn past_covers_whole_buckets_and_divides_fairly() {
        let mut p = Past::new(Range::Hour, 10_030).unwrap();
        assert_eq!((p.from, p.step, p.count), (10_080 - 3_600, 60, 60));
        p.fill(vec![Bytes { down: 6_000, up: 60 }; 60]);
        let bars = p.bars.as_ref().unwrap();
        // The last minute is 10 seconds old, so its bytes are spread over 10 seconds, not 60.
        assert_eq!((bars[0], bars[59]), (Bytes { down: 100, up: 1 }, Bytes { down: 600, up: 6 }));
        let mut next = Past::new(Range::Hour, 10_090).unwrap();
        next.keep(p);
        assert_eq!(next.bars.unwrap()[58].down, 600);
        assert_eq!(next.total, Bytes { down: 360_000, up: 3_600 }); // Bytes, not rates.
        assert!(Past::new(Range::Live, 0).is_none());
    }

    #[test]
    fn the_line_moves_but_the_scale_is_shared() {
        let plot = |down, up| Plot::new(vec![Bytes { down, up }], 0, 0, Range::Live);
        assert_eq!((plot(3_000_000, 900_000).share, plot(3_000_000, 900_000).peak), (0.75, 3_000_000));
        assert_eq!(plot(3_000_000, 1_200_000).share, 2. / 3.);
        assert_eq!(plot(3_000_000, 2_000_000).share, 0.5);
        // Whatever the share, the smaller side still fits under its part of the height.
        for (d, u) in [(3_000_000, 1_000_000), (2_900_000, 1_499_999), (100, 90), (70_000, 3_000_000), (0, 0)] {
            let p = plot(d, u);
            let unit = p.share.max(1. - p.share) / p.peak as f32;
            assert!(d as f32 * unit <= p.share + 1e-4 && u as f32 * unit <= 1. - p.share + 1e-4, "{d} {u}");
        }
        assert_eq!(plot(10_000, 5_000_000).share, 0.25);
    }

    #[test]
    fn the_scale_follows_the_wave_and_the_figures_stay_exact() {
        let mut bars = vec![Bytes::default(); 300];
        bars[200].down = 3_000_000;
        let p = Plot::new(bars.clone(), 0, 0, Range::Live);
        assert!(p.bars == bars && p.peak == nice(p.down.peak()) && p.peak < 3_000_000);
        // Unknown is not zero: the wave starts at the first sample, at its full height.
        let p = Plot::new([vec![Bytes::default(); 290], vec![Bytes { down: 500, up: 0 }; 10]].concat(), 290, 0, Range::Live);
        assert!((p.down.value(0.) - 500.).abs() < 0.01);
        // An hour is not smoothed.
        assert_eq!(Plot::new(bars, 0, 0, Range::Hour).down.value(200.5), 3_000_000.);
    }

    #[test]
    fn blocked_attempts_are_marked_in_their_own_second() {
        let row = |at, count| BlockedRow { at, app: 1, remote: Remote { addr: [203, 0, 113, 1].into(), port: 443, host: None, country: None }, reason: BlockReason::UserRule, count };
        let p = Plot::new(vec![Bytes::default(); 10], 0, 100, Range::Live).mark(&[row(110, 9), row(109, 1), row(103, 2), row(103, 4), row(99, 9)]);
        assert_eq!(p.marks, [(3, 6), (9, 1)]);
    }

    #[test]
    fn axis_labels_sit_on_local_round_times() {
        let p = Plot::new(vec![Bytes::default(); 288], 0, 1_709_209_800, Range::Day);
        let l: Vec<String> = p.labels(3_600).into_iter().map(|l| l.1).collect();
        assert_eq!(l, ["16:00", "20:00", "00:00", "04:00", "08:00", "12:00"]);
    }
}
