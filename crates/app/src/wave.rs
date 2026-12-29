//! Traffic drawn as swell: the buckets, averaged with their neighbours, and one smooth curve through the result.
use crate::motion::{self, Value};
use gpui::{fill, linear_color_stop, linear_gradient, point, px, App, Background, Bounds, Hsla, Pixels, Rgba, Window};
use std::time::Duration;

/// How far the smoothing of the live graphs reaches, as the standard deviation in seconds.
pub const LIVE: f32 = 2.5;

/// How many buckets on either side count towards one: the bell is cut off at three standard deviations.
pub fn reach(sigma: f32) -> usize {
    (sigma * 3.) as usize
}

/// Each value averaged with its neighbours under a bell curve. Beyond the first and last value nothing is
/// known, so there the weights are shared among those that exist, and nothing is pulled towards zero.
fn smooth(values: &[u64], sigma: f32) -> Vec<f32> {
    let bell: Vec<f64> = (0..=reach(sigma)).map(|d| if d == 0 { 1. } else { (-0.5 * (d as f64 / sigma as f64).powi(2)).exp() }).collect();
    (0..values.len()).map(|i| {
        let near = i.saturating_sub(bell.len() - 1)..(i + bell.len()).min(values.len());
        let (sum, all) = near.fold((0., 0.), |(sum, all), k| (sum + bell[k.abs_diff(i)] * values[k] as f64, all + bell[k.abs_diff(i)]));
        (sum / all) as f32
    }).collect()
}

/// A monotone cubic (Fritsch and Butland, 1984). It passes through every value, keeps between neighbouring
/// values, so it adds no crest of its own, and stays flat where the values are.
#[derive(Clone)]
pub struct Curve {
    at: Vec<f32>,
    slope: Vec<f32>,
    top: f32,
}

impl Curve {
    pub fn new(values: impl Iterator<Item = u64>, sigma: f32) -> Self {
        Self::through(smooth(&values.collect::<Vec<_>>(), sigma))
    }

    fn through(at: Vec<f32>) -> Self {
        let slope = (0..at.len()).map(|i| {
            if i == 0 || i + 1 == at.len() { return 0. }
            let (a, b) = (at[i] - at[i - 1], at[i + 1] - at[i]);
            if a * b > 0. { 2. * a / (a + b) * b } else { 0. }
        }).collect();
        let top = at.iter().copied().fold(0., f32::max);
        Self { at, slope, top }
    }

    /// The highest crest, for the scale.
    pub fn peak(&self) -> u64 {
        self.top.ceil() as u64
    }

    /// The value at `x`, counted in buckets from the left edge: bucket `i` has its middle at `i + 0.5`.
    pub fn value(&self, x: f32) -> f32 {
        let (Some(last), x) = (self.at.len().checked_sub(1), x - 0.5) else { return 0. };
        if x <= 0. { return self.at[0] }
        if x >= last as f32 { return self.at[last] }
        let (i, t) = (x as usize, x.fract());
        let (a, b) = (self.at[i], self.at[i + 1]);
        let (t2, t3) = (t * t, t * t * t);
        let v = a + (b - a) * (3. * t2 - 2. * t3) + self.slope[i] * (t3 - 2. * t2 + t) + self.slope[i + 1] * (t3 - t2);
        v.clamp(a.min(b), a.max(b))
    }

    /// The lowest and highest value between `x0` and `x1`. Between two middles the curve never turns.
    fn span(&self, x0: f32, x1: f32) -> (f32, f32) {
        let (a, b) = (self.value(x0), self.value(x1));
        let middles = ((x0 - 0.5).ceil().max(0.) as usize)..(((x1 - 0.5).floor() + 1.).max(0.) as usize).min(self.at.len());
        self.at.get(middles).unwrap_or(&[]).iter().fold((a.min(b), a.max(b)), |(lo, hi), v| (lo.min(*v), hi.max(*v)))
    }
}

/// Both waves of one graph and the scale they are drawn on.
#[derive(Clone)]
pub struct Shape {
    /// Number of the first bucket. They are counted from any fixed moment, so that the same one keeps its number.
    pub from: i64,
    pub down: Curve,
    pub up: Curve,
    /// Share of the height above the waterline.
    pub share: f32,
    /// The bytes per second that would take the whole height.
    pub full: f32,
}

impl Shape {
    fn end(&self) -> i64 {
        self.from + self.down.at.len() as i64
    }

    /// `part` of the way from `was` to `is`, from bucket `from` on. The scale leaves room for the waves in between.
    fn between(was: &Shape, is: &Shape, part: f32, from: i64) -> Self {
        let mix = |a: f32, b: f32| a + (b - a) * part;
        let curve = |a: &Curve, b: &Curve| Curve::through((from..is.end()).map(|i| {
            let new = b.at.get((i - is.from) as usize);
            // What came after the last bucket known was drawn level with it.
            match a.at.get((i - was.from) as usize).or(a.at.last().filter(|_| i >= was.from)) {
                Some(&old) => mix(old, *new.unwrap_or(&old)),
                None => new.copied().unwrap_or_default(),
            }
        }).collect());
        let (down, up, share) = (curve(&was.down, &is.down), curve(&was.up, &is.up), mix(was.share, is.share));
        let full = mix(was.full, is.full).max(down.top / share).max(up.top / (1. - share));
        Self { from, down, up, share, full }
    }
}

/// What the waves do between one second and the next.
#[derive(Clone, Copy, PartialEq)]
pub enum Pace {
    Glide,
    /// Exactly as the figures say, for a pointer reading them. New seconds arrive at once.
    Exact,
    /// Stops wherever it is.
    Hold,
}

/// How long a second takes to come in. A little over one, so that the next is there before the waves have to stop.
const ARRIVE: Duration = Duration::from_millis(1_050);
/// The way to `Exact`: at most a few pixels.
const SETTLE: Duration = Duration::from_millis(150);

/// Live waves on their way left. A new second starts beyond the right edge and comes in over the next one, while the
/// crest it changes rises or sinks into its new shape.
pub struct Swell {
    was: Shape,
    is: Shape,
    /// How many buckets the picture is behind, and how much of the change from `was` to `is` has been made.
    lag: Value,
    part: Value,
    pace: Pace,
}

impl Swell {
    pub fn new(is: Shape) -> Self {
        Self { was: is.clone(), is, lag: Value::new(0.), part: Value::new(1.), pace: Pace::Glide }
    }

    /// Call it whenever the graph is drawn. `is` is only looked at when it has a new second.
    pub fn follow(&mut self, mut is: Shape, pace: Pace) {
        let new = is.end() - self.is.end();
        let before = std::mem::replace(&mut self.pace, pace);
        let flat = |s: &Shape| s.down.top + s.up.top == 0.;
        match pace {
            Pace::Glide if new == 0 => {
                self.lag.to(0., ARRIVE.mul_f32(self.lag.now()), motion::linear);
                self.part.to(1., ARRIVE.mul_f32(self.lag.now()), motion::out);
            }
            Pace::Glide if (1..=2).contains(&new) && !(flat(&is) && flat(&self.is)) => {
                // Near the left edge the waves would otherwise change as their neighbours leave.
                let n = reach(LIVE);
                if is.from > self.is.from && is.down.at.len() > 4 * n {
                    for (new, old) in [(&mut is.down, &self.is.down), (&mut is.up, &self.is.up)] {
                        let known = old.at.iter().skip((is.from - self.is.from) as usize);
                        new.at.iter_mut().zip(known).take(n).for_each(|(a, b)| *a = *b);
                        *new = Curve::through(std::mem::take(&mut new.at));
                    }
                }
                let lag = self.lag.now() + new as f32;
                self.go(is, lag, ARRIVE, motion::linear, motion::in_out);
            }
            Pace::Exact if new == 0 => if before != pace { self.go(is, self.lag.now(), SETTLE, motion::out, motion::out) },
            Pace::Hold if new == 0 => {
                self.lag.jump(self.lag.now());
                self.part.jump(self.part.now());
            }
            _ => *self = Self { pace, ..Self::new(is) },
        }
    }

    fn go(&mut self, is: Shape, lag: f32, time: Duration, slide: motion::Ease, rise: motion::Ease) {
        self.was = self.shape(self.lag.now(), self.part.now());
        self.is = is;
        self.lag.jump(lag);
        self.lag.to(0., time, slide);
        self.part.jump(0.);
        self.part.to(1., time, rise);
    }

    fn shape(&self, lag: f32, part: f32) -> Shape {
        if part >= 1. { return self.is.clone() }
        Shape::between(&self.was, &self.is, part, self.is.from.min(self.was.from.max(self.is.from - lag.ceil() as i64 - 1)))
    }

    /// The waves and how many buckets further right they belong, for the view being drawn.
    pub fn show(&mut self, window: &Window, cx: &mut App) -> (Shape, f32) {
        let (lag, part) = (self.lag.show(motion::DRIFT, window, cx), self.part.show(motion::DRIFT, window, cx));
        (self.shape(lag, part), lag)
    }
}

/// How thick the crest is, and how much of that is solid before it fades into the body.
const CREST: f32 = 2.;
const SOLID: f32 = 1.;
/// Neighbouring columns this close in height, in device pixels, are drawn as one.
const SAME: f32 = 0.2;
/// How far the top of the highest wave's body is from the crest's colour towards the deep one.
const BODY: f32 = 0.3;

fn mix(a: Hsla, b: Hsla, part: f32) -> Hsla {
    let (a, b) = (Rgba::from(a), Rgba::from(b));
    let m = |a: f32, b: f32| a + (b - a) * part;
    Rgba { r: m(a.r, b.r), g: m(a.g, b.g), b: m(a.b, b.b), a: m(a.a, b.a) }.into()
}

/// Draws `curve` across `b`, away from `base`: upwards, or downwards if `below`. `unit` is the height of one
/// byte per second.
///
/// The curve is cut into columns one device pixel wide. In such a column its edge is a straight line, and how much
/// of each pixel lies under a straight line is itself a straight ramp, so one gradient from clear to solid
/// gives exact smoothing. GPUI's own paths would need another pass over the window, with four samples a pixel.
/// Call it inside a layer.
pub fn paint(b: Bounds<Pixels>, base: Pixels, unit: Pixels, below: bool, curve: &Curve, crest: Hsla, deep: Hsla, w: &mut Window) {
    paint_part(b, base, unit, below, curve, (0., curve.at.len() as f32), crest, deep, w);
}

/// The same for a stretch of the curve: where it begins and how long it is, in buckets.
#[allow(clippy::too_many_arguments)]
pub fn paint_part(b: Bounds<Pixels>, base: Pixels, unit: Pixels, below: bool, curve: &Curve, (start, long): (f32, f32), crest: Hsla, deep: Hsla, w: &mut Window) {
    let scale = w.scale_factor();
    let device = |p: Pixels| f32::from(p) * scale;
    let (left, right, base) = (device(b.left()), device(b.right()), device(base).round());
    let (buckets, unit) = (long / (right - left).max(1.), device(unit));
    let (first, last) = (left.round() as i32, right.round() as i32);
    let body = mix(crest, deep, BODY);
    // From `far` to `near`, both measured from the waterline.
    let mut block = |x0: i32, x1: i32, far: f32, near: f32, ink: Background| if far > near {
        let (y0, y1) = if below { (base + near, base + far) } else { (base - far, base - near) };
        let at = |x: i32, y: f32| point(px(x as f32 / scale), px(y / scale));
        w.paint_quad(fill(Bounds::from_corners(at(x0, y0), at(x1, y1)), ink));
    };
    // The gradient starts at the crest and runs to the waterline.
    let fade = |from: Hsla, solid: f32, to: Hsla| linear_gradient(if below { 0. } else { 180. }, linear_color_stop(from, solid), linear_color_stop(to, 1.));
    let height = |x: i32| {
        let u = |x: i32| start + (x as f32 - left) * buckets;
        let (lo, hi) = curve.span(u(x), u(x + 1));
        (lo * unit, hi * unit)
    };
    // Where the smoothed edge begins and ends. Even a level edge needs a pixel for it.
    let edge = |(lo, hi): (f32, f32)| {
        let (middle, half) = ((lo + hi) / 2., (hi - lo).max(1.) / 2.);
        (middle + half, middle - half)
    };
    let mut runs: Vec<(i32, i32, (f32, f32))> = Vec::with_capacity((last - first).max(0) as usize);
    for x in first..last {
        let h = height(x);
        match runs.last_mut() {
            Some(r) if (r.2.0 - h.0).abs() < SAME && (r.2.1 - h.1).abs() < SAME => r.1 = x + 1,
            _ => runs.push((x, x + 1, h)),
        }
    }
    runs.retain(|r| r.2.1 > 0.02);
    // The body can take wider columns: the solid part of the crest hides where they start.
    let mut from = 0;
    while from < runs.len() {
        let (mut low, mut high, mut to) = (f32::MAX, f32::MIN, from);
        while to < runs.len() && (to == from || runs[to].0 == runs[to - 1].1) {
            let top = edge(runs[to].2).1;
            if high.max(top) - low.min(top) > SOLID * scale * 0.8 { break }
            (low, high, to) = (low.min(top), high.max(top), to + 1);
        }
        // One depth has one colour across the whole graph, so the body reads as one mass of water, not as columns.
        block(runs[from].0, runs[to - 1].1, low, 0., fade(mix(deep, body, (low / (curve.top * unit)).clamp(0., 1.)), 0., deep));
        from = to;
    }
    for (x0, x1, h) in runs {
        let (far, near) = edge(h);
        // Less than a pixel high, the edge would reach through the waterline, so its ramp is cut short there.
        block(x0, x1, far, near.max(0.), fade(crest.opacity(0.), 0., crest.opacity((far / (far - near)).min(1.))));
        let steep = (h.1 - h.0).hypot(1.);
        block(x0, x1, near, (near - CREST * scale * steep).max(0.), fade(crest, SOLID / CREST, crest.opacity(0.)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn curve(v: &[u64]) -> Curve {
        Curve::new(v.iter().copied(), 0.)
    }

    #[test]
    fn smoothing_keeps_what_was_steady_and_what_was_nothing() {
        for sigma in [0., 0.8, 1.2, LIVE] {
            assert!(smooth(&[700; 40], sigma).iter().all(|v| (v - 700.).abs() < 0.01), "{sigma}");
            let mut v = [0; 60];
            v[30] = 6_000;
            let s = smooth(&v, sigma);
            // The same bytes, only spread over the neighbours, and none of them beyond the reach.
            assert!((s.iter().sum::<f32>() - 6_000.).abs() < 0.1 && s.iter().all(|v| *v >= 0.), "{sigma}");
            assert!(s.iter().enumerate().all(|(i, v)| (*v == 0.) == (i.abs_diff(30) > reach(sigma))), "{sigma}");
            assert!(s.iter().all(|v| *v <= s[30]));
        }
        assert_eq!(smooth(&ROUGH, 0.), ROUGH.map(|v| v as f32));
        assert!(smooth(&[], LIVE).is_empty());
    }

    const ROUGH: [u64; 12] = [0, 0, 5, 900, 20, 21, 400, 400, 1_000, 999, 0, 70];

    #[test]
    fn it_passes_through_the_middle_of_every_bucket() {
        let c = curve(&ROUGH);
        for (i, v) in ROUGH.iter().enumerate() {
            assert!((c.value(i as f32 + 0.5) - *v as f32).abs() < 1e-3, "{i}");
        }
        // Level to both edges, where there is nothing to lead to.
        assert_eq!((c.value(0.), c.value(12.)), (0., 70.));
    }

    #[test]
    fn it_never_leaves_the_values_on_either_side_nor_turns_between_them() {
        let c = curve(&ROUGH);
        for (i, v) in ROUGH.windows(2).enumerate() {
            let (lo, hi) = (v[0].min(v[1]) as f32, v[0].max(v[1]) as f32);
            let mut before = v[0] as f32;
            for k in 0..=100 {
                let y = c.value(i as f32 + 0.5 + k as f32 / 100.);
                assert!((lo..=hi).contains(&y), "{i} {k}: {y}");
                assert!((y - before) * (v[1] as f32 - v[0] as f32) >= -0.01, "{i} {k}: turned");
                before = y;
            }
        }
    }

    fn shape(from: i64, v: &[u64]) -> Shape {
        let down = Curve::new(v.iter().copied(), LIVE);
        Shape { from, full: down.top.max(1.) / 0.75, up: Curve::new(v.iter().map(|v| v / 4), LIVE), down, share: 0.75 }
    }

    /// The wave `x` buckets after bucket 0.
    fn at(s: &Shape, x: f32) -> f32 {
        s.down.value(x - s.from as f32)
    }

    #[test]
    fn a_new_second_comes_in_without_a_jump_and_ends_where_the_figures_are() {
        let v: Vec<u64> = (0..90).map(|i| i * 7_919 % 1_000 * (i / 60 + 1)).collect();
        let mut s = Swell::new(shape(0, &v[..60]));
        for n in 1..=3 {
            let (lag, part) = (s.lag.now(), s.part.now());
            let before = s.shape(lag, part);
            s.follow(shape(n, &v[n as usize..60 + n as usize]), Pace::Glide);
            assert!(s.lag.moving() && s.lag.now() > lag + 0.99);
            let after = s.shape(lag + 1., 0.);
            // What is in sight ends where it ended before, and starts late enough to fill the left edge.
            assert!(after.from as f32 <= n as f32 - lag - 1.);
            for x in 0..600 {
                let x = n as f32 - 1. - lag + x as f32 / 10.;
                assert!((at(&before, x.max(before.from as f32 + 0.5)) - at(&after, x.max(before.from as f32 + 0.5))).abs() < 1., "{n} {x}");
            }
            // Never higher than the scale leaves room for.
            for p in 0..=20 {
                let m = s.shape(1. - p as f32 / 20., p as f32 / 20.);
                assert!(m.down.top <= m.full * m.share * 1.0001 && m.up.top <= m.full * (1. - m.share) * 1.0001);
            }
        }
        let (end, raw) = (s.shape(0., 1.), shape(3, &v[3..63]));
        assert!((20..600).all(|x| (at(&end, 3. + x as f32 / 10.) - at(&raw, 3. + x as f32 / 10.)).abs() < 1. || x < 10 * reach(LIVE)));
        // Under the pointer it is exact, left edge included, and new seconds arrive at once.
        s.follow(raw.clone(), Pace::Exact);
        assert_eq!(s.shape(0., 1.).down.at, raw.down.at);
        s.follow(shape(4, &v[4..64]), Pace::Exact);
        assert!(!s.lag.moving() && s.lag.now() == 0. && s.is.from == 4);
    }

    #[test]
    fn paused_waves_stand_still_and_idle_ones_never_set_off() {
        let mut s = Swell::new(shape(0, &[500; 60]));
        s.follow(shape(1, &[500; 60]), Pace::Glide);
        s.follow(shape(1, &[500; 60]), Pace::Hold);
        let stop = s.lag.now();
        assert!(!s.lag.moving() && !s.part.moving() && stop > 0.9);
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(s.lag.now(), stop);
        s.follow(shape(1, &[500; 60]), Pace::Glide);
        assert!(s.lag.moving());
        // After a gap there is nothing to glide from.
        s.follow(shape(40, &[500; 60]), Pace::Glide);
        assert!(!s.lag.moving() && s.lag.now() == 0.);
        let mut s = Swell::new(shape(0, &[0; 60]));
        s.follow(shape(1, &[0; 60]), Pace::Glide);
        assert!(!s.lag.moving());
    }

    #[test]
    fn nothing_stays_flat() {
        let c = curve(&[0, 0, 0, 8, 0, 0, 0]);
        for x in (0..=25).chain(45..=70) {
            assert_eq!(c.value(x as f32 / 10.), 0.);
        }
        assert_eq!(curve(&[]).span(0., 1.), (0., 0.));
        assert_eq!(curve(&[7]).span(0., 1.), (7., 7.));
    }

    #[test]
    fn one_second_keeps_its_height_however_narrow_the_column() {
        let mut v = [0; 300];
        v[150] = 1_000;
        let c = curve(&v);
        for width in [100, 299, 1_080, 2_560] {
            let u = 300. / width as f32;
            let top = (0..width).map(|x| c.span(x as f32 * u, (x + 1) as f32 * u).1).fold(0., f32::max);
            assert_eq!(top, 1_000., "{width}");
        }
    }
}
