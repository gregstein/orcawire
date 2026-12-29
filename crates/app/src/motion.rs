//! Movement that costs nothing at rest. A `Value` says where something is at any moment, and `show` reads it
//! while drawing and asks for one more frame only if it has not arrived yet. So nothing has to be stopped: a view
//! that is no longer drawn, because its page, its window or the movement is gone, asks for no more frames.
//!
//! ```ignore
//! self.knob.to(1., Duration::from_millis(160), motion::out); // where it changes; from wherever it is now
//! let x = self.knob.show(motion::BRIEF, window, cx);         // where it is drawn
//! ```
//! Every frame redraws the view that asked and replays the whole window, so views in one window share frames.
use crate::popup;
use gpui::{App, EntityId, Window};
use std::{cell::RefCell, collections::HashMap, time::{Duration, Instant}};
use windows_sys::Win32::Foundation::{HWND, RECT};
use windows_sys::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_CLOAKED, DWMWA_EXTENDED_FRAME_BOUNDS};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

/// Frames a second for a short answer to something the user did.
pub const BRIEF: u32 = 30;
/// Frames a second for what drifts slowly and never stops for long. The graph moves under four pixels a second, so
/// this is half a pixel a frame. On the PC it was chosen on, each frame of the traffic page takes 0.4% of a core.
pub const DRIFT: u32 = 6;

/// How often a window nobody can see is drawn, however much moves in it.
const UNSEEN: Duration = Duration::from_secs(1);

pub type Ease = fn(f32) -> f32;

pub fn linear(t: f32) -> f32 {
    t
}

/// Starts at full speed and settles: for whatever answers the user.
pub fn out(t: f32) -> f32 {
    1. - (1. - t).powi(3)
}

/// Starts and ends gently: for what moves by itself.
pub fn in_out(t: f32) -> f32 {
    t * t * (3. - 2. * t)
}

/// A number on its way to where it should be.
#[derive(Clone, Copy, Debug)]
pub struct Value {
    from: f32,
    to: f32,
    since: Instant,
    time: Duration,
    ease: Ease,
}

impl Value {
    pub fn new(v: f32) -> Self {
        Self { from: v, to: v, since: Instant::now(), time: Duration::ZERO, ease: linear }
    }

    /// Sets off for `to` from wherever it is now. Being on the way there already changes nothing.
    pub fn to(&mut self, to: f32, time: Duration, ease: Ease) {
        if self.to != to {
            self.leave(to, if on() { time } else { Duration::ZERO }, ease, Instant::now());
        }
    }

    /// Is there at once.
    pub fn jump(&mut self, v: f32) {
        *self = Self::new(v);
    }

    fn leave(&mut self, to: f32, time: Duration, ease: Ease, now: Instant) {
        *self = Self { from: self.at(now), to, since: now, time, ease };
    }

    fn at(&self, now: Instant) -> f32 {
        let gone = now.saturating_duration_since(self.since);
        if gone >= self.time { return self.to }
        self.from + (self.to - self.from) * (self.ease)(gone.as_secs_f32() / self.time.as_secs_f32())
    }

    pub fn now(&self) -> f32 {
        self.at(Instant::now())
    }

    pub fn moving(&self) -> bool {
        self.from != self.to && self.since.elapsed() < self.time
    }

    /// Where it is, for the view being drawn, which is drawn again `fps` times a second until it has arrived.
    pub fn show(&mut self, fps: u32, window: &Window, cx: &mut App) -> f32 {
        if self.moving() {
            if !on() {
                self.jump(self.to);
            } else {
                again(fps, window, cx);
            }
        }
        self.now()
    }
}

/// Whether Windows shows animations (Settings, Accessibility, Visual effects). Asked each time, so a change
/// counts from the next frame on; it takes well under a microsecond.
pub fn on() -> bool {
    let mut on = 1i32;
    // SAFETY: fills a BOOL we own.
    unsafe { SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, (&raw mut on).cast(), 0) };
    on != 0
}

/// Draws the view being drawn once more, one frame from now. For anything a `Value` does not fit.
pub fn again(fps: u32, window: &Window, cx: &mut App) {
    let (h, view, now) = (popup::handle(window), window.current_view(), Instant::now());
    let unseen = !seen(window);
    CLOCKS.with_borrow_mut(|all| {
        let c = all.entry(h).or_default();
        let every = Duration::from_secs(1) / fps.max(1);
        c.beats.ask(view, if unseen { every.max(UNSEEN) } else { every }, now);
        wake(h, c, now, cx);
    });
}

/// Whether what moves by itself may: someone can see the window, and the PC is not running on its battery.
pub fn drifts(window: &Window) -> bool {
    // Declared here, because turning on another windows-sys feature would rebuild all of GPUI.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemPowerStatus(status: *mut [u8; 12]) -> i32;
    }
    let mut status = [255u8; 12];
    // SAFETY: SYSTEM_POWER_STATUS is 12 bytes, which we own. Its first says whether the PC is plugged in: 0 is no.
    unsafe { GetSystemPowerStatus((&raw mut status).cast()) };
    status[0] != 0 && seen(window)
}

/// Whether the user is in this window. A window left open beside another costs less if it only moves with the data.
pub fn front(window: &Window) -> bool {
    // SAFETY: only reads.
    unsafe { GetForegroundWindow() as isize == popup::handle(window) }
}

/// Whether anyone can see the window. What drifts by itself need not set off while nobody can.
pub fn seen(window: &Window) -> bool {
    thread_local! {
        static LOOKED: RefCell<HashMap<isize, (Instant, bool)>> = RefCell::default();
    }
    let (h, now) = (popup::handle(window), Instant::now());
    LOOKED.with_borrow_mut(|all| {
        // A little early, so that asking once a second gets a fresh answer.
        all.retain(|_, l| now - l.0 < UNSEEN * 9 / 10);
        all.entry(h).or_insert_with(|| (now, !unseen(h))).1
    })
}

/// The frames of one window.
#[derive(Default)]
struct Clock {
    beats: Beats<EntityId>,
    /// The timer under way and when it ends. Dropping it cancels it.
    timer: Option<(Instant, gpui::Task<()>)>,
}

thread_local! {
    /// By window. Everything here happens on the interface thread.
    static CLOCKS: RefCell<HashMap<isize, Clock>> = RefCell::default();
}

/// Makes sure that the timer ends when the first view is due.
fn wake(h: isize, c: &mut Clock, now: Instant, cx: &mut App) {
    let Some(due) = c.beats.first() else { return };
    if c.timer.as_ref().is_some_and(|t| t.0 <= due) { return }
    c.timer = Some((due, cx.spawn(async move |cx| {
        cx.background_executor().timer(due.saturating_duration_since(now)).await;
        let _ = cx.update(|cx| {
            let views = CLOCKS.with_borrow_mut(|all| {
                let Some(c) = all.get_mut(&h) else { return vec![] };
                c.timer = None;
                let now = Instant::now();
                let views = c.beats.beat(now);
                if c.beats.first().is_none() && views.is_empty() {
                    all.remove(&h);
                } else {
                    wake(h, c, now, cx);
                }
                views
            });
            views.iter().for_each(|v| cx.notify(*v));
            // On its own, GPUI looks at a window without input only a few times a second.
            popup::soon(h);
        });
    })));
}

struct Want<V> {
    view: V,
    due: Instant,
    every: Duration,
    waiting: bool,
}

/// Which views want to be drawn, and when.
struct Beats<V>(Vec<Want<V>>);

impl<V> Default for Beats<V> {
    fn default() -> Self {
        Self(vec![])
    }
}

impl<V: Copy + PartialEq> Beats<V> {
    fn ask(&mut self, view: V, every: Duration, now: Instant) {
        match self.0.iter_mut().find(|w| w.view == view) {
            // Asked for twice in one frame, or drawn for another reason meanwhile.
            Some(w) if w.waiting => (w.due, w.every) = (w.due.min(now + every), w.every.min(every)),
            Some(w) => {
                // Counted from when the last frame was due, so late timers do not slow it down.
                let due = w.due + every;
                *w = Want { view, due: if due > now && due <= now + every { due } else { now + every }, every, waiting: true };
            }
            None => self.0.push(Want { view, due: now + every, every, waiting: true }),
        }
    }

    fn first(&self) -> Option<Instant> {
        self.0.iter().filter(|w| w.waiting).map(|w| w.due).min()
    }

    /// The views to draw now. Those due soon come along, because a frame costs more than any one of them.
    fn beat(&mut self, now: Instant) -> Vec<V> {
        self.0.retain(|w| w.waiting || now < w.due + w.every * 2);
        self.0.iter_mut().filter(|w| w.waiting && w.due <= now + w.every / 2).map(|w| {
            // Early, it still counts as on time.
            (w.waiting, w.due) = (false, w.due.min(now));
            w.view
        }).collect()
    }
}

/// Whether the window is on another desktop or behind one other window. Windows wants it drawn all the same.
/// A see-through window in front can pass for a solid one; then things move once a second.
fn unseen(h: isize) -> bool {
    let get = |h: HWND, what: i32, to: *mut core::ffi::c_void, size: usize| unsafe { DwmGetWindowAttribute(h, what as u32, to, size as u32) } == 0;
    let cloaked = |h| {
        let mut on = 0u32;
        get(h, DWMWA_CLOAKED, (&raw mut on).cast(), 4) && on != 0
    };
    let frame = |h| {
        let mut r = RECT { left: 0, top: 0, right: 0, bottom: 0 };
        get(h, DWMWA_EXTENDED_FRAME_BOUNDS, (&raw mut r).cast(), size_of::<RECT>()).then_some(r)
    };
    let h = h as HWND;
    if cloaked(h) { return true }
    let Some(me) = frame(h) else { return false };
    let mut above = h;
    // Windows come and go while we look, so the walk has an end of its own.
    for _ in 0..500 {
        // SAFETY: only reads; a stale handle gives null or false.
        unsafe {
            above = GetWindow(above, GW_HWNDPREV);
            if above.is_null() { break }
            if IsWindowVisible(above) == 0 || IsIconic(above) != 0 || GetWindowLongPtrW(above, GWL_EXSTYLE) as u32 & (WS_EX_LAYERED | WS_EX_TRANSPARENT) != 0 { continue }
        }
        if frame(above).is_some_and(|r| r.left <= me.left && r.top <= me.top && r.right >= me.right && r.bottom >= me.bottom) && !cloaked(above) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn easing_starts_at_nothing_and_ends_whole() {
        for f in [linear as Ease, out, in_out] {
            assert_eq!((f(0.), f(1.)), (0., 1.));
            assert!((1..=100).all(|i| f(i as f32 / 100.) >= f((i - 1) as f32 / 100.)));
        }
    }

    #[test]
    fn a_value_arrives_and_can_turn_round_without_a_jump() {
        let t = Instant::now();
        let mut v = Value::new(10.);
        assert_eq!(v.at(t), 10.);
        v.leave(20., 100 * MS, out, t);
        assert_eq!((v.at(t), v.at(t + 100 * MS), v.at(t + 900 * MS)), (10., 20., 20.));
        let half = v.at(t + 50 * MS);
        v.leave(0., 100 * MS, linear, t + 50 * MS);
        assert_eq!((v.at(t + 50 * MS), v.at(t + 100 * MS), v.at(t + 150 * MS)), (half, half / 2., 0.));
        v.leave(5., Duration::ZERO, linear, t + 60 * MS); // As with animations off.
        assert_eq!(v.at(t + 60 * MS), 5.);
        assert!(!Value::new(3.).moving());
    }

    #[test]
    fn nothing_is_drawn_unless_asked_for() {
        let t = Instant::now();
        let mut b = Beats::default();
        assert!(b.first().is_none() && b.beat(t).is_empty());
        b.ask(1, 50 * MS, t);
        b.ask(1, 50 * MS, t + 20 * MS); // Drawn for another reason: no second frame.
        assert_eq!(b.first(), Some(t + 50 * MS));
        assert_eq!(b.beat(t + 50 * MS), [1]);
        assert!(b.first().is_none());
        assert!(b.beat(t + 500 * MS).is_empty() && b.0.is_empty());
    }

    #[test]
    fn late_timers_do_not_slow_it_down_and_views_share_frames() {
        let t = Instant::now();
        let mut b = Beats::default();
        b.ask(1, 50 * MS, t);
        b.beat(t + 57 * MS);
        b.ask(1, 50 * MS, t + 57 * MS);
        assert_eq!(b.first(), Some(t + 100 * MS));
        // After a long stop it starts anew instead of catching up.
        b.beat(t + 900 * MS);
        b.ask(1, 50 * MS, t + 900 * MS);
        assert_eq!(b.first(), Some(t + 950 * MS));
        // Due 30 ms later, the slower one comes along.
        b.ask(2, 80 * MS, t + 900 * MS);
        assert_eq!(b.beat(t + 950 * MS), [1, 2]);
    }
}
