//! Scroll bars. GPUI 0.2.2 has none. The bar lies in the margin right of a list, so it covers no text and
//! takes no room, and shows only while there is more than fits.
use crate::{theme::Theme, ui::PAD};
use gpui::{canvas, div, fill, point, prelude::*, px, size, Bounds, Div, HitboxBehavior, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, ScrollHandle, UniformListScrollHandle};
use std::cell::Cell;

const SHORTEST: f32 = 32.;
const GAP: f32 = 3.;

thread_local! {
    /// The bar being dragged, and how far below its top it was taken hold of. There is one mouse.
    static HELD: Cell<Option<(&'static str, f32)>> = const { Cell::new(None) };
    /// The bar under the pointer.
    static OVER: Cell<Option<&'static str>> = const { Cell::new(None) };
}

/// Where the thumb is on a track, and how far the content can move. In pixels.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Thumb {
    top: f32,
    len: f32,
    track: f32,
    max: f32,
}

impl Thumb {
    /// `offset` is how far the content is scrolled. `None` when everything fits.
    fn new(track: f32, seen: f32, max: f32, offset: f32) -> Option<Self> {
        if max < 1. || track < SHORTEST * 1.5 {
            return None;
        }
        let len = (track * seen / (seen + max)).max(SHORTEST);
        Some(Self { top: (track - len) * (offset / max).clamp(0., 1.), len, track, max })
    }

    /// How far to scroll for the thumb's top to be at `top`.
    fn offset(&self, top: f32) -> f32 {
        self.max * (top / (self.track - self.len)).clamp(0., 1.)
    }

    /// Where a press at `y` takes hold. Beside the thumb, its middle goes there first.
    fn grip(&self, y: f32) -> f32 {
        if (self.top..self.top + self.len).contains(&y) { y - self.top } else { self.len / 2. }
    }
}

/// A list or page with its bar. `inner` must fill what it gets and follow `handle`.
pub fn scrolled(name: &'static str, handle: &ScrollHandle, t: Theme, inner: impl IntoElement) -> Div {
    let handle = handle.clone();
    let measure = handle.clone();
    let thumb = move |b: Bounds<gpui::Pixels>, h: &ScrollHandle| Thumb::new(f32::from(b.size.height) - 2. * GAP, h.bounds().size.height.into(), h.max_offset().height.into(), (-h.offset().y).into());
    div().relative().flex_1().min_h_0().flex().flex_col().child(inner).child(
        // Comes after the list, so it sees this frame's sizes.
        canvas(move |b, w, _| thumb(b, &measure).map(|_| w.insert_hitbox(b, HitboxBehavior::BlockMouseExceptScroll)), move |b, hit, w, _| {
            let (Some(hit), Some(bar)) = (hit, thumb(b, &handle)) else { return };
            let view = w.current_view();
            let held = HELD.get().is_some_and(|h| h.0 == name);
            let wide = held || OVER.get() == Some(name);
            let width = if wide { 8. } else { 6. };
            let at = point(b.right() - px(width + 4.), b.top() + px(GAP + bar.top));
            w.paint_quad(fill(Bounds::new(at, size(px(width), px(bar.len))), if wide { t.muted } else { t.edge }).corner_radii(px(width / 2.)));

            let top = f32::from(b.top()) + GAP;
            let to = move |h: &ScrollHandle, y: f32| h.set_offset(point(h.offset().x, px(-bar.offset(y))));
            let (h, over) = (handle.clone(), hit.clone());
            w.on_mouse_event(move |e: &MouseDownEvent, phase, w, cx| if phase.bubble() && e.button == MouseButton::Left && over.is_hovered(w) {
                let y = f32::from(e.position.y) - top;
                let grip = bar.grip(y);
                HELD.set(Some((name, grip)));
                to(&h, y - grip);
                cx.stop_propagation();
                cx.notify(view);
            });
            // Listening on the window keeps a drag going beside the bar.
            w.on_mouse_event(move |e: &MouseMoveEvent, phase, w, cx| if phase.capture() {
                if let Some((_, grip)) = HELD.get().filter(|h| h.0 == name) {
                    if e.pressed_button == Some(MouseButton::Left) {
                        to(&handle, f32::from(e.position.y) - top - grip);
                        cx.stop_propagation();
                    } else {
                        HELD.set(None);
                    }
                    cx.notify(view);
                }
                let now = hit.is_hovered(w);
                if now != (OVER.get() == Some(name)) {
                    OVER.set(now.then_some(name));
                    cx.notify(view);
                }
            });
            w.on_mouse_event(move |e: &MouseUpEvent, phase, _, cx| if phase.capture() && e.button == MouseButton::Left && HELD.get().is_some_and(|h| h.0 == name) {
                HELD.set(None);
                cx.stop_propagation();
                cx.notify(view);
            });
        }).absolute().top_0().bottom_0().right_0().w(px(PAD - 4.)))
}

/// The same for a list whose rows all have one height.
pub fn listed(name: &'static str, handle: &UniformListScrollHandle, t: Theme, inner: impl IntoElement) -> Div {
    let base = handle.0.borrow().base_handle.clone();
    scrolled(name, &base, t, inner)
}

/// A list without a marked row, which the arrow and page keys scroll when it has the focus.
pub fn keyed(name: &'static str, handle: &UniformListScrollHandle, ring: bool, t: Theme, inner: impl IntoElement) -> gpui::Stateful<Div> {
    let base = handle.0.borrow().base_handle.clone();
    scrolled(name, &base, t, inner).id(name).tab_index(0).border_1().border_color(gpui::transparent_black()).when(ring, |d| d.focus(move |s| s.border_color(t.accent)))
        .on_key_down(move |e, window, cx| if !e.keystroke.modifiers.modified() && crate::detail::scroll_by(&base, &e.keystroke.key) {
            cx.stop_propagation();
            window.refresh();
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_bar_when_everything_fits() {
        assert_eq!(Thumb::new(400., 400., 0., 0.), None);
        assert_eq!(Thumb::new(20., 20., 900., 0.), None, "no room to draw one");
    }

    #[test]
    fn the_thumb_shows_how_much_is_seen_and_where() {
        let t = |offset| Thumb::new(400., 400., 1_200., offset).unwrap();
        assert_eq!((t(0.).top, t(0.).len), (0., 100.));
        assert_eq!((t(600.).top, t(1_200.).top), (150., 300.));
        assert_eq!(t(9_000.).top, 300., "a list that just got shorter");
        assert_eq!(Thumb::new(400., 400., 90_000., 0.).unwrap().len, SHORTEST);
    }

    #[test]
    fn dragging_reaches_both_ends_and_a_press_does_not_jump() {
        let t = Thumb::new(400., 400., 90_000., 45_000.).unwrap();
        assert_eq!((t.offset(-50.), t.offset(400.)), (0., 90_000.));
        let y = t.top + 10.;
        assert!((t.offset(y - t.grip(y)) - 45_000.).abs() < 1.);
        // Beside the thumb, its middle comes to the pointer.
        assert_eq!(t.grip(0.), SHORTEST / 2.);
    }
}
