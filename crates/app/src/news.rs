//! New changes to the PC, in a small window at the bottom right that goes away by itself. Off until the user wants it.
use crate::{popup, scene, theft::{glyph, line, title}, theme::Theme, tray, ui::*, undo::{label, offer}, OrcaWire, Page};
use crate::assets::icon;
use gpui::{canvas, div, prelude::*, px, AnyWindowHandle, App, Context, Div, FontWeight, Stateful, Subscription, WeakEntity, Window};
use orcawire_proto::*;
use std::{cell::Cell, rc::Rc, time::{Duration, Instant}};

const WIDTH: f32 = 380.;
/// Until its content has been measured.
const TALL: f32 = 160.;
/// Shown at once. The rest is counted.
const MOST: usize = 4;
/// Kept for the count.
const KEPT: usize = 200;
/// It stays this long after the last news, and as long as the pointer is on it.
const STAY: Duration = Duration::from_secs(10);

struct Open {
    window: AnyWindowHandle,
}

#[derive(Default)]
pub struct News {
    open: Option<Open>,
    /// Newest first.
    rows: Vec<Change>,
    /// Came while the pointer was on the window, where nothing may move.
    late: Vec<Change>,
    over: bool,
    until: Option<Instant>,
    /// The newest change that was ever shown. Older ones that grow are not news.
    last: i64,
    /// Goes up with everything that changes the window.
    turn: u64,
}

impl News {
    pub fn touch(&mut self) {
        self.turn += 1;
    }

    /// True when there is something to show.
    fn add(&mut self, rows: Vec<Change>, now: Instant) -> bool {
        let mut any = false;
        for c in rows {
            if let Some(old) = self.rows.iter_mut().chain(&mut self.late).find(|r| r.id == c.id) {
                any |= *old != c;
                *old = c;
            } else if c.id > self.last && !c.undone {
                self.last = c.id;
                if self.over { &mut self.late } else { &mut self.rows }.insert(0, c);
                self.until = Some(now + STAY);
                any = true;
            }
        }
        self.rows.truncate(KEPT);
        self.late.truncate(KEPT);
        self.turn += any as u64;
        any
    }

    /// For a look at it: these, and they stay.
    pub fn show(&mut self, rows: Vec<Change>) {
        self.add(rows, Instant::now() + Duration::from_secs(3_600));
    }

    fn hover(&mut self, over: bool, now: Instant) {
        self.over = over;
        if !over {
            let old = std::mem::take(&mut self.rows);
            self.rows = std::mem::take(&mut self.late);
            self.rows.extend(old);
            self.rows.truncate(KEPT);
            self.until = Some(now + STAY / 2);
        }
        self.turn += 1;
    }

    pub fn clear(&mut self) {
        self.rows.clear();
        self.late.clear();
        (self.over, self.until) = (false, None);
        self.turn += 1;
    }

    fn over_at(&self, now: Instant) -> bool {
        !self.over && self.until.is_none_or(|u| now >= u)
    }
}

struct Card {
    orcawire: WeakEntity<OrcaWire>,
    h: isize,
    tall: Rc<Cell<f32>>,
    turn: u64,
    _watch: [Subscription; 2],
}

impl Card {
    fn new(orcawire: WeakEntity<OrcaWire>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let h = popup::handle(window);
        popup::dress(h, *cx.global::<Theme>());
        let whole = orcawire.upgrade().expect("open while OrcaWire is");
        let watch = [
            cx.observe(&whole, |c, w, cx| {
                let turn = w.read(cx).news.turn;
                if turn != c.turn {
                    c.turn = turn;
                    cx.notify();
                    popup::soon(c.h);
                }
            }),
            cx.observe_global::<Theme>(|c, cx| {
                popup::outline(c.h, *cx.global::<Theme>());
                cx.notify();
            }),
        ];
        Self { orcawire, h, tall: Rc::default(), turn: 0, _watch: watch }
    }
}

/// Fits the window to its content, above the mini graph if that is in the way.
fn seat(h: isize, tall: f32, mini: Option<isize>, cx: &mut App) {
    cx.spawn(async move |_| {
        let area = popup::work_area(tray::main());
        if !popup::visible(h) {
            popup::shift(h, area[0], area[1]); // On its screen, it learns that screen's scale.
        }
        let to = popup::bottom_right(area, popup::scale(h), WIDTH, tall, mini.filter(|m| popup::visible(*m)).map(popup::rect));
        if !popup::visible(h) || popup::rect(h) != to {
            popup::show_at(h, to);
        }
    }).detach();
}

impl Render for Card {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = *cx.global::<Theme>();
        let (h, known) = (self.h, self.tall.clone());
        let mini = self.orcawire.read_with(cx, |w, _| w.mini.as_ref().map(|m| m.h)).ok().flatten();
        let measure = canvas(move |b, _, cx| {
            let tall = f32::from(b.size.height).ceil();
            if known.replace(tall) != tall {
                seat(h, tall, mini, cx);
            }
        }, |_, _, _, _| {}).absolute().size_full();
        let card = self.orcawire.update(cx, |w, cx| w.news_card(t, cx)).ok();
        div().id("news").size_full().overflow_hidden().bg(scene::foot(t)).text_color(t.text).font_family("IBM Plex Sans").text_size(px(14.)).line_height(px(20.))
            .on_hover(cx.listener(|c, over: &bool, _, cx| {
                let over = *over;
                let _ = c.orcawire.update(cx, |w, cx| { w.news.hover(over, Instant::now()); cx.notify() });
                popup::soon(c.h);
            }))
            .on_mouse_move(move |_, _, _| popup::soon(h))
            .children(card.map(|c| c.child(measure)))
    }
}

impl OrcaWire {
    /// Something changed on the PC.
    pub fn tell_news(&mut self, rows: &[Change], cx: &mut Context<Self>) {
        if !self.prefs.news {
            return;
        }
        let seen = self.sees_changes();
        let fresh = |c: &&Change| self.news.rows.iter().any(|r| r.id == c.id) || !(seen || self.undoing.caused(c));
        let rows = rows.iter().filter(fresh).cloned().collect();
        if self.news.add(rows, Instant::now()) {
            cx.notify();
        }
    }

    pub fn toggle_news(&mut self, cx: &mut Context<Self>) {
        self.prefs.news = !self.prefs.news;
        self.news.clear();
        self.keep(cx);
        cx.notify();
    }

    /// Opens or closes the window to match. Runs after every change.
    pub fn sync_news(&mut self, cx: &mut Context<Self>) {
        let want = !self.news.rows.is_empty();
        if want && self.news.open.is_none() {
            let me = cx.weak_entity();
            // Drawing the new window reads this very state, so it waits until this update is over.
            cx.defer(move |cx| if me.read_with(cx, |w, _| w.news.open.is_none() && !w.news.rows.is_empty()).unwrap_or(false) {
                open(me, cx);
            });
        } else if let (false, Some(o)) = (want, &self.news.open) {
            let window = o.window;
            self.news.open = None;
            cx.defer(move |cx| { let _ = window.update(cx, |_, w, _| w.remove_window()); });
        }
    }

    /// Shows one of them, or all, in the main window.
    fn from_news(&mut self, id: Option<i64>, cx: &mut Context<Self>) {
        self.news.clear();
        self.open(Page::Theft, cx);
        self.turn_to(crate::theft::Tab::All, None, cx);
        self.theft.show(id);
        cx.notify();
        cx.spawn(async move |_, _| tray::show()).detach();
    }

    fn news_card(&mut self, t: Theme, cx: &mut Context<Self>) -> Stateful<Div> {
        let n = self.news.rows.len() + self.news.late.len();
        let head = if n == 1 { "1 change on this PC".to_string() } else { format!("{n} changes on this PC") };
        let rows: Vec<_> = self.news.rows.iter().take(MOST).cloned().collect();
        let more = n - rows.len();
        div().id("news-card").relative().w(px(WIDTH)).flex_none().pt(px(8.)).pb(px(8.)).flex().flex_col()
            .child(div().h(px(28.)).px(px(12.)).flex().items_center().gap(px(8.)).child(mark(20.)).child(div().flex_1().font_weight(FontWeight::MEDIUM).child(head))
                .child(div().id("close-news").flex_none().p(px(5.)).rounded(px(3.)).cursor_pointer().hover(move |s| s.bg(t.hover)).active(move |s| s.bg(t.pressed)).child(icon("x", 14., t.text))
                    .on_click(cx.listener(|w, _, _, cx| { w.news.clear(); cx.notify() }))))
            .children(rows.into_iter().map(|c| self.news_row(c, t, cx)))
            .child(div().mt(px(6.)).px(px(12.)).flex().items_center().child(small(t, if more > 0 { format!("{more} more") } else { String::new() }).flex_1())
                .child(button("all-news", "Show all", t.text, false, t).on_click(cx.listener(|w, _, _, cx| w.from_news(None, cx)))))
    }

    fn news_row(&self, c: Change, t: Theme, cx: &mut Context<Self>) -> Stateful<Div> {
        let (id, fix, busy) = (c.id, offer(&c), self.undoing.busy(c.id));
        let under = self.undoing.said(id).map_or_else(|| line(&c), Into::into);
        div().id(("news", id as usize)).px(px(12.)).py(px(6.)).flex().items_center().gap(px(10.)).cursor_pointer().hover(move |s| s.bg(t.hover)).active(move |s| s.bg(t.pressed))
            .on_click(cx.listener(move |w, _, _, cx| w.from_news(Some(id), cx)))
            .child(div().flex_none().child(icon(if c.action == Action::Missed { "warning" } else { glyph(c.area) }, 18., t.text)))
            .child(div().flex_1().min_w_0().child(strong(title(&c)).truncate()).child(small(t, under).truncate()))
            .children(fix.map(|f| self.undo_button(("undo-news", id as usize), c, label_of(f, busy), t, cx)))
    }

    /// Lies on something that can be clicked itself.
    pub fn undo_button(&self, id: (&'static str, usize), c: Change, label: impl Fn(&Change) -> &'static str, t: Theme, cx: &mut Context<Self>) -> Stateful<Div> {
        let text = label(&c);
        button(id, text, t.text, self.keys, t).flex_none()
            .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_click(cx.listener(move |w, _, _, cx| {
                cx.stop_propagation();
                w.undo_change(&c, cx)
            }))
    }
}

pub fn label_of(fix: Fix, busy: bool) -> impl Fn(&Change) -> &'static str {
    move |c| if busy { "One moment" } else { label(c, fix, true) }
}

fn open(me: WeakEntity<OrcaWire>, cx: &mut App) {
    let who = me.clone();
    let window = cx.open_window(popup::options("OrcaWire changes", WIDTH, TALL), |window, cx| cx.new(|cx| Card::new(who, window, cx)));
    let Ok(window) = window else {
        let _ = me.update(cx, |w, _| w.news.clear()); // The list has them anyway.
        return;
    };
    let _ = me.update(cx, |w, _| w.news.open = Some(Open { window: window.into() }));
    cx.spawn(async move |cx| loop {
        cx.background_executor().timer(Duration::from_millis(500)).await;
        let on = me.update(cx, |w, cx| {
            if w.news.over_at(Instant::now()) {
                w.news.clear();
                cx.notify();
            }
            w.news.open.as_ref().is_some_and(|o| o.window == window.into())
        });
        if !on.unwrap_or(false) {
            return;
        }
    }).detach();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::demo_changes;

    #[test]
    fn news_gathers_waits_under_the_pointer_and_goes_away() {
        let (mut n, now) = (News::default(), Instant::now());
        let all = demo_changes(0);
        let c = |id: i64| Change { id, ..all[0].clone() };
        assert!(n.add(vec![c(1), c(2)], now));
        assert_eq!(n.rows.iter().map(|c| c.id).collect::<Vec<_>>(), [2, 1]);
        assert!(!n.add(vec![c(2)], now), "nothing new about it");
        assert!(!n.over_at(now) && n.over_at(now + STAY));
        n.hover(true, now);
        assert!(n.add(vec![c(3)], now) && n.rows.len() == 2 && !n.over_at(now + STAY * 9));
        n.hover(false, now);
        assert_eq!(n.rows.iter().map(|c| c.id).collect::<Vec<_>>(), [3, 2, 1]);
        n.clear();
        assert!(!n.add(vec![Change { count: 9, ..c(2) }], now), "an old one that grows is no news");
        assert!(!n.add(vec![Change { undone: true, ..c(7) }], now) && n.add(vec![c(8)], now));
    }
}
