//! Apps waiting for an answer, in a window of their own at the top right of the screen. It stays
//! until every request is answered or withdrawn, and never takes the keyboard unless asked to.
use crate::{assets::{flag, icon}, glide, model::{port_name, times}, popup, theme::Theme, traffic::{path_line, place, publisher}, tray, ui::*, OrcaWire, Service};
use gpui::{canvas, div, prelude::*, px, AnyWindowHandle, App, ClickEvent, Context, Div, FontWeight, SharedString, Stateful, Subscription, WeakEntity, Window};
use orcawire_proto::*;
use std::{cell::Cell, rc::Rc, time::{Duration, Instant}};

const WIDTH: f32 = 400.;
/// Until its content has been measured.
const TALL: f32 = 380.;
const LABEL: f32 = 80.;
/// A press this soon after a request appears was probably aimed at something else.
const SETTLE: Duration = Duration::from_millis(500);

/// Whether a press that began at `began` was meant for the request `id`, on screen since `since`.
pub fn meant((front, since): (u64, Instant), id: u64, began: Instant) -> bool {
    front == id && began.saturating_duration_since(since) >= SETTLE
}

/// The queue and the place in it after a request went away: the one being read stays, unless it is
/// the one that went.
pub fn without(prompts: &mut Vec<Prompt>, at: usize, id: u64) -> usize {
    let Some(i) = prompts.iter().position(|p| p.id == id) else { return at };
    prompts.remove(i);
    if i < at { at - 1 } else { at.min(prompts.len().saturating_sub(1)) }
}

/// What a request says, in words.
struct Words {
    name: String,
    wants: &'static str,
    side: &'static str,
    target: String,
    port: Option<String>,
    scope: &'static str,
    block: &'static str,
}

impl Words {
    fn new(p: &Prompt) -> Self {
        let windows = p.app.path.to_lowercase().ends_with(r":\windows\system32\svchost.exe");
        let changed = p.app.rule == Rule::Block;
        let (name, wants) = match (p.inbound, changed, windows) {
            (true, ..) => (p.app.name.clone(), "You blocked it, and it is being contacted"),
            (_, true, _) => (p.app.name.clone(), "Changed since you blocked it"),
            (_, _, true) => ("Windows services".into(), "Want to connect"),
            _ => (p.app.name.clone(), "Wants to connect"),
        };
        let port = p.remote.port.to_string();
        Self {
            name,
            wants,
            side: if p.inbound { "From" } else { "To" },
            target: place(&p.remote),
            // The caller's port says nothing about the service it wants, so inbound shows none.
            port: (!p.inbound).then(|| match port_name(&port) {
                Some("SSH") => format!("port {port}, SSH"),
                Some(n) => format!("port {port}, {}", n.to_lowercase()),
                None => format!("port {port}"),
            }),
            scope: if windows {
                "This covers every Windows service that shares svchost.exe. Address lookup, network setup and the clock already work without it."
            } else if changed {
                "It is still blocked. Allow covers every address this app uses."
            } else if p.app.publisher.is_none() && p.app.checked {
                "Allow covers every address this app uses, not only this one. OrcaWire asks again if this file changes."
            } else {
                "Allow covers every address this app uses, not only this one."
            },
            block: if changed { "Keep blocked" } else { "Block" },
        }
    }
}

/// The open window.
pub struct Open {
    window: AnyWindowHandle,
    h: isize,
    tall: Rc<Cell<f32>>,
}

/// What the alert last drew. OrcaWire changes every second; the request on screen seldom does.
type Seen = (Prompt, usize, usize, Lifetime, bool, bool, Option<Instant>);

struct Card {
    orcawire: WeakEntity<OrcaWire>,
    h: isize,
    /// Height the content needs.
    tall: Rc<Cell<f32>>,
    seen: Option<Seen>,
    _watch: [Subscription; 4],
}

impl Card {
    fn new(orcawire: WeakEntity<OrcaWire>, tall: Rc<Cell<f32>>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let h = popup::handle(window);
        popup::dress(h, *cx.global::<Theme>());
        window.on_window_should_close(cx, |_, _| false); // Alt+F4 is not an answer.
        let whole = orcawire.upgrade().expect("open while OrcaWire is");
        let watch = [
            cx.observe(&whole, |c, w, cx| {
                let seen = w.read(cx).on_alert();
                if seen.is_some() && seen != c.seen {
                    c.seen = seen;
                    cx.notify();
                    popup::soon(c.h);
                }
            }),
            cx.observe_global::<Theme>(|c, cx| {
                popup::outline(c.h, *cx.global::<Theme>());
                cx.notify();
            }),
            // A screen that went away or changed its size or scale moves the window; put it back.
            cx.observe_window_bounds(window, |c, _, cx| if popup::visible(c.h) {
                seat(c.h, c.tall.get(), c.orcawire.clone(), cx);
            }),
            cx.on_focus_lost(window, |c, window, cx| {
                let _ = c.orcawire.update(cx, |w, _| window.focus(&w.alert_focus));
            }),
        ];
        let _ = orcawire.update(cx, |w, _| window.focus(&w.alert_focus));
        Self { orcawire, h, tall, seen: whole.read(cx).on_alert(), _watch: watch }
    }
}

/// Fits the window to its content, and shows it the first time.
fn seat(h: isize, tall: f32, orcawire: WeakEntity<OrcaWire>, cx: &mut App) {
    cx.spawn(async move |cx| {
        let first = !popup::visible(h);
        let area = popup::work_area(if first { tray::main() } else { h });
        if first {
            popup::shift(h, area[0], area[1]); // On its screen, it learns that screen's scale.
        }
        let to = popup::top_right(area, popup::scale(h), WIDTH, tall);
        if first || popup::rect(h) != to {
            popup::show_at(h, to);
            // What is under the pointer has just moved.
            let _ = orcawire.update(cx, |w, cx| w.settle(cx));
        }
    }).detach();
}

impl Render for Card {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = *cx.global::<Theme>();
        let (h, known, who) = (self.h, self.tall.clone(), self.orcawire.clone());
        let measure = canvas(move |b, _, cx| {
            let tall = f32::from(b.size.height).ceil();
            if known.replace(tall) != tall {
                seat(h, tall, who, cx);
            }
        }, |_, _, _, _| {}).absolute().size_full();
        let card = self.orcawire.update(cx, |w, cx| w.card(h, t, window, cx)).ok().flatten();
        div().id("alert").size_full().overflow_y_scroll().bg(crate::scene::foot(t)).text_color(t.text).font_family("IBM Plex Sans").text_size(px(14.)).line_height(px(20.))
            .on_mouse_move(move |_, _, _| popup::soon(h))
            .children(card.map(|c| c.child(measure)))
    }
}

/// Where the part of a host name starts that says whose it is. An address has no such part.
fn domain(host: &str) -> usize {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return 0;
    }
    let dots: Vec<usize> = host.rmatch_indices('.').map(|d| d.0).collect();
    // "example.co.uk" needs three parts to say anything.
    let short = matches!(dots[..], [last, second, ..] if last - second <= 4 && host.len() - last <= 3);
    dots.get(if short { 2 } else { 1 }).map_or(0, |i| i + 1)
}

/// One line that gives up its beginning before its end.
fn ending(text: &str, from: usize) -> Div {
    div().flex().min_w_0().when(from > 0, |d| d.child(div().min_w_0().truncate().child(text[..from].to_string()))).child(div().flex_none().max_w_full().truncate().child(text[from..].to_string()))
}

/// The folder may be cut short, but never the file name: a long one gets lines of its own.
fn file(path: &str, t: Theme) -> Div {
    let cut = path.rfind('\\').map_or(0, |i| i + 1);
    if path.len() - cut <= 34 {
        return path_line(path, t);
    }
    div().child(small(t, path[..cut].to_string()).truncate()).child(small(t, path[cut..].to_string()))
}

/// One line of facts under a common left edge.
fn fact(t: Theme, label: &'static str, value: impl IntoElement) -> Div {
    div().flex().items_start().child(small(t, label).w(px(LABEL)).flex_none().py(px(2.))).child(div().flex_1().min_w_0().min_h(px(20.)).flex().flex_col().justify_center().child(value))
}

/// Block and Allow differ in word, sign and ink, never in size or weight.
fn choice(id: (&'static str, usize), glyph: &'static str, label: impl Into<SharedString>, ink: gpui::Hsla, ring: bool, t: Theme) -> Stateful<Div> {
    div().id(id).tab_index(0).flex_1().p(px(2.)).border_2().border_color(gpui::transparent_black()).rounded(px(6.)).cursor_pointer().group("choice")
        .when(ring, |d| d.focus(move |s| s.border_color(t.accent)))
        .child(div().id("face").h(px(36.)).flex().items_center().justify_center().gap(px(8.)).rounded(px(3.)).border_1().border_color(t.edge).text_color(ink).font_weight(FontWeight::MEDIUM)
            .group_hover("choice", move |s| s.bg(t.hover)).group_active("choice", move |s| s.bg(t.pressed))
            .child(icon(glyph, 16., ink)).child(label.into()))
}

impl OrcaWire {
    /// Requests that can be answered now.
    pub fn waiting(&self) -> usize {
        // The service withdraws what a mode no longer holds back; sample mode has no service.
        let held = self.service == Service::Running && self.firewall && (!self.demo || self.mode == Mode::Ask);
        if held { self.prompts.len() } else { 0 }
    }

    /// Opens or closes the alert to match the queue. Runs after every change.
    pub fn sync_alert(&mut self, cx: &mut Context<Self>) {
        let want = self.waiting() > 0 && !self.no_alert;
        if want && self.alert.is_none() {
            let me = cx.weak_entity();
            // Drawing the new window reads this very state, so it waits until this update is over.
            cx.defer(move |cx| {
                let still = me.read_with(cx, |w, _| w.alert.is_none() && w.waiting() > 0);
                if still.unwrap_or(false) {
                    open(me, cx);
                }
            });
        } else if let (false, Some(a)) = (want, &self.alert) {
            let (window, h) = (a.window, a.h);
            self.alert = None;
            cx.spawn(async move |_, cx| {
                if popup::active(h) {
                    tray::front(); // The keyboard goes back to where F6 took it from.
                }
                let _ = window.update(cx, |_, w, _| w.remove_window());
            }).detach();
        }
    }

    /// Once a second while something waits: brings the alert back if it is missing, hidden or off every
    /// screen. Without it nothing would say why an app is offline.
    pub fn watch_alert(&mut self, cx: &mut Context<Self>) {
        if self.waiting() == 0 || self.no_alert {
            return;
        }
        match &self.alert {
            Some(a) if popup::astray(a.h) => seat(a.h, if a.tall.get() > 0. { a.tall.get() } else { TALL }, cx.weak_entity(), cx),
            Some(_) => {}
            None => self.sync_alert(cx),
        }
    }

    /// Some window closed. If it was the alert, and not by its own doing, another one opens.
    pub fn alert_closed(&mut self, cx: &mut Context<Self>) {
        if self.alert.as_ref().is_some_and(|a| !cx.windows().contains(&a.window)) {
            self.alert = None;
            cx.notify();
        }
    }

    fn on_alert(&self) -> Option<Seen> {
        let p = self.prompts.get(self.at)?;
        let icon = self.icons.get(&p.app.path).is_some_and(|i| i.is_some());
        Some((p.clone(), self.at, self.prompts.len(), self.lifetime, icon, self.alert_keys, self.front.map(|f| f.1)))
    }

    /// Gives the alert the keyboard, because the user asked for it.
    pub fn to_alert(&mut self, keys: bool, cx: &mut Context<Self>) {
        let Some(a) = &self.alert else { return };
        let (window, h) = (a.window, a.h);
        self.alert_keys = keys;
        cx.notify();
        let focus = self.alert_focus.clone();
        cx.spawn(async move |_, cx| {
            let _ = window.update(cx, |_, w, _| w.focus(&focus));
            popup::activate(h);
        }).detach();
    }

    /// In the title bar: how many wait, and a way to the alert.
    pub fn waiting_note(&self, t: Theme, cx: &mut Context<Self>) -> Option<Stateful<Div>> {
        let n = self.waiting();
        (n > 0).then(|| div().id("waiting").tab_index(0).flex_none().mr(px(8.)).h(px(28.)).px(px(8.)).flex().items_center().gap(px(6.)).rounded(px(3.)).border_1().border_color(gpui::transparent_black()).cursor_pointer()
            .hover(move |s| s.bg(t.hover)).active(move |s| s.bg(t.pressed)).when(self.keys, |d| d.focus(move |s| s.border_color(t.accent)))
            .child(icon("clock", 16., t.text)).child(if n == 1 { "1 app waiting".to_string() } else { format!("{n} apps waiting") })
            .on_click(cx.listener(|w, e: &ClickEvent, _, cx| w.to_alert(matches!(e, ClickEvent::Keyboard(_)), cx))))
    }

    fn details(&mut self, app: AppInfo, cx: &mut Context<Self>) {
        let id = app.id;
        if !self.model.apps.contains_key(&id) {
            self.model.put_app(app);
        }
        self.open_app(id, cx);
        cx.spawn(async move |_, _| tray::show()).detach();
    }

    fn card(&mut self, h: isize, t: Theme, window: &mut Window, cx: &mut Context<Self>) -> Option<Stateful<Div>> {
        let p = self.prompts.get(self.at)?.clone();
        let image = self.app_icon(&p.app.path, cx);
        let (id, count, ring) = (p.id, self.prompts.len(), self.alert_keys);
        let words = Words::new(&p);
        let lives = [("Always", Lifetime::Always), ("Until restart", Lifetime::UntilRestart), ("1 hour", Lifetime::Minutes(60))];
        let arrow = |id: &'static str, by: usize, cx: &mut Context<Self>| div().id(id).tab_index(0).size(px(24.)).flex().items_center().justify_center().rounded(px(3.)).border_1().border_color(gpui::transparent_black()).cursor_pointer()
            .hover(move |s| s.bg(t.lift)).active(move |s| s.bg(t.push)).when(ring, |d| d.focus(move |s| s.border_color(t.accent)))
            .child(icon("caret-right", 14., t.text).when(id == "previous", |i| i.with_transformation(gpui::Transformation::rotate(gpui::percentage(0.5)))))
            .on_click(cx.listener(move |w, _, _, cx| w.browse(by, cx)));
        let queue = (count > 1).then(|| div().flex().items_center().gap(px(4.)).child(arrow("previous", count - 1, cx)).child(small(t, format!("{} of {count}", self.at + 1)).text_color(t.text)).child(arrow("next", 1, cx)));
        let app = p.app.clone();
        let unknown = p.app.publisher.is_none() && p.app.checked;
        let country = p.remote.country.map(|c| String::from_utf8_lossy(&c).into_owned());
        let route = [country, words.port].into_iter().flatten().collect::<Vec<_>>().join(", ");
        Some(div().id("card").relative().w(px(WIDTH)).flex_none().px(px(PAD)).pt(px(8.)).pb(px(14.)).flex().flex_col().track_focus(&self.alert_focus)
            .capture_any_mouse_down(cx.listener(move |w, _, _, cx| {
                w.pressed = Some(Instant::now());
                if std::mem::take(&mut w.alert_keys) { cx.notify() }
                popup::soon(h);
            }))
            .on_action(cx.listener(|w, _: &crate::Next, win, cx| { w.alert_keys = true; win.focus_next(); cx.notify() }))
            .on_action(cx.listener(|w, _: &crate::Previous, win, cx| { w.alert_keys = true; win.focus_prev(); cx.notify() }))
            .on_action(cx.listener(|_, _: &crate::Back, _, cx| cx.spawn(async move |_, _| tray::front()).detach()))
            .on_action(cx.listener(|_, _: &crate::Waiting, _, cx| cx.spawn(async move |_, _| tray::front()).detach()))
            .child(crate::scene::alert(t))
            .child(div().h(px(28.)).flex().items_center().gap(px(8.)).child(mark(28.)).child(small(t, "OrcaWire").flex_1()).children(queue))
            .child(div().mt(px(8.)).flex().gap(px(12.)).child(app_image(image, t))
                .child(div().flex_1().min_w_0().mt(px(-1.))
                    .child(div().text_size(px(16.)).line_height(px(22.)).font_weight(FontWeight::SEMIBOLD).line_clamp(2).text_ellipsis().child(words.name))
                    .child(words.wants))
                .child(div().id("details").tab_index(0).flex_none().h(px(24.)).px(px(4.)).mr(px(-4.)).flex().items_center().rounded(px(3.)).border_1().border_color(gpui::transparent_black()).cursor_pointer().underline()
                    .hover(move |s| s.bg(t.lift)).active(move |s| s.bg(t.push)).when(ring, |d| d.focus(move |s| s.border_color(t.accent))).child("Details")
                    .on_click(cx.listener(move |w, _, _, cx| w.details(app.clone(), cx)))))
            .child(div().mt(px(14.)).flex().flex_col().gap(px(6.))
                .child(fact(t, words.side, div().child(ending(&words.target, domain(&words.target)).font_weight(FontWeight::MEDIUM))
                    .child(div().h(px(18.)).flex().items_center().gap(px(6.)).children(p.remote.country.and_then(flag)).child(small(t, route)))))
                // Every line below is always there, so an answer that arrives late moves nothing.
                .child(fact(t, "Publisher", div().flex().items_center().gap(px(6.)).when(unknown, |d| d.child(icon("warning", 14., t.text))).child(div().min_w_0().truncate().child(publisher(&p.app)))))
                .child(fact(t, "Started by", div().truncate().map(|d| match p.started_by { Some(s) => d.child(s), None => d.text_color(t.muted).child("Not known") })))
                .child(fact(t, "File", file(&p.app.path, t)))
                .child(fact(t, "Held back", times(p.attempts))))
            .child(div().mt(px(14.)).pt(px(14.)).border_t_1().border_color(t.line).flex().items_center().child(small(t, "How long").w(px(LABEL)))
                .child(segments("life", &lives, self.lifetime, ring, t, cx, |w, l, _, cx| { w.lifetime = l; cx.notify() })))
            .child(small(t, words.scope).mt(px(10.)).min_h(px(32.)))
            .child(div().relative().mt(px(8.)).mx(px(-4.)).flex().gap(px(4.))
                // Full when a click counts. It lies between things that are there anyway and moves none of them.
                .child(div().absolute().left(px(4.)).right(px(4.)).top(px(-4.)).h(px(1.)).child(glide::wait(self.front.map(|f| f.1), SETTLE, t)))
                .child(choice(("block", id as usize), "prohibit", words.block, t.blocked, ring, t).on_click(answer(id, Rule::Block, cx)))
                .child(choice(("allow", id as usize), "check", "Allow", t.text, ring, t).on_click(answer(id, Rule::Allow, cx))))
            .when(ring && self.alert_focus.is_focused(window), |d| d.child(div().absolute().inset_0().border_2().border_color(t.accent).rounded(px(8.)))))
    }
}

fn answer(id: u64, rule: Rule, cx: &Context<OrcaWire>) -> impl Fn(&ClickEvent, &mut Window, &mut App) + 'static {
    let me = cx.weak_entity();
    move |e, _, cx| {
        let _ = me.update(cx, |w, cx| {
            // A press counts from when it began, which may be before this request appeared.
            let began = if matches!(e, ClickEvent::Mouse(_)) { w.pressed } else { Some(Instant::now()) };
            if let Some(b) = began {
                w.answer(id, rule, b, cx);
            }
        });
    }
}

fn open(me: WeakEntity<OrcaWire>, cx: &mut App) {
    let who = me.clone();
    let (mut h, tall) = (0, Rc::new(Cell::new(0.)));
    let known = tall.clone();
    let window = cx.open_window(popup::options("OrcaWire request", WIDTH, TALL), |window, cx| {
        h = popup::handle(window);
        cx.new(|cx| Card::new(who, known, window, cx))
    });
    let _ = me.update(cx, |w, _| match window {
        Ok(window) => w.alert = Some(Open { window: window.into(), h, tall }),
        // Tried again every second. Until it works this is the only sign that something is held back.
        Err(_) if w.told == w.front.map(|f| f.0) => {}
        Err(_) => {
            w.told = w.front.map(|f| f.0);
            tray::notify("An app wants to connect", "It was held back. Open OrcaWire and set its rule in the app list.");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_press_counts_only_for_the_request_it_was_aimed_at() {
        let since = Instant::now();
        let at = |ms| since + Duration::from_millis(ms);
        assert!(meant((7, since), 7, at(500)));
        assert!(!meant((7, since), 7, at(499)));
        assert!(!meant((8, since), 7, at(5_000)));
        // Begun before the request was there at all.
        assert!(!meant((7, at(900)), 7, since));
    }

    #[test]
    fn the_request_being_read_stays_when_another_goes() {
        let one = crate::model::demo_prompts().remove(0);
        let queue = || (1..=3).map(|id| Prompt { id, ..one.clone() }).collect::<Vec<_>>();
        let after = |at, id| { let mut q = queue(); let i = without(&mut q, at, id); q.get(i).map(|p| p.id) };
        assert_eq!([after(1, 1), after(1, 3), after(1, 2), after(2, 3), after(1, 99)], [Some(2), Some(2), Some(3), Some(2), Some(2)]);
        let mut last = vec![one.clone()];
        assert_eq!((without(&mut last, 0, one.id), last.len()), (0, 0));
    }

    #[test]
    fn a_long_host_keeps_the_part_that_says_whose_it_is() {
        let tail = |h: &'static str| &h[domain(h)..];
        assert_eq!([tail("a.b.lanternfish.example"), tail("news.bbc.co.uk"), tail("example.com"), tail("printer"), tail("203.0.113.24"), tail("")], ["lanternfish.example", "bbc.co.uk", "example.com", "printer", "203.0.113.24", ""]);
        assert_eq!(tail("cdn.t.co"), "cdn.t.co");
    }

    #[test]
    fn words_fit_the_case() {
        let mut p = crate::model::demo_prompts().remove(0);
        let w = Words::new(&p);
        assert_eq!((w.wants, w.side, w.port.as_deref(), w.block), ("Wants to connect", "To", Some("port 443, secure web"), "Block"));
        assert!(w.scope.contains("asks again if this file changes"));
        p.app.path = r"C:\Windows\System32\svchost.exe".into();
        assert_eq!((Words::new(&p).name.as_str(), Words::new(&p).wants), ("Windows services", "Want to connect"));
        p.app.rule = Rule::Block;
        assert_eq!((Words::new(&p).wants, Words::new(&p).block), ("Changed since you blocked it", "Keep blocked"));
        p.inbound = true;
        let w = Words::new(&p);
        assert_eq!((w.wants, w.side, w.port), ("You blocked it, and it is being contacted", "From", None));
    }
}
