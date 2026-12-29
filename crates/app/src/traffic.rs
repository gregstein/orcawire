//! The traffic page: readouts, graph and app list, and the view of a single app.
use crate::{assets::icon, dock::strip, glide, graph::{Range, TOP}, model::{nice, Sort}, motion::{self, Value}, settings::{knob, knob_between}, theme::Theme, time, ui::*, views::own, wave::{self, Curve}, OrcaWire, Page, Undo};
use gpui::{anchored, canvas, deferred, div, fill, point, prelude::*, px, size, uniform_list, AnyElement, AnyView, Bounds, ClickEvent, ContentMask, Context, Corner, Div, FontWeight, KeyDownEvent, Pixels, ScrollStrategy, Stateful, StyleRefinement, Window};
use orcawire_proto::*;
use std::{collections::{HashMap, VecDeque}, hash::{DefaultHasher, Hash, Hasher}, rc::Rc};

/// From this width the list has room to show where each app lives.
const WIDE: f32 = 1280.;
/// Taken by the firewall switch with its modes, and the space around the profile beside it.
const SWITCH: f32 = 426.;

pub const MODES: [(&str, Mode); 3] = [("Don't ask", Mode::Monitor), ("Ask to connect", Mode::Ask), ("Block all", Mode::BlockAll)];

pub fn plot_height(window: &Window) -> f32 {
    (f32::from(window.viewport_size().height) * 0.3).clamp(150., 320.)
}

/// From this width the traffic bar has room for words beside the arrows.
fn roomy(window: &Window) -> bool {
    window.viewport_size().width >= px(1060.)
}

/// The most a profile's name may take.
fn profile_width(window: &Window) -> f32 {
    if roomy(window) { 140. } else { 110. }
}

/// The room for "Firewall off".
const WORD: f32 = 74.;
/// The height of the line that marks the chosen mode while the firewall is off.
const REST: f32 = 2.;

/// A cell of the firewall switch.
fn cell() -> Div {
    div().h_full().px(px(10.)).flex().items_center().gap(px(8.))
}

/// The fill of the chosen mode on its way. It covers the words under it and brings the same words in its own ink, cut
/// off at its edges. So every part of a letter is either plain ink on the water or dark ink on the fill. It moves
/// sideways only, since a word cut across its height cannot be read.
fn flow(wire: gpui::Entity<glide::Wire>, full: f32, t: Theme) -> impl IntoElement {
    canvas(move |b: Bounds<Pixels>, w, cx| {
        let mut words = div().size_full().flex().text_color(t.ground).child(cell().child(div().w(px(24.)).flex_none()).child(div().w(px(WORD))))
            .children(MODES.iter().map(|m| cell().border_l_1().border_color(t.edge).child(m.0))).into_any_element();
        words.layout_as_root(b.size.into(), w, cx);
        words.prepaint_at(b.origin, w, cx);
        (words, wire.update(cx, |x, cx| x.show(w, cx)))
    }, move |b, (mut words, [l, r]), w, cx| {
        let scale = w.scale_factor();
        // Whole pixels, so that the fill and the cut through the letters are at the same place.
        let whole = |v: f32| px((v * scale).round() / scale);
        let (left, right) = (whole(l), whole(r));
        if full < 1. {
            w.paint_quad(fill(Bounds::from_corners(point(left, b.bottom() - px(REST)), point(right, b.bottom())), t.muted));
        }
        // Out of the switch when it is turned on, and back towards it.
        let bounds = Bounds::from_corners(point(left, b.top()), point(whole(l + (r - l) * full), b.bottom()));
        w.paint_quad(fill(bounds, t.accent));
        w.with_content_mask(Some(ContentMask { bounds }), |w| words.paint(w, cx));
    }).absolute().inset_0()
}

/// An app's wave in the list: its width, and the height of its two sides around a line of one pixel.
const SWELL: f32 = 130.;
const ABOVE: f32 = 17.;
const BELOW: f32 = 9.;
const SECONDS: usize = 60;

/// The last minute of every app that moved data in it, smoothed like the graph, on one scale for all. Heights are square
/// roots, so an app a hundred times slower is ten times lower, not flat.
pub struct Swells {
    /// Roots of the speeds down and up.
    waves: HashMap<AppId, [Curve; 2]>,
    /// The height of a root of one, in pixels.
    unit: f32,
    /// How many of the seconds are known. Before them nothing is drawn.
    known: usize,
}

impl Swells {
    pub fn new(samples: &VecDeque<Tick>) -> Self {
        // Some seconds more than are shown, so the wave stays steady where it leaves.
        let count = samples.len().min(SECONDS + wave::reach(wave::LIVE));
        let known = count.min(SECONDS);
        let mut seen: HashMap<AppId, Vec<Bytes>> = HashMap::new();
        for (i, s) in samples.range(samples.len() - count..).enumerate() {
            for (id, b) in s.apps.iter().filter(|a| a.1 != Bytes::default()) {
                seen.entry(*id).or_insert_with(|| vec![Bytes::default(); count])[i] = *b;
            }
        }
        let (mut down, mut up) = (0, 0);
        let waves = seen.into_iter().filter_map(|(id, seconds)| {
            let side = |f: fn(&Bytes) -> u64| {
                let smooth = Curve::new(seconds.iter().map(f), wave::LIVE);
                let shown: Vec<f32> = (count - known..count).map(|i| smooth.value(i as f32 + 0.5)).collect();
                let peak = shown.iter().copied().fold(0., f32::max);
                (Curve::new(shown.iter().map(|v| (v.sqrt() * FINE).round() as u64), 0.), peak as u64)
            };
            let ((d, most_down), (u, most_up)) = (side(|b| b.down), side(|b| b.up));
            (down, up) = (down.max(most_down), up.max(most_up));
            (d.peak() + u.peak() > 0).then_some((id, [d, u]))
        }).collect();
        Self { waves, unit: unit(down, up), known }
    }
}

/// Curves take whole numbers, so roots are counted in parts of this size.
const FINE: f32 = 64.;

/// The height of a root of one, for which the fastest app fits on both sides. The top is a round figure, so it changes rarely.
fn unit(down: u64, up: u64) -> f32 {
    let root = |v| (nice(v) as f32).sqrt() * FINE;
    (ABOVE / root(down)).min(BELOW / root(up))
}

/// One app's last minute. An app that moved nothing has a hairline.
fn swell(all: &Rc<Swells>, id: AppId, t: Theme) -> impl IntoElement {
    let all = all.clone();
    canvas(|_, _, _| (), move |b: Bounds<Pixels>, _, w, _| {
        let mid = b.origin.y + px(((ROW - 1. - ABOVE - 1. - BELOW) / 2. + ABOVE).round());
        let line = |ink| fill(Bounds::new(point(b.origin.x, mid), size(b.size.width, px(1.))), ink);
        let Some([down, up]) = all.waves.get(&id) else { return w.paint_quad(line(t.edge.opacity(0.4))) };
        let known = Bounds::from_corners(point(b.right() - b.size.width * (all.known as f32 / SECONDS as f32), b.top()), b.bottom_right());
        w.paint_layer(b, |w| {
            wave::paint(known, mid, px(all.unit), false, down, t.down, t.down_deep, w);
            wave::paint(known, mid + px(1.), px(all.unit), true, up, t.up, t.up_deep, w);
            w.paint_quad(line(t.edge));
        });
    }).w(px(SWELL)).h_full().flex_none()
}

impl OrcaWire {
    pub fn traffic_page(&mut self, t: Theme, window: &Window) -> AnyElement {
        // Leaving through the side of the window makes no move that could clear the line.
        if self.inside && !window.is_window_hovered() && self.drag.is_none() {
            self.hover = None;
        }
        self.inside = window.is_window_hovered();
        let s = StyleRefinement::default;
        div().flex_1().min_h_0().flex().flex_col()
            .child(div().relative().w_full().h(px(BAR)).flex_none()
                .child(own(&self.readout, s().absolute().top_0().left(px(PAD)).w(window.viewport_size().width - px(2. * PAD + SWITCH + profile_width(window))).h_full()))
                .child(own(&self.controls, s().size_full())))
            .child(div().relative().w_full().flex_none().h(px(plot_height(window)))
                .child(own(&self.graph, s().size_full()))
                .child(own(&self.pointer, s().absolute().top(px(TOP)).bottom_0().left_0().right_0())))
            .child(own(&self.ledger, s().w_full().flex_1().min_h_0()))
            // Takes the place of the notice that said so first.
            .when(!self.firewall && !self.notice.as_ref().is_some_and(|n| matches!(n.undo, Some(Undo::Firewall))), |d| d.child(strip(t, "info").child("The firewall is off. OrcaWire blocks nothing, not even apps you blocked.")))
            .into_any_element()
    }

    pub fn controls_show(&self) -> u64 {
        let mut h = DefaultHasher::new();
        (self.firewall, self.mode as u8, self.keys, self.picking, self.profile).hash(&mut h);
        self.profiles.iter().for_each(|p| (p.id, &p.name).hash(&mut h));
        h.finish()
    }

    pub fn controls(&mut self, t: Theme, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        div().size_full().px(px(PAD)).flex().items_center().justify_end().gap(px(16.))
            .when(self.profiles.len() > 1, |d| d.child(self.profile_picker(t, cx).max_w(px(profile_width(window)))))
            .child(self.firewall_switch(t, window, cx)).into_any_element()
    }

    /// The speeds now or at the pointer, and Pause.
    pub fn readout(&mut self, t: Theme, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let hovered = self.hovered();
        let paused = self.frozen.is_some();
        let (now, note, blocked) = match hovered {
            Some((b, when, n)) => (b, when, n),
            None => (self.view().samples.back().map_or(Bytes::default(), |s| s.total), if paused { "Paused".into() } else { "Now".into() }, 0),
        };
        // Beside the switch, the modes and the profile, a small window has room for the arrows only.
        let words = roomy(window);
        let key = |glyph, c, name: &'static str, v| div().flex().items_center().gap(px(8.)).child(icon(glyph, 14., c)).when(words, |d| d.child(div().text_color(t.muted).child(name))).child(figure(v, true, t).w(px(76.)));
        div().size_full().flex().items_center().gap(px(12.))
            .child(key("arrow-down", t.down, "Down", now.down).flex_none()).child(key("arrow-up", t.up, "Up", now.up).flex_none())
            .child(div().id("pause").tab_index(0).p(px(4.)).border_2().border_color(gpui::transparent_black()).rounded(px(3.)).cursor_pointer().hover(move |s| s.bg(t.lift)).active(move |s| s.bg(t.push))
                .when(self.keys, |d| d.focus(move |s| s.border_color(t.accent))).child(icon(if paused { "play" } else { "pause" }, 16., t.text))
                .tooltip(tip(if paused { "Resume" } else { "Pause the graph and list" }))
                .on_click(cx.listener(|w, _, _, cx| w.pause(cx))))
            // Last, so that its changing length moves nothing.
            .child(small(t, note).min_w_0().truncate())
            .when(blocked > 0, |d| d.child(div().flex().flex_none().items_center().gap(px(4.)).child(icon("prohibit", 12., t.blocked)).child(small(t, if words { format!("{blocked} blocked") } else { blocked.to_string() }).text_color(t.blocked))))
            .into_any_element()
    }

    /// The switch and what it switches, in one outline. Off keeps the mode in sight, out of reach.
    fn firewall_switch(&self, t: Theme, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let (on, keys, seen) = (self.firewall, self.keys, glide::just(self.switched));
        let wire = glide::wire("mode", MODES.iter().position(|m| m.1 == self.mode), seen.then_some(glide::SWITCH), window, cx);
        // How full the chosen mode is: whole while the firewall is on, empty but for a line while it is off.
        let level = if on { 1. } else { 0. };
        let full = window.use_keyed_state("full", cx, |_, _| Value::new(level));
        let (full, filling) = full.update(cx, |v, cx| {
            if seen || v.moving() { v.to(level, glide::SWITCH, motion::out) } else { v.jump(level) }
            (v.show(motion::BRIEF, window, cx), v.moving())
        });
        let moving = filling || wire.read(cx).moving();
        div().relative().flex().flex_none().h(px(28.)).rounded(px(3.)).border_1().border_color(t.edge).overflow_hidden()
            .child(cell().id("firewall").tab_index(0).cursor_pointer().hover(move |s| s.bg(t.lift)).active(move |s| s.bg(t.push)).when(keys, |d| d.focus(move |s| s.bg(t.lift).underline()))
                .child(if filling { knob_between(full, t) } else { knob(on, t) }).child(div().w(px(WORD)).child(if on { "Firewall on" } else { "Firewall off" }))
                .on_click(cx.listener(move |w, _, _, cx| w.set_firewall(!on, cx))))
            .children(MODES.iter().enumerate().map(|(i, &(label, mode))| {
                let current = mode == self.mode;
                let cell = cell().id(("mode", i)).border_l_1().border_color(if on { t.edge } else { t.line }).child(label).when(current, |d| d.relative().child(glide::aim(&wire)));
                if on {
                    // On its way, the fill brings its own ink, so what lies under it stays in the ink of the others.
                    let filled = current && !moving;
                    cell.tab_index(0).cursor_pointer().when(keys, |d| d.focus(move |s| s.underline().text_color(if filled { t.ground } else { t.text })))
                        .map(|d| if filled { d.bg(t.accent).text_color(t.ground) } else { d.hover(move |s| s.bg(t.lift)).active(move |s| s.bg(t.push)) })
                        .on_click(cx.listener(move |w, _, _, cx| w.set_mode(mode, cx)))
                } else {
                    cell.text_color(t.muted).when(current, |d| d.bg(t.push).child(div().absolute().left_0().right_0().bottom_0().h(px(REST)).bg(t.muted))).tooltip(tip(if current { "Used again when the firewall is on" } else { "Turn the firewall on to choose this" }))
                }
            }))
            .when(moving, |d| d.child(flow(wire, full, t)))
    }

    fn profile_picker(&self, t: Theme, cx: &mut Context<Self>) -> Stateful<Div> {
        let name = self.profiles.iter().find(|p| p.id == self.profile).map_or(String::new(), |p| p.name.clone());
        div().id("profile").relative().tab_index(0).flex_none().h(px(28.)).px(px(10.)).flex().items_center().gap(px(6.)).rounded(px(3.)).border_1().border_color(t.edge).cursor_pointer()
            .hover(move |s| s.bg(t.lift)).active(move |s| s.bg(t.push)).when(self.picking, |d| d.bg(t.push)).when(self.keys, |d| d.focus(move |s| s.bg(t.lift).border_color(t.accent)))
            .child(div().min_w_0().truncate().child(name)).child(icon("caret-down", 12., t.muted).flex_none())
            .when(!self.picking, |d| d.tooltip(tip("Profile: its rules and mode are in use")))
            .when(self.picking, |d| d.child(div().absolute().right_0().top(px(30.)).size(px(0.)).child(deferred(anchored().anchor(Corner::TopRight).snap_to_window_with_margin(px(8.)).child(self.profile_menu(t, cx))))))
            .on_click(cx.listener(|w, _, window, cx| {
                w.picking = !w.picking;
                if w.picking {
                    window.focus(&w.menu_focus);
                }
                cx.notify();
            }))
    }

    fn profile_menu(&self, t: Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let item = |id: (&'static str, usize)| div().id(id).tab_index(0).h(px(30.)).px(px(10.)).border_2().border_color(gpui::transparent_black()).flex().flex_none().items_center().gap(px(8.)).cursor_pointer()
            .hover(move |s| s.bg(t.hover)).active(move |s| s.bg(t.pressed)).focus(move |s| s.bg(t.hover).border_color(t.accent));
        div().id("profile-menu").occlude().track_focus(&self.menu_focus).w(px(220.)).max_h(px(320.)).overflow_y_scroll().py(px(4.)).bg(t.plot).border_1().border_color(t.edge).rounded(px(3.)).text_color(t.text)
            .on_mouse_down_out(cx.listener(|w, _, _, cx| { w.picking = false; cx.notify() }))
            .on_key_down(cx.listener(|w, e: &KeyDownEvent, window, cx| match e.keystroke.key.as_str() {
                "down" => w.keyed(None::<&gpui::Entity<crate::input::TextInput>>, true, window, cx),
                "up" => w.keyed(None::<&gpui::Entity<crate::input::TextInput>>, false, window, cx),
                _ => {}
            }))
            .children(self.profiles.iter().enumerate().map(|(i, p)| {
                let id = p.id;
                item(("use", i)).child(div().w(px(14.)).flex_none().when(id == self.profile, |d| d.child(icon("check", 14., t.text)))).child(div().min_w_0().truncate().child(p.name.clone()))
                    .on_click(cx.listener(move |w, _, window, cx| {
                        cx.stop_propagation();
                        window.focus(&w.root);
                        w.use_profile(id, cx)
                    }))
            }))
            .child(item(("manage", 0)).relative().pl(px(32.)).child(div().absolute().top(px(-2.)).left(px(-2.)).right(px(-2.)).h(px(1.)).bg(t.line)).child("Manage profiles").on_click(cx.listener(|w, _, window, cx| {
                cx.stop_propagation();
                window.focus(&w.root);
                w.show_section(crate::settings::Section::Firewall);
                w.open(Page::Settings, cx)
            })))
    }

    /// Apps in the list, with their totals when only a stretch of the graph is shown.
    pub fn listed(&self, cx: &gpui::App) -> Vec<(AppId, Option<Bytes>)> {
        let q = self.search.read(cx).text().trim().to_lowercase();
        let apps = &self.view().apps;
        let hit = |id: &AppId| apps.get(id).is_some_and(|r| q.is_empty() || r.info.name.to_lowercase().contains(&q) || r.info.path.to_lowercase().contains(&q));
        match self.span {
            None => self.view().order.iter().filter(|id| hit(id)).map(|id| (*id, None)).collect(),
            Some((from, to)) => {
                let rows = if self.range == Range::Live { self.view().between(from, to) } else { self.span_rows.clone() };
                rows.into_iter().filter(|(id, _)| hit(id)).map(|(id, b)| (id, Some(b))).collect()
            }
        }
    }

    pub fn ledger(&mut self, t: Theme, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let rows = self.listed(cx);
        let wide = window.viewport_size().width >= px(WIDE);
        // The place is kept whatever arrives, so the columns stay where they are.
        let swells = (roomy(window) && self.span.is_none()).then(|| self.view().swells());
        let focused = self.list_focus.is_focused(window);
        let sorted = |label: &'static str, by: Sort| {
            let on = self.sort == by;
            col(COL).id(label).h_full().tab_index(0).gap(px(4.)).items_center().rounded(px(2.)).cursor_pointer().hover(move |s| s.text_color(t.text)).when(self.keys, |d| d.focus(move |s| s.text_color(t.text).underline())).when(on, |d| d.text_color(t.text).child(icon("caret-down", 12., t.text))).child(label)
                .on_click(cx.listener(move |w, _, _, cx| {
                    w.sort = by;
                    w.model.sort(by);
                    if let Some(f) = &mut w.frozen { f.sort(by) }
                    w.keep(cx);
                    cx.notify()
                }))
        };
        let mut top = head(t);
        top = match self.span {
            Some((from, to)) => {
                let off = time::offset();
                let when = if self.range == Range::Live { format!("{} to {}", time::clock_s(from, off), time::clock_s(to, off)) } else { format!("{} to {}", time::stamp(from, time::now(), off), if time::day(from, off) == time::day(to, off) { time::clock(to, off) } else { time::stamp(to, time::now(), off) }) };
                top.child(div().flex_1().min_w_0().flex().items_center().gap(px(16.)).child(div().text_color(t.text).font_weight(FontWeight::MEDIUM).child(when))
                    .child(div().id("whole").tab_index(0).h(px(24.)).flex().items_center().cursor_pointer().underline().rounded(px(2.)).map(|d| if self.keys { d.focus(move |s| s.bg(t.accent).text_color(t.ground)) } else { d.hover(move |s| s.text_color(t.text)) }).child("Show everything").on_click(cx.listener(|w, _, _, cx| w.set_span(None, cx)))))
                    .child(col(COL).child("Downloaded")).child(col(COL).child("Uploaded"))
            }
            None => top.child(div().flex_1().min_w_0().flex().items_center().gap(px(12.)).child(div().w(px(24.)).flex_none().child("App")).child(div().w(px(200.)).text_size(px(14.)).text_color(t.text).child(self.search.clone())))
                .when(swells.is_some(), |d| d.child(div().id("minute").w(px(SWELL)).h_full().flex_none().flex().items_center().child("Last minute")
                    .tooltip(tip("Speeds over the last minute, smoothed, on one scale for all apps. Slow apps are drawn taller, so that they can be seen: half the height is a quarter of the speed."))))
                .child(sorted("Down now", Sort::Down)).child(sorted("Up now", Sort::Up)).child(sorted("Down, session", Sort::Total)).child(col(COL).child("Up, session")),
        };
        let count = rows.len();
        let list = if self.view().order.is_empty() { empty(t, "No traffic yet", "Apps appear here as soon as they send or receive something.") } else if count == 0 {
            if self.span.is_some() { empty(t, "Nothing in this stretch", "No app moved data then, or none matches the search.") } else { empty(t, "No app matches", "The search looks at app names and file locations.") }
        } else {
            crate::scroll::listed("apps-bar", &self.list, t, uniform_list("apps", count, cx.processor(move |w: &mut Self, r: std::ops::Range<usize>, _, cx| r.filter_map(|i| {
                let (id, sum) = *rows.get(i)?;
                Some(w.app_row(id, sum, swells.as_ref(), wide, focused, t, cx))
            }).collect::<Vec<_>>())).track_scroll(self.list.clone()).flex_1()).into_any_element()
        };
        div().id("ledger").size_full().flex().flex_col().track_focus(&self.list_focus).on_key_down(cx.listener(Self::list_key))
            .on_hover(cx.listener(|w, over: &bool, _, _| w.over_list = *over))
            .child(top.child(col(COL).child("Rule"))).child(list).into_any_element()
    }

    fn list_key(&mut self, e: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        if !self.list_focus.is_focused(window) || e.keystroke.modifiers.modified() {
            return;
        }
        let rows = self.listed(cx);
        let at = self.selected.and_then(|s| rows.iter().position(|r| r.0 == s));
        let go = |i: usize| Some(i.min(rows.len().checked_sub(1)?));
        let to = match e.keystroke.key.as_str() {
            "down" => go(at.map_or(0, |i| i + 1)),
            "up" => go(at.map_or(0, |i| i.saturating_sub(1))),
            "home" => go(0),
            "end" => go(usize::MAX),
            "enter" if !e.is_held => return if let Some(i) = at { self.open_app(rows[i].0, cx) },
            "space" if !e.is_held => return if let Some(i) = at {
                self.menu = Some(rows[i].0);
                // The menu itself, not its first choice: letting go of Space must not pick one.
                window.focus(&self.menu_focus);
                cx.notify();
            },
            _ => return,
        };
        if let Some(i) = to {
            self.selected = Some(rows[i].0);
            self.list.scroll_to_item(i, ScrollStrategy::Top);
            cx.notify();
        }
    }

    fn app_row(&mut self, id: AppId, sum: Option<Bytes>, swells: Option<&Rc<Swells>>, wide: bool, focused: bool, t: Theme, cx: &mut Context<Self>) -> AnyElement {
        let Some(r) = self.view().apps.get(&id) else { return row(t).into_any_element() };
        let (info, now, total) = (r.info.clone(), r.now, r.total);
        let image = self.app_icon(&info.path, cx);
        let here = focused && self.selected == Some(id);
        row(t).id(("app", id as usize)).cursor_pointer().hover(move |s| s.bg(t.hover)).active(move |s| s.bg(t.pressed)).when(here, |d| d.relative().bg(t.hover).child(div().absolute().left_0().top_0().bottom_0().w(px(3.)).bg(t.accent)))
            .child(app_image(image, t))
            .child(div().min_w_0().map(|d| if wide { d.w(px(280.)).flex_none() } else { d.flex_1() }).child(strong(info.name.clone()).truncate()).child(small(t, publisher(&info)).truncate()))
            .when(wide, |d| d.child(div().flex_1().min_w_0().child(small(t, info.path.clone()).truncate())))
            .children(swells.map(|s| swell(s, id, t)))
            .map(|d| match sum {
                Some(b) => d.child(figure(b.down, false, t).w(px(COL)).flex_none()).child(figure(b.up, false, t).w(px(COL)).flex_none()),
                None => d.children([(now.down, true), (now.up, true), (total.down, false), (total.up, false)].map(|(v, rate)| figure(v, rate, t).w(px(COL)).flex_none())),
            })
            .child(self.rule_cell(&info, t, cx).w(px(COL + 6.)).pr(px(6.)).mr(px(-6.)))
            .on_click(cx.listener(move |w, _, _, cx| {
                w.selected = Some(id);
                w.open_app(id, cx)
            }))
            .into_any_element()
    }

    /// The rule in words, opening a menu of what it could be.
    pub fn rule_cell(&self, info: &AppInfo, t: Theme, cx: &mut Context<Self>) -> Stateful<Div> {
        let id = info.id;
        let waiting = self.asks() && info.rule == Rule::Unset && self.prompts.iter().any(|p| p.app.id == id);
        let (glyph, word, ink) = match info.rule {
            Rule::Block if !self.firewall => ("prohibit", "Blocked", t.muted),
            Rule::Block => ("prohibit", "Blocked", t.blocked),
            Rule::Allow => ("check", "Allowed", t.muted),
            Rule::Unset if waiting => ("clock", "Waiting", t.text),
            Rule::Unset => ("", "Not set", t.muted),
        };
        // Off, a block would be a false promise without this line; an app allowed or not set loses nothing.
        let idle = (!self.firewall && info.rule == Rule::Block).then(|| "not in force".to_string());
        let end = idle.or_else(|| info.until.map(|u| if u == 0 { "until restart".to_string() } else { format!("until {}", time::stamp(u, time::now(), time::offset())) }));
        div().id(("rule", id as usize)).relative().h(px(36.)).flex_none().flex().items_center().justify_end().gap(px(6.)).rounded(px(3.)).border_1().border_color(gpui::transparent_black())
            .cursor_pointer().hover(move |s| s.border_color(t.edge)).active(move |s| s.bg(t.pressed))
            .when(!glyph.is_empty(), |d| d.child(icon(glyph, 14., ink)))
            .child(div().relative().flex().flex_col().text_color(ink).child(word)
                // Under one word or in the edge of two lines, but always in room that is there anyway.
                .children(self.lines.get(&id).filter(|l| l.rule == info.rule && l.moving()).map(|l| div().absolute().left_0().right_0().bottom(px(if end.is_some() { 0. } else { -3. })).h(px(2.)).child(l.draw(if l.rule == Rule::Allow { t.text } else { ink }))))
                .children(end.map(|e| small(t, e).whitespace_nowrap())))
            .child(icon("caret-down", 12., t.muted))
            .when(self.menu == Some(id), |d| d.child(div().absolute().right_0().top(px(38.)).size(px(0.)).child(deferred(anchored().anchor(Corner::TopRight).snap_to_window_with_margin(px(8.)).child(self.rule_menu(info, t, cx))))))
            .on_click(cx.listener(move |w, e: &ClickEvent, window, cx| {
                cx.stop_propagation(); // The row behind opens the app.
                w.menu = if w.menu == Some(id) { None } else { Some(id) };
                if w.menu.is_some() && matches!(e, ClickEvent::Keyboard(_)) {
                    window.focus(&w.menu_focus);
                }
                cx.notify();
            }))
    }

    fn rule_menu(&self, info: &AppInfo, t: Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let id = info.id;
        let current = (info.rule, info.until.is_some());
        let hour = Lifetime::Minutes(60);
        let items = [("Allow", Rule::Allow, Lifetime::Always), ("Allow for 1 hour", Rule::Allow, hour), ("Block", Rule::Block, Lifetime::Always), ("Block for 1 hour", Rule::Block, hour), ("Clear rule", Rule::Unset, Lifetime::Always)];
        div().id("rule-menu").occlude().track_focus(&self.menu_focus).w(px(184.)).py(px(4.)).bg(t.plot).border_1().border_color(t.edge).rounded(px(3.)).text_color(t.text)
            // Not on the way back to the button that opened it: that click closes it itself.
            .on_mouse_down_out(cx.listener(|w, _, _, cx| { w.menu = None; cx.notify() }))
            .on_key_down(cx.listener(|w, e: &KeyDownEvent, window, cx| if let key @ ("down" | "up") = e.keystroke.key.as_str() {
                cx.stop_propagation(); // The page behind scrolls with the same keys.
                w.keyed(None::<&gpui::Entity<crate::input::TextInput>>, key == "down", window, cx)
            }))
            .children(items.into_iter().filter(|i| i.1 != Rule::Unset || info.rule != Rule::Unset).enumerate().map(|(i, (label, rule, life))| {
                let on = current == (rule, life != Lifetime::Always);
                div().id(("item", i)).tab_index(0).relative().h(px(30.)).px(px(10.)).border_2().border_color(gpui::transparent_black()).flex().items_center().gap(px(8.)).cursor_pointer().when(rule == Rule::Unset, |d| d.child(div().absolute().top(px(-2.)).left(px(-2.)).right(px(-2.)).h(px(1.)).bg(t.line)))
                    .hover(move |s| s.bg(t.hover)).active(move |s| s.bg(t.pressed)).focus(move |s| s.bg(t.hover).border_color(t.accent))
                    .child(div().w(px(14.)).flex_none().when(on, |d| d.child(icon("check", 14., t.text)))).child(label)
                    .on_click(cx.listener(move |w, _, win, cx| {
                        cx.stop_propagation();
                        win.focus(if w.detail.is_some() { &w.rule_focus } else { &w.list_focus });
                        w.set_rule(id, rule, life, cx)
                    }))
            }))
    }
}

/// The folder may be cut short, but never the file name.
pub fn path_line(path: &str, t: Theme) -> Div {
    let cut = path.rfind('\\').map_or(0, |i| i + 1);
    div().flex().min_w_0().child(small(t, path[..cut].to_string()).min_w_0().truncate()).child(small(t, path[cut..].to_string()).flex_none())
}

pub fn publisher(a: &AppInfo) -> String {
    match &a.publisher {
        Some(p) => p.clone(),
        None if a.checked => "No verified publisher".into(),
        None => "Checking the publisher".into(),
    }
}

pub fn place(r: &Remote) -> String {
    r.host.clone().unwrap_or_else(|| r.addr.to_string())
}

pub fn why(r: BlockReason) -> &'static str {
    match r {
        BlockReason::UserRule => "You blocked this app",
        BlockReason::AwaitingAnswer => "You hadn't answered yet",
        BlockReason::BlockAll => "Block all was on",
    }
}

struct Tip(&'static str);
impl Render for Tip {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = *cx.global::<Theme>();
        div().mt(px(4.)).max_w(px(340.)).px(px(8.)).py(px(4.)).bg(t.text).text_color(t.ground).rounded(px(3.)).font_family("IBM Plex Sans").text_size(px(12.)).line_height(px(16.)).child(self.0)
    }
}

pub fn tip(text: &'static str) -> impl Fn(&mut Window, &mut gpui::App) -> AnyView {
    move |_, cx| cx.new(|_| Tip(text)).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn samples(n: usize, apps: impl Fn(usize) -> Vec<(AppId, u64, u64)>) -> VecDeque<Tick> {
        (0..n).map(|i| Tick { unix_ms: i as i64 * 1000, total: Bytes::default(), apps: apps(i).into_iter().map(|(id, down, up)| (id, Bytes { down, up })).collect() }).collect()
    }

    /// The highest point of either side, in pixels.
    fn heights(s: &Swells, id: AppId) -> [f32; 2] {
        s.waves[&id].each_ref().map(|c| c.peak() as f32 * s.unit)
    }

    #[test]
    fn every_wave_fits_and_the_fastest_fills_most_of_the_row() {
        for (down, up) in [(3_000_000, 10), (10, 3_000_000), (1_000_001, 700_000), (12_000, 0), (0, 1), (u64::MAX / 4, u64::MAX / 4)] {
            let s = Swells::new(&samples(100, |_| vec![(1, down, up)]));
            let [d, u] = heights(&s, 1);
            assert!(d <= ABOVE + 0.1 && u <= BELOW + 0.1, "{down} {up}: {d} {u}");
            assert!(down.max(up) < 40_000 || d > ABOVE * 0.6 || u > BELOW * 0.6, "{down} {up}: {d} {u}");
        }
    }

    #[test]
    fn a_hundredth_of_the_speed_has_a_tenth_of_the_height_for_every_app_and_side() {
        let s = Swells::new(&samples(100, |_| vec![(1, 1_000_000, 100_000), (2, 10_000, 0)]));
        let ([fast, up], [slow, _]) = (heights(&s, 1), heights(&s, 2));
        assert!((fast / slow - 10.).abs() < 0.05 && (fast / up - 10f32.sqrt()).abs() < 0.02, "{fast} {slow} {up}");
    }

    #[test]
    fn only_the_last_minute_counts() {
        // App 1 stopped long ago, app 2 five seconds before the minute began, app 3 in the last second.
        let s = Swells::new(&samples(200, |i| [(1, i < 100), (2, i == 135), (3, i == 199)].into_iter().filter(|a| a.1).map(|a| (a.0, 50_000, 0)).collect()));
        assert!(!s.waves.contains_key(&1) && s.waves.contains_key(&3));
        let c = &s.waves[&2][0]; // Its tail, thanks to the smoothing, still reaches in at the left.
        assert!(c.value(0.) > 0. && c.value(10.) == 0.);
        let c = &s.waves[&3][0];
        assert!(c.value(30.) == 0. && c.value(60.) > 0.);
        assert_eq!(s.known, SECONDS);
    }

    #[test]
    fn seconds_before_the_first_sample_are_not_drawn_as_zero() {
        let s = Swells::new(&samples(12, |_| vec![(1, 5_000, 0), (2, 0, 0)]));
        assert_eq!((s.known, s.waves.len()), (12, 1));
        let s = Swells::new(&samples(0, |_| vec![]));
        assert_eq!((s.known, s.waves.len()), (0, 0));
    }
}
