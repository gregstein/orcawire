//! Anti-theft: what changed on this PC, when, and which program did it where Windows says so. It reports and
//! judges nothing, like the log.
use crate::{assets::icon, glide, pages::step, news::label_of, theme::Theme, time, ui::*, undo::{label, offer}, OrcaWire, Page};
use gpui::{div, prelude::*, px, uniform_list, AnyElement, ClipboardItem, Context, Div, FontWeight, KeyDownEvent, ScrollStrategy, SharedString, UniformListScrollHandle, Window};
use orcawire_proto::*;
use std::time::{Duration, Instant};

/// Rows kept before the page asks for them again.
const LIMIT: usize = 5_000;
const DAY: i64 = 86_400;
/// The list of programs is asked for again after changes, but not more often than this.
const RECOUNT: Duration = Duration::from_secs(5);
/// Width of the program's name on a row.
const WHO: f32 = 190.;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Tab {
    All,
    In(Area),
    /// What each program changed.
    Processes,
}

const TABS: [(&str, Tab); 9] = [
    ("All", Tab::All), ("Files", Tab::In(Area::Files)), ("Registry", Tab::In(Area::Registry)), ("Processes", Tab::Processes), ("Services", Tab::In(Area::Services)),
    ("Startup", Tab::In(Area::Startup)), ("Accounts", Tab::In(Area::Accounts)), ("USB", Tab::In(Area::Usb)), ("Programs", Tab::In(Area::Programs)),
];

impl Tab {
    pub fn area(self) -> Option<Area> {
        match self { Self::In(a) => Some(a), _ => None }
    }

    /// The same choice the service makes: a startup entry in the registry is under both.
    fn keeps(self, c: &Change) -> bool {
        self.area().is_none_or(|a| c.area == a || (a == Area::Registry && c.area == Area::Startup && c.place.starts_with("HK")))
    }

    fn nothing(self) -> (&'static str, &'static str) {
        match self {
            Self::All => ("No changes yet", "What changes on this PC from now on is listed here, with the program behind it where Windows says so."),
            Self::In(Area::Files) => ("No file changes yet", "Files added, changed, renamed or deleted in your Desktop, Documents, Downloads, Pictures, Videos and Music folders and on USB drives are listed here. So are new, replaced and deleted program files elsewhere."),
            Self::In(Area::Registry) => ("No registry changes yet", "Changes to settings that decide what runs and how Windows protects itself are listed here. The rest of the registry changes all the time and isn't watched."),
            Self::In(Area::Services) => ("No service changes yet", "Services and drivers that are installed, removed or changed are listed here, and services that start or stop."),
            Self::In(Area::Startup) => ("No startup changes yet", "Programs added to or removed from sign-in and startup, and scheduled tasks, are listed here."),
            Self::In(Area::Accounts) => ("No sign-ins yet", "Sign-ins, unlocks, failed attempts and changes to the accounts of this PC are listed here."),
            Self::In(Area::Usb) => ("No devices yet", "USB devices, drives and memory cards are listed here when they are connected or disconnected."),
            Self::In(Area::Programs) => ("No program changes yet", "Programs that are installed, updated or uninstalled are listed here."),
            Self::Processes => ("No programs yet", "Programs that changed something on this PC are listed here, with what they changed."),
        }
    }
}

pub fn glyph(a: Area) -> &'static str {
    match a {
        Area::Files => "folder-open",
        Area::Registry => "gear",
        Area::Services => "hard-drives",
        Area::Startup => "play",
        Area::Accounts => "lock",
        Area::Usb => "plugs",
        Area::Programs => "app-window",
    }
}

fn files(n: u64) -> String {
    format!("{n} {}", if n == 1 { "file" } else { "files" })
}

/// One sentence on what happened.
pub fn title(c: &Change) -> String {
    use Action::*;
    let what = &c.what;
    let old = || c.before.as_deref().map_or("A file", |p| p.rsplit('\\').next().unwrap_or(p));
    if c.action == Missed { return what.clone() }
    if c.many {
        let (n, verb) = (files(c.count as u64), match c.action { Added => "added", Removed => "deleted", Renamed => "moved or renamed", Recycled => "moved to the Recycle Bin", _ => "changed" });
        return format!("{n} {verb} in {what}");
    }
    match (c.area, c.action) {
        (Area::Files, Added) => format!("{what} was added"),
        (Area::Files, Removed) => format!("{what} was deleted"),
        (Area::Files, Renamed) if c.before.is_none() => format!("{what} was put there by a move or rename"),
        (Area::Files, Renamed) if old() == what => format!("{what} was moved"),
        (Area::Files, Renamed) => format!("{} was renamed to {what}", old()),
        (_, Recycled) => format!("{what} was moved to the Recycle Bin"),
        (Area::Services | Area::Programs, Added) => format!("{what} was installed"),
        (Area::Programs, Removed) => format!("{what} was uninstalled"),
        (Area::Programs, Changed) => format!("{what} was updated or changed"),
        (_, Started) => format!("{what} started"),
        (_, Stopped) => format!("{what} stopped"),
        (Area::Startup, Added) => format!("{what} was added to startup"),
        (Area::Startup, Removed) => format!("{what} was removed from startup"),
        (Area::Accounts, Added) => format!("The account {what} was created"),
        (Area::Accounts, Removed) => format!("The account {what} was deleted"),
        (_, SignedIn) => format!("{what} signed in"),
        (_, Unlocked) => format!("{what} unlocked this PC"),
        (_, SignInFailed) => format!("Failed sign-in: {what}"),
        (Area::Usb, Added) => format!("{what} was connected"),
        (Area::Usb, Removed) => format!("{what} was disconnected"),
        (_, Added) => format!("{what} was added"),
        (_, Removed) => format!("{what} was removed"),
        _ => format!("{what} was changed"),
    }
}

/// What is known besides, on one line.
pub fn line(c: &Change) -> String {
    let mut out = String::new();
    if c.undone { out += "Undone. " }
    if c.earlier { out += "While OrcaWire wasn't watching. " }
    out += &match (&c.before, &c.after) {
        _ if c.area == Area::Files && c.action == Action::Renamed => c.place.clone(),
        (Some(a), Some(b)) => format!("Was {}, now {}", said(a), said(b)),
        (None, Some(b)) => b.clone(),
        (Some(a), None) if c.area != Area::Files => format!("Was {}", said(a)),
        _ => c.place.clone(),
    };
    if c.count > 1 && !c.many { out += &format!(", {}", times(c.count)) }
    out
}

fn said(v: &str) -> &str {
    if v.is_empty() { "empty" } else { v }
}

fn times(n: u32) -> String {
    if n == 1 { "once".into() } else { format!("{n} times") }
}

/// Short, for a row.
fn who(c: &Change) -> SharedString {
    match &c.actor {
        Actor::Program { name, .. } => name.clone().into(),
        Actor::Ended => "A program that closed".into(),
        Actor::Unknown => "Program not known".into(),
        Actor::NotReported => "".into(),
    }
}

/// In full, with the reason when there is no answer.
pub fn program(c: &Change) -> String {
    match &c.actor {
        Actor::Program { name, path } if path.contains('\\') => format!("{name}, {path}"),
        Actor::Program { name, .. } => name.clone(),
        Actor::Ended => "A program that closed before OrcaWire could see its name.".into(),
        Actor::Unknown if c.area == Area::Files && c.action == Action::Changed => "Not known. Windows doesn't tell OrcaWire which program writes to a file that already exists.".into(),
        Actor::Unknown if c.earlier => "Not known. It changed while OrcaWire wasn't watching.".into(),
        Actor::Unknown => "Not known. Windows didn't name one program for this change.".into(),
        Actor::NotReported => "Windows doesn't report which program is behind this.".into(),
    }
}

fn when(c: &Change, now: i64, off: i64) -> String {
    let from = time::stamp(c.first, now, off);
    let found = if c.earlier { format!("Found {from}. It changed some time before that.") } else { from };
    if c.count < 2 && c.last - c.first < 60 { return found }
    format!("{found}, {} until {}", times(c.count), time::stamp(c.last, now, off))
}

#[derive(Clone, PartialEq, Debug)]
enum Line {
    Day(String),
    /// A place in `View::rows`.
    Change(usize),
    Older,
}

pub struct View {
    pub tab: Tab,
    /// Only what this program changed: its path and name.
    pub by: Option<(String, String)>,
    /// Newest first, which is by id.
    rows: Vec<Change>,
    lines: Vec<Line>,
    pub older: bool,
    pub asking: bool,
    pub ready: bool,
    /// What happened since the newest were asked for. The answer may have been read before it.
    late: Option<Vec<Change>>,
    stale: bool,
    /// New rows not shown yet, because showing them would move what is being read.
    fresh: usize,
    day: i64,
    pub changers: Option<Vec<Changer>>,
    counted: Option<Instant>,
    at: Option<usize>,
    /// The change shown in full below the list.
    open: Option<i64>,
    list: UniformListScrollHandle,
    programs: UniformListScrollHandle,
}

impl Default for View {
    fn default() -> Self {
        Self {
            tab: Tab::All, by: None, rows: vec![], lines: vec![], older: false, asking: false, ready: false, late: None, stale: true, fresh: 0, day: 0,
            changers: None, counted: None, at: None, open: None, list: Default::default(), programs: Default::default(),
        }
    }
}

impl View {
    /// The programs are shown, not changes.
    pub fn listing(&self) -> bool {
        self.tab == Tab::Processes && self.by.is_none()
    }

    fn turn(&mut self, tab: Tab, by: Option<(String, String)>) {
        *self = Self { tab, by, changers: self.changers.take(), counted: self.counted, programs: self.programs.clone(), ..Self::default() };
    }

    /// The history was deleted.
    pub fn clear(&mut self) {
        *self = Self { tab: self.tab, ready: true, changers: Some(vec![]), ..Self::default() };
    }

    pub fn set(&mut self, rows: Vec<Change>) {
        self.older = rows.len() >= crate::pages::PAGE;
        (self.rows, self.ready, self.asking) = (rows, true, false);
        let late = self.late.take().unwrap_or_default();
        self.add(&late);
        self.stale = true;
    }

    /// The newest are on their way.
    pub fn expect(&mut self) {
        self.late = Some(vec![]);
    }

    pub fn extend(&mut self, rows: Vec<Change>) {
        self.older = rows.len() >= crate::pages::PAGE;
        self.rows.extend(rows);
        (self.stale, self.asking) = (true, false);
    }

    /// The id to ask for older ones with.
    pub fn oldest(&self) -> Option<i64> {
        self.rows.last().map(|c| c.id)
    }

    /// Takes what just happened. False when it is time to ask for the newest again.
    pub fn add(&mut self, rows: &[Change]) -> bool {
        for c in rows {
            if !self.tab.keeps(c) || self.by.as_ref().is_some_and(|(path, _)| !matches!(&c.actor, Actor::Program { path: p, .. } if p == path)) {
                continue;
            }
            // Newest first, so the ones that still grow are near the front.
            match self.rows.binary_search_by(|r| c.id.cmp(&r.id)) {
                Ok(i) => self.rows[i] = c.clone(),
                Err(i) if i == self.rows.len() && self.older => {} // It is further back than what is loaded.
                Err(i) => {
                    self.rows.insert(i, c.clone());
                    // `lines` count from the front.
                    for l in &mut self.lines {
                        if let Line::Change(n) = l { *n += (*n >= i) as usize }
                    }
                    self.fresh += 1;
                }
            }
        }
        self.rows.len() < LIMIT
    }

    fn lay(&mut self, now: i64, off: i64) {
        let today = (now + off).div_euclid(DAY);
        let marked = self.at.and_then(|i| self.lines.get(i)).and_then(|l| match l { Line::Change(n) => self.rows.get(*n).map(|c| c.id), _ => None });
        self.lines.clear();
        let mut last = None;
        for (i, c) in self.rows.iter().enumerate() {
            let day = (c.first + off).div_euclid(DAY);
            if last != Some(day) {
                self.lines.push(Line::Day(match today - day { 0 => "Today".into(), 1 => "Yesterday".into(), _ => time::day(c.first, off) }));
                last = Some(day);
            }
            self.lines.push(Line::Change(i));
        }
        if self.older { self.lines.push(Line::Older) }
        // The mark stays on its change, wherever that is now.
        self.at = marked.and_then(|id| self.lines.iter().position(|l| matches!(l, Line::Change(n) if self.rows[*n].id == id)));
        (self.stale, self.fresh, self.day) = (false, 0, today);
    }

    /// The changes on the page, newest first.
    pub fn shown(&self) -> impl Iterator<Item = &Change> {
        self.lines.iter().filter_map(|l| match l { Line::Change(i) => self.rows.get(*i), _ => None })
    }

    fn opened(&self) -> Option<&Change> {
        let id = self.open?;
        self.rows.iter().find(|c| c.id == id)
    }

    /// Opens the newest one that has a program, for a look at it.
    pub fn open_first(&mut self) {
        self.open = self.rows.iter().find(|c| matches!(c.actor, Actor::Program { .. })).map(|c| c.id);
    }

    /// Opens this one once it is there.
    pub fn show(&mut self, id: Option<i64>) {
        self.open = id;
    }

    pub fn close(&mut self) -> bool {
        self.open.take().is_some()
    }

    pub fn mark_first(&mut self) {
        let first = if self.listing() { self.changers.as_ref().and_then(|c| (!c.is_empty()).then_some(0)) } else { self.lines.iter().position(|l| !matches!(l, Line::Day(_))) };
        self.at = self.at.or(first);
    }
}

impl OrcaWire {
    pub fn theft_page(&mut self, t: Theme, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let (now, off) = (time::now(), time::offset());
        let v = &mut self.theft;
        let reading = self.over_list || v.list.0.borrow().base_handle.offset().y < px(0.);
        if v.stale || v.day != (now + off).div_euclid(DAY) || (v.fresh > 0 && !reading) {
            v.lay(now, off);
        }
        let wire = glide::tabs("areas", TABS.iter().position(|x| x.1 == v.tab), window, cx);
        let v = &self.theft;
        let ring = self.keys;
        let bar = div().h(px(BAR)).flex_none().pl(px(PAD - 12.)).pr(px(PAD)).flex().items_center()
            .children(TABS.map(|(name, tab)| gliding(name, name, v.tab == tab, &wire, ring, t).on_click(cx.listener(move |w, _, _, cx| w.turn_to(tab, None, cx)))))
            .child(div().flex_1())
            .when(v.fresh > 0 && !v.listing(), |d| d.child(div().mr(px(12.)).child(button("fresh", format!("Show {} new", v.fresh), t.text, ring, t).on_click(cx.listener(|w, _, _, cx| {
                w.theft.stale = true;
                w.theft.list.scroll_to_item(0, ScrollStrategy::Top);
                cx.notify()
            })))))
            .when(!v.listing() && v.shown().next().is_some(), |d| d.child(button("export", "Export", t.text, ring, t).on_click(cx.listener(|w, _, _, cx| w.export_changes(cx)))));
        let page = div().flex_1().min_h_0().flex().flex_col().child(bar).children(self.resting(t, cx)).children(v.by.as_ref().map(|(path, name)| {
            head(t).h(px(48.)).border_t_1().child(button("all-programs", "All programs", t.text, ring, t).on_click(cx.listener(|w, _, _, cx| w.turn_to(Tab::Processes, None, cx))))
                .child(div().flex_1().min_w_0().flex().items_center().gap(px(12.)).child(strong(name.clone()).flex_none().text_size(px(14.)).text_color(t.text)).child(div().min_w_0().truncate().child(path.clone())))
        }));
        let (ready, count) = if v.listing() { (v.changers.is_some(), v.changers.as_ref().map_or(0, Vec::len)) } else { (v.ready, v.lines.len()) };
        if !ready { return page.into_any_element() }
        if count == 0 {
            let (title, text) = v.tab.nothing();
            // The strip above already says why.
            return page.child(if self.watches() { empty(t, title, text) } else { empty(t, title, "") }).into_any_element();
        }
        let listing = v.listing();
        let handle = if listing { &v.programs } else { &v.list };
        let list = uniform_list(if listing { "changers" } else { "changes" }, count, cx.processor(move |w: &mut Self, r: std::ops::Range<usize>, window: &mut Window, cx| {
            let focused = w.list_focus.is_focused(window);
            r.map(|i| if listing { w.changer_line(i, now, off, focused, t, cx) } else { w.change_line(i, off, focused, t, cx) }).collect::<Vec<_>>()
        })).track_scroll(handle.clone()).flex_1();
        page.child(div().id("changes-list").flex_1().min_h_0().flex().flex_col().border_t_1().border_color(t.line).track_focus(&self.list_focus).on_key_down(cx.listener(Self::theft_key))
                .on_hover(cx.listener(|w, over: &bool, _, cx| {
                    w.over_list = *over;
                    if w.theft.fresh > 0 { cx.notify() }
                }))
                .child(crate::scroll::listed("changes-bar", handle, t, list).child(crate::scene::floor_under(t, count))))
            .children(self.change_details(t, now, off, cx)).into_any_element()
    }

    pub fn watches(&self) -> bool {
        self.recording && self.tracking
    }

    /// Says that nothing new comes in, and offers to change that.
    fn resting(&self, t: Theme, cx: &mut Context<Self>) -> Option<Div> {
        let (text, label) = match (self.recording, self.tracking) {
            (true, true) => return None,
            (true, false) => ("Track changes is off, so nothing new is listed.", "Turn on"),
            (false, _) => ("Record history is off, so nothing new is listed.", "Open Settings"),
        };
        Some(crate::dock::strip(t, "eye-slash").child(div().flex_1().child(text)).child(button("rest", label, t.text, self.keys, t).on_click(cx.listener(|w, _, _, cx| {
            if w.recording { return w.set_tracking(true, cx) }
            w.open(Page::Settings, cx);
            w.show_section(crate::settings::Section::Data);
        }))))
    }

    fn change_line(&self, i: usize, off: i64, focused: bool, t: Theme, cx: &mut Context<Self>) -> AnyElement {
        let v = &self.theft;
        let here = focused && v.at == Some(i);
        match v.lines.get(i) {
            Some(Line::Day(name)) => row(t).items_end().pb(px(8.)).child(small(t, name.clone()).font_weight(FontWeight::MEDIUM).text_color(t.text)).into_any_element(),
            Some(Line::Older) => row(t).id("older").border_b_0().cursor_pointer().hover(move |s| s.bg(t.hover)).active(move |s| s.bg(t.pressed)).when(here, |d| marked(d, t))
                .child(lead(icon("caret-down", 14., t.text))).child(if v.asking { "Loading older changes" } else { "Show older" })
                .on_click(cx.listener(|w, _, _, cx| w.older_changes(cx))).into_any_element(),
            Some(&Line::Change(n)) => {
                let Some(c) = v.rows.get(n) else { return row(t).into_any_element() };
                let (id, open) = (c.id, v.open == Some(c.id));
                row(t).id(("change", i)).cursor_pointer().when(open, |d| d.bg(t.hover)).hover(move |s| s.bg(t.hover)).active(move |s| s.bg(t.pressed)).when(here, |d| marked(d, t))
                    .child(lead(icon(if c.action == Action::Missed { "warning" } else { glyph(c.area) }, 18., t.text))).child(small(t, time::clock(c.first, off)).w(px(40.)).flex_none())
                    .child(div().flex_1().min_w_0().child(strong(title(c)).truncate()).child(small(t, line(c)).truncate()))
                    .children(offer(c).filter(|_| at_hand(c)).map(|f| self.undo_button(("undo-row", i), c.clone(), label_of(f, self.undoing.busy(id)), t, cx)))
                    .when(v.by.is_none(), |d| d.child(div().w(px(WHO)).flex_none().truncate().text_color(if matches!(c.actor, Actor::Program { .. }) { t.text } else { t.muted }).child(who(c))))
                    .on_click(cx.listener(move |w, _, _, cx| {
                        w.theft.at = Some(i);
                        w.theft.open = if open { None } else { Some(id) };
                        cx.notify()
                    })).into_any_element()
            }
            None => row(t).into_any_element(),
        }
    }

    fn changer_line(&mut self, i: usize, now: i64, off: i64, focused: bool, t: Theme, cx: &mut Context<Self>) -> AnyElement {
        let Some(c) = self.theft.changers.as_ref().and_then(|c| c.get(i)).cloned() else { return row(t).into_any_element() };
        let image = self.app_icon(&c.path, cx);
        let by = (c.path.clone(), c.name.clone());
        row(t).id(("changer", i)).cursor_pointer().hover(move |s| s.bg(t.hover)).active(move |s| s.bg(t.pressed)).when(focused && self.theft.at == Some(i), |d| marked(d, t))
            .child(app_image(image, t))
            .child(div().flex_1().min_w_0().child(strong(c.name.clone()).truncate()).child(small(t, counted(&c.counts)).truncate()))
            .child(col(120.).text_color(t.muted).child(time::stamp(c.last, now, off))).child(icon("caret-right", 14., t.muted))
            .on_click(cx.listener(move |w, _, _, cx| w.turn_to(Tab::Processes, Some(by.clone()), cx))).into_any_element()
    }

    /// Below the list, so that opening it moves no row.
    fn change_details(&self, t: Theme, now: i64, off: i64, cx: &mut Context<Self>) -> Option<Div> {
        let c = self.theft.opened()?;
        let rows = details(c, now, off);
        let text = rows.iter().fold(title(c), |out, (name, value)| format!("{out}\r\n{name}: {value}"));
        let by = match &c.actor { Actor::Program { name, path } if self.theft.by.is_none() => Some((path.clone(), name.clone())), _ => None };
        let app = match &c.actor { Actor::Program { path, .. } => self.model.apps.values().find(|a| a.info.path.eq_ignore_ascii_case(path)).map(|a| a.info.id), _ => None };
        Some(div().id("change-details").flex_none().max_h(px(280.)).overflow_y_scroll().px(px(PAD)).py(px(12.)).flex().flex_col().gap(px(6.)).bg(t.plot).border_t_1().border_color(t.edge)
            .child(div().flex().items_center().gap(px(8.)).child(strong(title(c)).flex_1().min_w_0())
                .children(offer(c).map(|f| {
                    let (c, busy) = (c.clone(), self.undoing.busy(c.id));
                    filled("undo-change", if busy { "One moment" } else { label(&c, f, false) }, self.keys, t).on_click(cx.listener(move |w, _, _, cx| w.undo_change(&c, cx)))
                }))
                .when(c.area == Area::Programs && c.action == Action::Added, |d| d.child(button("installed", "Open Installed apps", t.text, self.keys, t).on_click(cx.listener(|w, _, _, cx| w.open_installed_apps(cx)))))
                .children(app.map(|id| button("its-app", "Its traffic", t.text, self.keys, t).on_click(cx.listener(move |w, _, _, cx| w.open_app(id, cx)))))
                .children(by.map(|by| button("its-changes", "All its changes", t.text, self.keys, t).on_click(cx.listener(move |w, _, _, cx| w.turn_to(Tab::Processes, Some(by.clone()), cx)))))
                .child(button("copy-change", "Copy", t.text, self.keys, t).on_click(cx.listener(move |_, _, _, cx| cx.write_to_clipboard(ClipboardItem::new_string(text.clone())))))
                .child(button("close-change", "Close", t.text, self.keys, t).on_click(cx.listener(|w, _, _, cx| { w.theft.close(); cx.notify() }))))
            .children(rows.into_iter().map(|(name, value)| div().flex().gap(px(12.)).child(small(t, name).w(px(72.)).flex_none().py(px(2.))).child(div().flex_1().min_w_0().child(value))))).map(|d| div().flex_none().child(d))
    }

    fn theft_key(&mut self, e: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        if !self.list_focus.is_focused(window) || e.keystroke.modifiers.modified() {
            return;
        }
        let v = &self.theft;
        let key = e.keystroke.key.as_str();
        let n = if v.listing() { v.changers.as_ref().map_or(0, Vec::len) } else { v.lines.len() };
        if matches!(key, "enter" | "space") && !e.is_held {
            if v.listing() {
                if let Some(c) = v.at.and_then(|i| v.changers.as_ref()?.get(i)) {
                    let by = (c.path.clone(), c.name.clone());
                    self.turn_to(Tab::Processes, Some(by), cx);
                }
                return;
            }
            match v.at.and_then(|i| v.lines.get(i)) {
                Some(Line::Older) => self.older_changes(cx),
                Some(Line::Change(i)) => {
                    let id = v.rows.get(*i).map(|c| c.id);
                    self.theft.open = if v.open == id { None } else { id };
                    cx.notify();
                }
                _ => {}
            }
        } else if let Some(i) = step(key, v.at, n, |i| v.listing() || !matches!(v.lines[i], Line::Day(_))) {
            let list = if v.listing() { &v.programs } else { &v.list };
            // The day above the first line comes into view with it.
            list.scroll_to_item(if i == 1 && !v.listing() { 0 } else { i }, ScrollStrategy::Top);
            self.theft.at = Some(i);
            cx.notify();
        }
    }

    pub fn turn_to(&mut self, tab: Tab, by: Option<(String, String)>, cx: &mut Context<Self>) {
        self.theft.turn(tab, by);
        self.ask_changes(cx);
        cx.notify();
    }

    /// Something changed while this page was open.
    pub fn theft_news(&mut self, rows: Vec<Change>, cx: &mut Context<Self>) {
        if self.page != Page::Theft {
            return; // Opening the page asks for everything.
        }
        if self.theft.listing() {
            if !self.over_list && self.theft.counted.is_none_or(|at| at.elapsed() >= RECOUNT) {
                self.theft.counted = Some(Instant::now());
                self.ask_changes(cx);
            }
        } else {
            let asked = self.theft.late.as_mut().map(|late| late.extend(rows.iter().cloned())).is_some();
            if self.theft.ready && !self.theft.add(&rows) && !asked { self.ask_changes(cx) }
        }
    }
}

/// Worth a button on the row itself. Files and services that start and stop are too many, so theirs is with the details.
fn at_hand(c: &Change) -> bool {
    c.area != Area::Files && !matches!(c.action, Action::Started | Action::Stopped)
}

fn marked(d: gpui::Stateful<Div>, t: Theme) -> gpui::Stateful<Div> {
    d.relative().bg(t.hover).child(div().absolute().left_0().top_0().bottom_0().w(px(3.)).bg(t.accent))
}

fn details(c: &Change, now: i64, off: i64) -> Vec<(&'static str, String)> {
    let mut out = vec![("When", when(c, now, off))];
    if c.undone { out.push(("State", "Undone with OrcaWire.".into())) }
    if !c.place.is_empty() { out.push((if c.area == Area::Usb { "Device" } else { "Where" }, c.place.clone())) }
    if let Some(b) = &c.before { out.push(("Before", said(b).into())) }
    if let Some(a) = &c.after { out.push((if c.before.is_some() { "Now" } else { "Details" }, said(a).into())) }
    if c.area != Area::Accounts && c.action != Action::Missed { out.push(("Program", program(c))) }
    out
}

/// "214 files, 3 registry settings, 1 service"
fn counted(counts: &[(Area, u64)]) -> String {
    counts.iter().map(|&(a, n)| {
        let (one, many) = match a {
            Area::Files => ("file change", "file changes"),
            Area::Registry => ("registry change", "registry changes"),
            Area::Services => ("service change", "service changes"),
            Area::Startup => ("startup change", "startup changes"),
            Area::Accounts => ("account change", "account changes"),
            Area::Usb => ("device", "devices"),
            Area::Programs => ("installed or updated program", "installed or updated programs"),
        };
        format!("{n} {}", if n == 1 { one } else { many })
    }).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{demo_changers, demo_changes};

    const NOW: i64 = 1_798_460_000;

    fn view(rows: Vec<Change>) -> View {
        let mut v = View::default();
        v.set(rows);
        v.lay(NOW, 0);
        v
    }

    fn ids(v: &View) -> Vec<i64> {
        v.shown().map(|c| c.id).collect()
    }

    #[test]
    fn sample_changes_cover_every_tab_and_read_as_sentences() {
        let all = demo_changes(NOW);
        assert!(all.windows(2).all(|w| w[0].id > w[1].id && w[0].first >= w[1].first), "newest first");
        for a in Area::ALL {
            assert!(all.iter().any(|c| c.area == a), "{a:?}");
        }
        for c in &all {
            for text in [title(c), line(c), program(c), when(c, NOW, 0)] {
                assert!(!text.is_empty() && !text.contains("  ") && !text.contains(" - ") && !text.contains('—'), "{text}");
            }
        }
        let by = demo_changers(NOW);
        assert!(by.iter().all(|b| all.iter().any(|c| matches!(&c.actor, Actor::Program { path, .. } if *path == b.path))));
    }

    #[test]
    fn what_windows_does_not_say_is_said() {
        let mut c = demo_changes(NOW).into_iter().find(|c| c.area == Area::Files && !c.many).unwrap();
        (c.action, c.actor) = (Action::Changed, Actor::Unknown);
        assert!(program(&c).contains("already exists"));
        c.action = Action::Removed;
        assert!(program(&c).starts_with("Not known"));
        c.earlier = true;
        assert!(program(&c).contains("wasn't watching") && line(&c).starts_with("While OrcaWire wasn't watching") && when(&c, NOW, 0).starts_with("Found"));
        c.actor = Actor::NotReported;
        assert!(program(&c).starts_with("Windows doesn't report") && who(&c).is_empty());
    }

    #[test]
    fn values_and_renames_show_both_sides() {
        let mut c = demo_changes(NOW).into_iter().find(|c| c.area == Area::Registry).unwrap();
        (c.before, c.after, c.count) = (Some("1".into()), Some(String::new()), 3);
        assert_eq!(line(&c), "Was 1, now empty, 3 times");
        (c.area, c.action, c.what, c.before, c.after) = (Area::Files, Action::Renamed, "b.txt".into(), Some(r"C:\d\a.txt".into()), None);
        assert_eq!(title(&c), "a.txt was renamed to b.txt");
        c.before = Some(r"C:\other\b.txt".into());
        assert_eq!(title(&c), "b.txt was moved");
    }

    #[test]
    fn news_grows_rows_waits_and_keeps_to_its_tab() {
        let all = demo_changes(NOW);
        let newest = all[0].clone();
        let mut v = view(all.clone());
        let before = ids(&v);
        let mut grown = all[2].clone();
        grown.count = 99;
        let fresh = Change { id: newest.id + 1, area: Area::Usb, ..newest.clone() };
        assert!(v.add(&[grown, fresh.clone()]));
        assert_eq!((v.fresh, ids(&v)), (1, before.clone()), "the new row waits, and the others stay what they were");
        assert_eq!(v.shown().nth(2).unwrap().count, 99);
        v.at = Some(1);
        v.lay(NOW, 0);
        assert_eq!((v.fresh, ids(&v)[0], v.at), (0, fresh.id, Some(2)), "the mark moves along");
        v.expect();
        v.late.as_mut().unwrap().push(Change { id: fresh.id + 1, ..fresh.clone() });
        v.set(all);
        v.lay(NOW, 0);
        assert_eq!((ids(&v)[0], v.late.is_none()), (fresh.id + 1, true), "an answer that was read earlier loses nothing");
        v.turn(Tab::In(Area::Files), None);
        v.set(vec![]);
        v.add(&[fresh]);
        v.lay(NOW, 0);
        assert!(ids(&v).is_empty());
    }

    #[test]
    fn one_program_shows_only_its_own_and_startup_entries_count_as_registry() {
        let all = demo_changes(NOW);
        let by = &demo_changers(NOW)[0];
        let mut v = View::default();
        v.turn(Tab::Processes, Some((by.path.clone(), by.name.clone())));
        v.set(vec![]);
        v.add(&all);
        v.lay(NOW, 0);
        assert!(!v.listing() && v.shown().count() > 0 && v.shown().all(|c| matches!(&c.actor, Actor::Program { path, .. } if *path == by.path)));
        let run = all.iter().find(|c| c.area == Area::Startup && c.place.starts_with("HK")).unwrap();
        assert!(Tab::In(Area::Registry).keeps(run) && Tab::In(Area::Startup).keeps(run) && !Tab::In(Area::Files).keeps(run));
    }

    #[test]
    fn older_rows_are_offered_and_a_late_one_from_further_back_is_left_out() {
        let one = demo_changes(NOW).remove(0);
        let mut v = view((0..crate::pages::PAGE as i64).map(|i| Change { id: 10_000 - i, ..one.clone() }).collect());
        assert!(v.older && v.lines.last() == Some(&Line::Older));
        v.add(&[Change { id: 3, ..one.clone() }]);
        assert_eq!((v.fresh, v.oldest()), (0, Some(9_501)));
        v.extend(vec![Change { id: 3, ..one }]);
        v.lay(NOW, 0);
        assert!(!v.older && ids(&v).last() == Some(&3));
    }
}
