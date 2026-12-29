//! The log and the device list.
use crate::{assets::icon, glide, model::{times, Model}, theme::Theme, time, traffic::{place, why}, ui::*, OrcaWire};
use gpui::{div, prelude::*, px, uniform_list, AnyElement, Context, FontWeight, KeyDownEvent, ScrollStrategy, UniformListScrollHandle, Window};
use orcawire_proto::*;
use std::{cmp::Reverse, collections::HashMap, net::IpAddr};

/// As many rows as the service sends at once.
pub const PAGE: usize = 500;
/// Lines kept before the log is made again from what the window still holds.
const LIMIT: usize = 8_000;
const DAY: i64 = 86_400;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Filter {
    All,
    Blocked,
    NewApps,
    Changes,
}

pub const FILTERS: [(&str, Filter); 4] = [("All", Filter::All), ("Blocked", Filter::Blocked), ("New apps", Filter::NewApps), ("Changes", Filter::Changes)];

impl Filter {
    fn keeps(self, k: AlertKind) -> bool {
        use AlertKind::*;
        match self {
            Self::All => true,
            Self::Blocked => k == Blocked,
            Self::NewApps => k == FirstActivity,
            Self::Changes => matches!(k, AppChanged | DnsChanged | ProxyChanged | NewDevice | Tampering | Switched),
        }
    }
}

pub struct Entry {
    pub at: i64,
    pub kind: AlertKind,
    pub app: Option<AppId>,
    /// What an alert says; empty for a blocked connection, which has `block` instead.
    pub text: String,
    pub block: Option<(Remote, BlockReason, u32)>,
}

impl Entry {
    fn alert(a: &Alert) -> Self {
        Self { at: a.at, kind: a.kind, app: a.app, text: a.detail.clone(), block: None }
    }

    /// Named when drawn, so an app that gets its name later is not stuck as unknown.
    pub fn title(&self, model: &Model) -> String {
        let app = || self.app.and_then(|i| model.apps.get(&i)).map_or("An unknown app", |a| &a.info.name);
        match self.kind {
            AlertKind::FirstActivity => format!("First connection seen from {}", app()),
            AlertKind::AppChanged => format!("{} was updated or changed", app()),
            AlertKind::DnsChanged => "DNS servers changed".into(),
            AlertKind::ProxyChanged => "Proxy settings changed".into(),
            AlertKind::NewDevice => "New device on your network".into(),
            AlertKind::PlanThreshold => "Data plan alert".into(),
            AlertKind::Blocked => format!("{} was blocked", app()),
            AlertKind::ServiceProblem => "OrcaWire had a problem".into(),
            AlertKind::Tampering => "Something interfered with OrcaWire".into(),
            AlertKind::Switched => "Firewall setting changed".into(),
        }
    }

    fn line(&self) -> String {
        match &self.block {
            Some((r, reason, n)) => format!("{}, port {}. {}, {}", place(r), r.port, why(*reason), times(*n)),
            None => self.text.clone(),
        }
    }

    fn glyph(&self) -> &'static str {
        match self.kind {
            AlertKind::FirstActivity => "pulse",
            AlertKind::AppChanged | AlertKind::ServiceProblem | AlertKind::Tampering => "warning",
            AlertKind::DnsChanged | AlertKind::ProxyChanged => "globe",
            AlertKind::NewDevice => "devices",
            AlertKind::PlanThreshold => "chart-bar",
            AlertKind::Switched => "check",
            AlertKind::Blocked => "prohibit",
        }
    }
}

/// Blocked attempts with the same key are one line: app, address, port, reason and local day.
type Same = (AppId, IpAddr, u16, u8, i64);

#[derive(Clone, PartialEq, Debug)]
enum Line {
    Day(String),
    /// A place in `Log::pool`.
    Entry(usize),
    Older,
    /// Why there is nothing further down.
    End,
}

#[derive(Default)]
pub struct Log {
    /// In the order things arrived; `lines` puts them in order of time.
    pool: Vec<Entry>,
    same: HashMap<Same, usize>,
    lines: Vec<Line>,
    counts: [usize; 4],
    pub filter: Option<Filter>,
    /// The service has older alerts than the ones here.
    pub older: bool,
    pub asking: bool,
    full: bool,
    pub ready: bool,
    /// `lines` is out of date and may be made again at any time.
    pub stale: bool,
    /// New lines not shown yet, because showing them would move what is being read.
    fresh: usize,
    day: i64,
    at: Option<usize>,
    pub list: UniformListScrollHandle,
}

impl Log {
    pub fn set(&mut self, alerts: &[Alert], blocked: &[BlockedRow], off: i64) {
        self.pool.clear();
        self.same.clear();
        self.pool.extend(alerts.iter().map(Entry::alert));
        blocked.iter().for_each(|b| { self.merge(b, off); });
        self.full = blocked.len() >= PAGE;
        (self.ready, self.stale, self.at) = (true, true, None);
    }

    pub fn alert(&mut self, a: &Alert) {
        self.pool.push(Entry::alert(a));
        self.fresh += 1;
    }

    pub fn extend(&mut self, older: &[Alert]) {
        self.pool.extend(older.iter().map(Entry::alert));
        self.stale = true;
    }

    /// Adds a blocked connection as it happens. False when it is time to start over with `set`.
    pub fn block(&mut self, b: &BlockedRow, off: i64) -> bool {
        self.fresh += self.merge(b, off) as usize;
        self.pool.len() < LIMIT
    }

    /// True for a new line, false when it only raised the count of one.
    fn merge(&mut self, b: &BlockedRow, off: i64) -> bool {
        let key = (b.app, b.remote.addr, b.remote.port, b.reason as u8, (b.at + off).div_euclid(DAY));
        if let Some(e) = self.same.get(&key).and_then(|i| self.pool.get_mut(*i)) {
            e.at = e.at.max(b.at);
            if let Some((remote, _, n)) = &mut e.block {
                *n = n.saturating_add(b.count);
                if remote.host.is_none() { remote.host = b.remote.host.clone() }
            }
            return false;
        }
        self.same.insert(key, self.pool.len());
        self.pool.push(Entry { at: b.at, kind: AlertKind::Blocked, app: Some(b.app), text: String::new(), block: Some((b.remote.clone(), b.reason, b.count)) });
        true
    }

    fn filter(&self) -> Filter {
        self.filter.unwrap_or(Filter::All)
    }

    fn lay(&mut self, now: i64, off: i64) {
        let filter = self.filter();
        self.counts = FILTERS.map(|(_, f)| self.pool.iter().filter(|e| f.keeps(e.kind)).count());
        let mut order: Vec<usize> = (0..self.pool.len()).filter(|&i| filter.keeps(self.pool[i].kind)).collect();
        order.sort_by_key(|&i| Reverse(self.pool[i].at));
        self.lines.clear();
        let today = (now + off).div_euclid(DAY);
        let mut last = None;
        for i in order {
            let day = (self.pool[i].at + off).div_euclid(DAY);
            if last != Some(day) {
                self.lines.push(Line::Day(match today - day { 0 => "Today".into(), 1 => "Yesterday".into(), _ => time::day(self.pool[i].at, off) }));
                last = Some(day);
            }
            self.lines.push(Line::Entry(i));
        }
        if self.older && filter != Filter::Blocked {
            self.lines.push(Line::Older);
        } else if self.full && matches!(filter, Filter::All | Filter::Blocked) {
            self.lines.push(Line::End);
        }
        (self.stale, self.fresh, self.day) = (false, 0, today);
    }

    /// The entries of the open tab, newest first.
    pub fn shown(&self) -> impl Iterator<Item = &Entry> {
        self.lines.iter().filter_map(|l| match l { Line::Entry(i) => self.pool.get(*i), _ => None })
    }
}

/// Where a key moves the marked row of a list, skipping rows that cannot be chosen.
pub fn step(key: &str, at: Option<usize>, n: usize, can: impl Fn(usize) -> bool) -> Option<usize> {
    let after = |from: usize| (from..n).find(|&i| can(i));
    let before = |to: usize| (0..to.min(n)).rev().find(|&i| can(i));
    match key {
        "down" => after(at.map_or(0, |i| i + 1)),
        "up" => before(at?),
        "pagedown" => after(at.map_or(0, |i| i + 10)).or_else(|| before(n)),
        "pageup" => before(at?.saturating_sub(9)).or_else(|| after(0)),
        "home" => after(0),
        "end" => before(n),
        _ => None,
    }
}

impl OrcaWire {
    pub fn log_page(&mut self, t: Theme, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let page = div().flex_1().min_h_0().flex().flex_col();
        if !self.log.ready { return page.into_any_element() }
        let (now, off) = (time::now(), time::offset());
        // New lines wait while someone points at the list or has scrolled into it.
        let reading = self.over_list || self.log.list.0.borrow().base_handle.offset().y < px(0.);
        if self.log.stale || self.log.day != (now + off).div_euclid(DAY) || (self.log.fresh > 0 && !reading) {
            self.log.lay(now, off);
        }
        let wire = glide::tabs("filter", FILTERS.iter().position(|f| f.1 == self.log.filter()), window, cx);
        let l = &self.log;
        let (filter, ring, fresh, count) = (l.filter(), self.keys, l.fresh, l.lines.len());
        let bar = div().h(px(BAR)).flex_none().pl(px(PAD - 12.)).pr(px(PAD)).flex().items_center()
            .children(FILTERS.iter().zip(l.counts).map(|(&(name, f), n)| {
                let more = (l.older && f != Filter::Blocked) || (l.full && f == Filter::Blocked);
                gliding(name, name, filter == f, &wire, ring, t).child(small(t, if more { format!("{n}+") } else { n.to_string() }).ml(px(6.)))
                    .on_click(cx.listener(move |w, _, _, cx| {
                        (w.log.filter, w.log.stale, w.log.at) = (Some(f), true, None);
                        w.log.list.scroll_to_item(0, ScrollStrategy::Top);
                        cx.notify()
                    }))
            }))
            // Up here, so that saying so moves nothing in the list either.
            .child(div().flex_1()).when(fresh > 0, |d| d.child(div().mr(px(16.)).child(button("fresh", format!("Show {fresh} new"), t.text, ring, t).on_click(cx.listener(|w, _, _, cx| {
                w.log.stale = true;
                w.log.list.scroll_to_item(0, ScrollStrategy::Top);
                cx.notify()
            })))))
            .when(l.counts[0] > 0, |d| d.child(button("export", "Export", t.text, ring, t).on_click(cx.listener(|w, _, _, cx| w.export_log(cx)))));
        if count == 0 {
            let (title, text) = match filter {
                Filter::All => ("Nothing logged yet", "First connections, changed apps and blocked attempts are listed here."),
                Filter::Blocked => ("Nothing blocked", "While Record history is on, connections OrcaWire stops are listed here with the reason."),
                Filter::NewApps => ("No new apps", "While Record history is on, an app is listed here the first time OrcaWire sees it use the network."),
                Filter::Changes => ("No changes", "Changed app files, DNS servers, proxy settings and new devices are listed here."),
            };
            return page.child(bar).child(empty(t, title, text)).into_any_element();
        }
        let list = uniform_list("log", count, cx.processor(move |w: &mut Self, r: std::ops::Range<usize>, window: &mut Window, cx| {
            let focused = w.list_focus.is_focused(window);
            r.map(|i| w.log_line(i, off, focused, t, cx)).collect::<Vec<_>>()
        })).track_scroll(l.list.clone()).flex_1();
        page.child(bar)
            .child(div().id("log-list").flex_1().min_h_0().flex().flex_col().border_t_1().border_color(t.line).track_focus(&self.list_focus).on_key_down(cx.listener(Self::log_key))
                .on_hover(cx.listener(|w, over: &bool, _, cx| {
                    w.over_list = *over;
                    if w.log.fresh > 0 { cx.notify() }
                }))
                .child(crate::scroll::listed("log-bar", &self.log.list, t, list).child(crate::scene::floor_under(t, count)))).into_any_element()
    }

    fn log_line(&self, i: usize, off: i64, focused: bool, t: Theme, cx: &mut Context<Self>) -> AnyElement {
        let here = focused && self.log.at == Some(i);
        let marked = |d: gpui::Stateful<gpui::Div>| d.relative().bg(t.hover).child(div().absolute().left_0().top_0().bottom_0().w(px(3.)).bg(t.accent));
        match self.log.lines.get(i) {
            Some(Line::Day(name)) => row(t).items_end().pb(px(8.)).child(small(t, name.clone()).font_weight(FontWeight::MEDIUM).text_color(t.text)).into_any_element(),
            Some(Line::End) => row(t).border_b_0().child(lead(div())).child(small(t, format!("The newest {PAGE} blocked records are listed."))).into_any_element(),
            Some(Line::Older) => row(t).id("older").border_b_0().cursor_pointer().hover(move |s| s.bg(t.hover)).active(move |s| s.bg(t.pressed)).when(here, marked)
                .child(lead(icon("caret-down", 14., t.text))).child(if self.log.asking { "Loading older entries" } else { "Show older" })
                .on_click(cx.listener(|w, _, _, cx| w.show_older(cx))).into_any_element(),
            Some(&Line::Entry(n)) => {
                let Some(e) = self.log.pool.get(n) else { return row(t).into_any_element() };
                let ink = if e.kind == AlertKind::Blocked { t.blocked } else { t.text };
                row(t).id(("log", i)).when(here, marked).child(lead(icon(e.glyph(), 18., ink))).child(small(t, time::clock(e.at, off)).w(px(40.)).flex_none())
                    .child(div().flex_1().min_w_0().child(strong(e.title(&self.model)).truncate()).child(small(t, e.line()).truncate()))
                    .when_some(e.app.filter(|a| self.model.apps.contains_key(a)), |d, id| d.cursor_pointer().hover(move |s| s.bg(t.hover)).active(move |s| s.bg(t.pressed)).child(icon("caret-right", 14., t.muted)).on_click(cx.listener(move |w, _, _, cx| {
                        w.log.at = Some(i);
                        w.open_app(id, cx)
                    }))).into_any_element()
            }
            None => row(t).into_any_element(),
        }
    }

    fn log_key(&mut self, e: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        if !self.list_focus.is_focused(window) || e.keystroke.modifiers.modified() {
            return;
        }
        let l = &self.log;
        let key = e.keystroke.key.as_str();
        if matches!(key, "enter" | "space") && !e.is_held {
            match l.at.and_then(|i| l.lines.get(i)) {
                Some(Line::Older) => self.show_older(cx),
                Some(Line::Entry(i)) => if let Some(app) = l.pool.get(*i).and_then(|e| e.app) { self.open_app(app, cx) },
                _ => {}
            }
        } else if let Some(i) = step(key, l.at, l.lines.len(), |i| matches!(l.lines[i], Line::Entry(_) | Line::Older)) {
            // The day above the first line comes into view with it.
            l.list.scroll_to_item(if i == 1 { 0 } else { i }, ScrollStrategy::Top);
            self.log.at = Some(i);
            cx.notify();
        }
    }

    pub fn devices_page(&self, t: Theme, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let wide = window.viewport_size().width >= px(1000.);
        // One width for both words, so the button stays under the pointer.
        let button = button("scan", if self.scanning.is_some() { "Scanning" } else { "Scan network" }, if self.scanning.is_some() { t.muted } else { t.text }, self.keys, t).w(px(124.)).on_click(cx.listener(|w, _, _, cx| if w.scanning.is_none() { w.scan(cx) }));
        let body = match &self.devices {
            None => div().flex_1().into_any_element(),
            Some(d) if d.is_empty() => empty(t, "No devices yet", "Select Scan network to look for devices. OrcaWire contacts up to 254 addresses on each local network this PC is connected to."),
            Some(d) => {
                let (now, off) = (time::now(), time::offset());
                crate::scroll::keyed("devices-bar", &self.devices_at, self.keys, t, uniform_list("devices", d.len(), cx.processor(move |w: &mut Self, r: std::ops::Range<usize>, _, _| r.filter_map(|i| {
                    let all = w.devices.as_ref()?;
                    let x = all.get(i)?;
                    let mac = x.mac.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
                    let name = match &x.name { Some(n) => strong(n.clone()), None => div().text_color(t.muted).child("Unnamed device") };
                    Some(row(t).child(lead(icon("devices", 18., t.muted)))
                        .child(div().flex_1().min_w_0().flex().items_center().gap(px(8.)).child(name.min_w_0().truncate()).when(is_new(x, all, now), |d| d.child(small(t, "New").flex_none().text_color(t.text).font_weight(FontWeight::MEDIUM))))
                        .child(div().w(px(180.)).flex_none().truncate().child(x.addr.to_string())).when(wide, |d| d.child(div().w(px(150.)).flex_none().text_color(t.muted).child(mac)))
                        .child(col(COL).text_color(t.muted).child(time::stamp(x.first_seen, now, off))).child(col(COL).text_color(t.muted).child(time::ago(x.last_seen, now))))
                }).collect::<Vec<_>>())).track_scroll(self.devices_at.clone()).flex_1()).child(crate::scene::floor_under(t, d.len())).into_any_element()
            }
        };
        div().flex_1().min_h_0().flex().flex_col()
            .child(div().h(px(BAR)).flex_none().px(px(PAD)).flex().items_center().child(div().flex_1().text_color(t.muted).child("Devices this PC has seen on the local network"))
                .children(self.scanning.map(|since| glide::signal(since, t))).child(button))
            .child(head(t).border_t_1().child(lead(div())).child(div().flex_1().child("Device")).child(div().w(px(180.)).flex_none().child("Address")).when(wide, |d| d.child(div().w(px(150.)).flex_none().child("Hardware address")))
                .child(col(COL).child("First seen")).child(col(COL).child("Last seen")))
            .child(body).into_any_element()
    }
}

pub fn latest_first(mut d: Vec<Device>) -> Vec<Device> {
    d.sort_by_key(|d| (Reverse(d.last_seen), d.addr));
    d
}

/// First seen within a day, on a network OrcaWire already knew: the first look finds everything new.
fn is_new(d: &Device, all: &[Device], now: i64) -> bool {
    now - d.first_seen < DAY && all.iter().any(|x| now - x.first_seen >= DAY)
}

impl Log {
    /// Marks the first line the keys can stand on, unless one is marked.
    pub fn mark_first(&mut self) {
        self.at = self.at.or_else(|| self.lines.iter().position(|l| matches!(l, Line::Entry(_) | Line::Older)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_798_460_000;

    fn log() -> (Log, Model) {
        let mut m = Model::default();
        crate::model::demo_apps().into_iter().for_each(|a| m.put_app(a));
        let (a, b) = crate::model::demo_log(NOW);
        let mut l = Log::default();
        l.set(&a, &b, 0);
        l.lay(NOW, 0);
        (l, m)
    }

    #[test]
    fn the_log_mixes_both_kinds_newest_first() {
        let (l, m) = log();
        let at: Vec<i64> = l.shown().map(|e| e.at).collect();
        assert!(at.len() == l.counts[0] && at.windows(2).all(|w| w[0] >= w[1]));
        let e = l.shown().next().unwrap();
        assert_eq!((e.title(&m), e.line()), ("Kiln Updater was blocked".into(), "updates.kiln.example, port 443. You blocked this app, 14 attempts".into()));
        assert_eq!(l.lines[0], Line::Day("Today".into()));
    }

    #[test]
    fn repeated_blocks_share_a_line_until_the_day_ends() {
        let (mut l, _) = log();
        let before = l.pool.len();
        let mut b = crate::model::demo_log(NOW).1.remove(0);
        (b.at, b.count) = (NOW + 5, 2);
        assert!(l.block(&b, 0));
        assert_eq!((l.pool.len(), l.fresh), (before, 0));
        l.lay(NOW + 5, 0);
        assert_eq!(l.shown().next().and_then(|e| Some((e.at, e.block.as_ref()?.2))), Some((NOW + 5, 16)));
        b.at += DAY;
        l.block(&b, 0);
        b.remote.port = 80;
        l.block(&b, 0);
        assert_eq!((l.pool.len(), l.fresh), (before + 2, 2));
    }

    #[test]
    fn tabs_filter_and_offer_older_entries() {
        let (mut l, _) = log();
        (l.older, l.filter) = (true, Some(Filter::Blocked));
        l.lay(NOW, 0);
        assert!(l.shown().all(|e| e.kind == AlertKind::Blocked) && l.shown().count() == l.counts[1] && !l.lines.contains(&Line::Older));
        l.filter = Some(Filter::Changes);
        l.lay(NOW, 0);
        assert_eq!((l.shown().count(), l.lines.last()), (l.counts[3], Some(&Line::Older)));
    }

    #[test]
    fn keys_skip_rows_that_cannot_be_chosen() {
        let can = |i: usize| i % 3 != 0;
        assert_eq!([step("down", None, 9, can), step("down", Some(2), 9, can), step("up", Some(4), 9, can), step("up", Some(1), 9, can)], [Some(1), Some(4), Some(2), None]);
        assert_eq!([step("end", None, 7, can), step("pagedown", Some(1), 7, can), step("pageup", Some(5), 7, can), step("home", Some(5), 0, can)], [Some(5), Some(5), Some(1), None]);
    }

    #[test]
    fn a_first_scan_marks_nothing_as_new() {
        let d = |first| Device { addr: [192, 0, 2, 1].into(), mac: [0; 6], name: None, first_seen: NOW - first, last_seen: NOW };
        let (old, new) = (d(9 * DAY), d(60));
        assert!(!is_new(&new, &[new.clone()], NOW) && is_new(&new, &[old.clone(), new.clone()], NOW) && !is_new(&old, &[old.clone()], NOW));
        assert_eq!(crate::traffic::publisher(&crate::model::demo_apps()[4]), "No verified publisher");
    }
}
