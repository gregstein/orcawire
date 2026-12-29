//! One app: what it is, what can be checked about it, what started it, what it contacted and what
//! was blocked. It states facts and leaves the judgement to the reader.
use crate::{assets::{flag, icon}, graph::Range, known::{self, Mark, What}, model::{self, port_name}, proc::{self, Refused}, theme::Theme, time, traffic::{path_line, place, publisher, why}, ui::*, Detail, OrcaWire};
use gpui::{div, prelude::*, px, uniform_list, AnyElement, ClipboardItem, Context, Div, FontWeight, KeyDownEvent, ScrollHandle, SharedString, Stateful, UniformListScrollHandle, Window};
use orcawire_proto::*;
use std::time::Duration;

/// Processes shown for one origin until all are asked for.
const FEW: usize = 6;
/// Characters of a command line on screen. Copying gives all of it.
const LINE: usize = 1_500;
/// Width of the section names.
const SIDE: f32 = 116.;

#[derive(Clone, Copy, PartialEq, Default)]
pub enum Tab {
    #[default]
    Origin,
    Addresses,
    Blocked,
}

/// The process whose row is open. Its command line is dropped when the row closes.
struct Shown {
    pid: u32,
    started: i64,
    line: Option<Result<String, Refused>>,
}

#[derive(Default)]
pub struct View {
    tab: Tab,
    /// Apps to go back to, after following links from one to the next.
    trail: Vec<(AppId, Range, Tab)>,
    shown: Option<Shown>,
    all: bool,
    read: i64,
    late: bool,
    scroll: ScrollHandle,
    addresses: UniformListScrollHandle,
    blocked: UniformListScrollHandle,
}

impl View {
    /// What carries over when `app` opens: everything for the same app, only the way back for another.
    pub fn next(old: Option<Detail>, app: AppId) -> (Self, Option<Trace>) {
        match old {
            Some(d) if d.app == app => (Self { late: false, ..d.view }, d.trace),
            Some(mut d) => {
                d.view.trail.push((d.app, d.range, d.view.tab));
                let extra = d.view.trail.len().saturating_sub(20);
                d.view.trail.drain(..extra);
                (Self { trail: d.view.trail, ..Default::default() }, None)
            }
            None => Default::default(),
        }
    }
}

impl Detail {
    pub fn traced(&mut self, trace: Trace) {
        // The open row may belong to a process that has ended since.
        if self.view.shown.as_ref().is_some_and(|s| !trace.running.iter().any(|r| (r.pid, r.started) == (s.pid, s.started))) {
            self.view.shown = None;
        }
        self.trace = Some(trace);
        (self.view.read, self.view.late) = (time::now(), false);
    }
}

impl OrcaWire {
    /// Says so when the service doesn't answer, instead of loading for ever.
    pub fn await_trace(&self, cx: &mut Context<Self>) {
        let mine = self.want.trace;
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_secs(10)).await;
            let _ = this.update(cx, |w, cx| if let (true, Some(d)) = (w.want.trace == mine, &mut w.detail) {
                d.view.late = d.trace.is_none();
                cx.notify();
            });
        }).detach();
    }

    /// One step back: to the app whose link was followed, or to the page. False if no app is open.
    pub fn leave_app(&mut self, cx: &mut Context<Self>) -> bool {
        let Some(mut d) = self.detail.take() else { return false };
        while let Some((app, range, tab)) = d.view.trail.pop() {
            self.open_app_for(app, range, cx);
            if let Some(now) = &mut self.detail {
                (now.view.trail, now.view.tab) = (d.view.trail, tab);
                break;
            }
        }
        cx.notify();
        true
    }

    pub fn ask_trace(&mut self, cx: &mut Context<Self>) {
        let Some(app) = self.detail.as_ref().map(|d| d.app) else { return };
        if self.demo {
            self.detail.as_mut().unwrap().traced(model::demo_trace(app, time::now()));
        } else {
            self.want.trace = self.want.next();
            self.send(ToService::Trace { request: self.want.trace, app });
            self.detail.as_mut().unwrap().view.late = false;
            self.await_trace(cx);
        }
        cx.notify();
    }

    /// Opens or closes a process row. Only an open one has its command line read.
    fn show_process(&mut self, pid: u32, started: i64, cx: &mut Context<Self>) {
        let Some(d) = &mut self.detail else { return };
        cx.notify();
        if d.view.shown.take().is_some_and(|s| (s.pid, s.started) == (pid, started)) {
            return;
        }
        let Some(path) = self.model.apps.get(&d.app).map(|r| r.info.path.clone()) else { return };
        if self.demo {
            let line = if pid % 5 == 0 { Err(Refused::Rights) } else { Ok(format!("\"{path}\" --profile=\"Default\" --type=network --field=1718379636,412 --session={pid}")) };
            d.view.shown = Some(Shown { pid, started, line: Some(line) });
            return;
        }
        d.view.shown = Some(Shown { pid, started, line: None });
        let job = cx.background_executor().spawn(async move { proc::command_line(pid, started, &path) });
        cx.spawn(async move |this, cx| {
            let line = job.await;
            let _ = this.update(cx, |w, cx| if let Some(s) = w.detail.as_mut().and_then(|d| d.view.shown.as_mut()).filter(|s| (s.pid, s.started) == (pid, started)) {
                s.line = Some(line);
                cx.notify();
            });
        }).detach();
    }

    fn show_file(&mut self, path: String, cx: &mut Context<Self>) {
        let job = cx.background_executor().spawn(async move { proc::show_file(&path) });
        cx.spawn(async move |this, cx| if let Err(e) = job.await {
            let _ = this.update(cx, |w, cx| { w.say(e.into(), None, cx); cx.notify() });
        }).detach();
    }

    fn copy(&mut self, text: String, what: &str, cx: &mut Context<Self>) {
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.say(format!("{what} copied."), None, cx);
        cx.notify();
    }

    pub fn detail_scene(&mut self, name: &str, cx: &mut Context<Self>) {
        self.prompts.clear();
        let app = match name { "app-services" => 11, "app-lookalike" => 12, "app-kernel" => model::KERNEL, "app-ended" | "app-back" => 3, "app-gone" => 5, "app-blocked" => 4, _ => 1 };
        self.open_app(app, cx);
        match name {
            "app-process" => self.show_process(11_876, self.detail.as_ref().and_then(|d| d.trace.as_ref()?.running.last()).map_or(0, |r| r.started), cx),
            "app-back" => self.open_app(2, cx),
            _ => {}
        }
        let Some(d) = &mut self.detail else { return };
        match name {
            "app-addresses" => d.view.tab = Tab::Addresses,
            "app-blocked" => d.view.tab = Tab::Blocked,
            "app-loading" | "app-late" => (d.trace, d.view.late) = (None, name == "app-late"),
            "app-process" => d.view.scroll.set_offset(gpui::point(px(0.), px(-220.))),
            _ => {}
        }
    }

    pub fn detail_page(&mut self, t: Theme, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let Some((id, range, tab_now)) = self.detail.as_ref().map(|d| (d.app, d.range, d.view.tab)) else { return div().into_any_element() };
        let Some(info) = self.model.apps.get(&id).map(|r| r.info.clone()) else { return empty(t, "Unknown app", "OrcaWire no longer has a record of this app.") };
        let kernel = info.path == known::KERNEL;
        let image = self.app_icon(&info.path, cx);
        let ring = self.keys;
        let ranges = [("24 hours", Range::Day), ("7 days", Range::Week), ("30 days", Range::Month)];
        let d = self.detail.as_ref().unwrap();
        let hash = d.trace.as_ref().and_then(|t| t.file.sha256.clone());
        let tabs = [("Origin", Tab::Origin), ("Addresses", Tab::Addresses), ("Blocked", Tab::Blocked)];
        let (path, copied) = (info.path.clone(), info.path.clone());
        let wire = crate::glide::tabs("tab", tabs.iter().position(|x| x.1 == tab_now), window, cx);
        let bar = div().h(px(BAR)).flex_none().pl(px(PAD - 12.)).pr(px(PAD)).flex().items_center().border_b_1().border_color(t.line)
            .children(tabs.map(|(n, to)| gliding(n, n, tab_now == to, &wire, ring, t).on_click(cx.listener(move |w, _, _, cx| if let Some(d) = &mut w.detail {
                d.view.tab = to;
                cx.notify();
            }))))
            .child(div().flex_1())
            .when(tab_now == Tab::Origin && !kernel, |d| d
                .child(button("show-file", "Open file location", t.text, ring, t).on_click(cx.listener(move |w, _, _, cx| w.show_file(path.clone(), cx))))
                .child(button("copy-path", "Copy path", t.text, ring, t).ml(px(9.)).on_click(cx.listener(move |w, _, _, cx| w.copy(copied.clone(), "Path", cx))))
                .when_some(hash, |d, h| d.child(button("copy-hash", "Copy SHA-256", t.text, ring, t).ml(px(9.)).on_click(cx.listener(move |w, _, _, cx| w.copy(h.clone(), "SHA-256", cx))))));
        let page = match tab_now {
            Tab::Origin => self.origin(&info, t, cx),
            Tab::Addresses => self.addresses(t),
            Tab::Blocked => self.blocked_here(id, t, cx),
        };
        let scroll = self.detail.as_ref().filter(|_| tab_now == Tab::Origin).map(|d| d.view.scroll.clone());
        div().flex_1().min_h_0().flex().flex_col()
            // Here and not on the scrolled part, so the keys work wherever on the page the focus is.
            .when_some(scroll, |d, s| d.on_key_down(cx.listener(move |_, e: &KeyDownEvent, _, cx| if !e.keystroke.modifiers.modified() && scroll_by(&s, &e.keystroke.key) {
                cx.stop_propagation();
                cx.notify();
            })))
            .child(div().h(px(64.)).flex_none().px(px(PAD)).flex().items_center().gap(px(12.))
                .child(button("back", "Back", t.text, ring, t).on_click(cx.listener(|w, _, _, cx| { w.leave_app(cx); })))
                .child(app_image(image, t))
                .child(div().flex_1().min_w_0()
                    .child(div().flex().gap(px(12.)).items_baseline().child(div().min_w_0().font_weight(FontWeight::SEMIBOLD).truncate().child(info.name.clone())).child(small(t, if kernel { "Part of Windows".into() } else { publisher(&info) }).flex_none()))
                    .child(path_line(&info.path, t)))
                .child(self.rule_cell(&info, t, cx).px(px(8.)).track_focus(&self.rule_focus).when(ring, |d| d.focus(move |s| s.border_color(t.accent))))
                .child(views("span", &ranges, range, ring, t, window, cx, move |w, r, _, cx| w.open_app_for(id, r, cx))))
            .child(Self::still(self.detail.as_ref().and_then(|d| d.past.as_ref()), range, t).h(px(graph_height(window))))
            .child(bar).child(page).into_any_element()
    }

    // ---- Origin ----

    fn origin(&self, info: &AppInfo, t: Theme, cx: &mut Context<Self>) -> AnyElement {
        let d = self.detail.as_ref().unwrap();
        let (now, off) = (time::now(), time::offset());
        let file = d.trace.as_ref().map(|t| &t.file);
        let kernel = info.path == known::KERNEL;
        let changed = self.alerts.iter().find(|a| a.app == Some(info.id) && a.kind == AlertKind::AppChanged).map(|a| (a.at, a.detail.as_str()));
        let checks = known::checks(info, file, changed, now, off, &known::FOLDERS);
        crate::scroll::scrolled("origin-bar", &d.view.scroll, t, div().id("origin").flex_1().min_h_0().overflow_y_scroll().track_scroll(&d.view.scroll).tab_index(0).border_1().border_color(gpui::transparent_black())
            .when(self.keys, |d| d.focus(move |s| s.border_color(t.edge)))
            .child(section("What this is", t).border_t_0().child(what_it_is(info, file, d.view.late, t)))
            .when(!checks.is_empty(), |d| d.child(section("Checks", t).child(div().flex_1().min_w_0().flex().flex_col().gap(px(8.)).children(checks.into_iter().map(|c| {
                let (glyph, ink) = match c.mark { Mark::Verified => ("check", t.text), Mark::Note => ("info", t.muted), Mark::Look => ("warning", t.text), Mark::Time => ("clock", t.muted) };
                line(glyph, ink).child(div().flex_1().min_w_0().max_w(px(640.)).child(c.fact).when(!c.more.is_empty(), |d| d.child(small(t, c.more))))
            })))))
            .when(!kernel, |d| d.child(section("Started by", t).child(self.started_by(info, t, cx))))
            .when_some(file.filter(|f| !known::missing(f)), |d, f| d.child(section("File", t).child(file_facts(info, f, now, off, t)))))
            .into_any_element()
    }

    fn started_by(&self, info: &AppInfo, t: Theme, cx: &mut Context<Self>) -> Div {
        let body = div().flex_1().min_w_0().flex().flex_col();
        let d = self.detail.as_ref().unwrap();
        let again = |label: &'static str, cx: &mut Context<Self>| self.word(("again", 0), label, t).text_color(t.muted).on_click(cx.listener(|w, _, _, cx| w.ask_trace(cx)));
        let Some(trace) = &d.trace else {
            return if d.view.late { body.child("OrcaWire's service hasn't answered.").child(div().flex().child(again("Try again", cx))) } else { body.child(div().text_color(t.muted).child("Looking at its processes")) };
        };
        let (now, off) = (time::now(), time::offset());
        let groups = proc::groups(info.id, &info.path, &trace.running);
        let mut link = 0;
        let count = trace.running.len();
        let status = match count { 0 => "Not running".to_string(), 1 => "1 process".to_string(), n => format!("{n} processes") };
        let mut out = body.gap(px(12.)).child(div().h(px(20.)).flex().items_center().gap(px(12.)).child(small(t, format!("{status}, read at {}", time::clock(d.view.read, off)))).child(div().text_size(px(12.)).line_height(px(16.)).child(again("Read again", cx))));
        let mut hidden = 0;
        for g in &groups {
            let n = g.of.len();
            let lead = match n { 1 => String::new(), _ if n == count => "All started by".into(), n => format!("{n} processes, all started by") };
            let few = if d.view.all { n } else { n.min(FEW) };
            hidden += n - few;
            out = out.child(div().flex().flex_col()
                .child(div().pb(px(6.)).child(self.chain(&g.chain, info, &lead, &mut link, t, cx)))
                .children(g.of.iter().take(few).map(|r| self.process(r, now, off, t, cx))));
        }
        if hidden > 0 {
            out = out.child(div().flex().child(self.word(("all", 0), format!("Show {hidden} more"), t).on_click(cx.listener(|w, _, _, cx| if let Some(d) = &mut w.detail {
                d.view.all = true;
                cx.notify();
            }))));
        }
        // Remembered starts matter most for programs that are gone, so a running one shows fewer.
        for (i, l) in trace.launches.iter().take(if count == 0 { 5 } else { 2 }).enumerate() {
            let lead = format!("{} {} by", if i == 0 && count == 0 { "Last started" } else { "Earlier start" }, time::stamp(l.at, now, off));
            out = out.child(self.chain(&proc::chain(&l.parents), info, &lead, &mut link, t, cx));
        }
        out.when(count == 0 && trace.launches.is_empty(), |d| d.child(div().text_color(t.muted).child("OrcaWire hasn't recorded what started it.")))
    }

    /// "Tern Sync, started by Windows Explorer", each name opening its own page where it has one.
    fn chain(&self, parents: &[&Parent], info: &AppInfo, lead: &str, link: &mut usize, t: Theme, cx: &mut Context<Self>) -> Div {
        let row = div().flex().flex_wrap().gap_x(px(6.)).when(!lead.is_empty(), |d| d.child(div().text_color(t.muted).child(lead.to_string())));
        if parents.is_empty() {
            return row.child(if lead.is_empty() { "The program that started it has ended and wasn't recorded" } else { "a program that has ended and wasn't recorded" });
        }
        parents.iter().enumerate().fold(row, |d, (i, p)| {
            // The logo's nodes on a wire: one for each program.
            let wire = || div().w(px(14.)).h(px(1.)).bg(t.edge);
            let node = || div().size(px(7.)).flex_none().rounded_full().bg(t.accent);
            let d = d.when(i > 0, |d| d.child(div().flex().items_center().gap(px(6.)).child(wire()).child(small(t, "started by")).child(wire()))).child(div().h(px(20.)).flex().items_center().child(node()));
            let end = "";
            if proc::is_self(p, info.id, &info.path) {
                return d.child(strong(format!("{}{end}", if i == 0 && lead.is_empty() { "Itself" } else { "itself" })));
            }
            match p.app.filter(|a| self.model.apps.contains_key(a)) {
                Some(app) => {
                    *link += 1;
                    d.child(div().flex().min_w_0().child(self.word(("parent", *link), p.name.clone(), t).on_click(cx.listener(move |w, _, _, cx| w.open_app(app, cx)))).child(end))
                }
                None => d.child(strong(format!("{}{end}", p.name)).min_w_0()),
            }
        })
    }

    /// Underlined words that do something in place.
    fn word(&self, id: (&'static str, usize), label: impl Into<SharedString>, t: Theme) -> Stateful<Div> {
        div().id(id).tab_index(0).min_w_0().cursor_pointer().underline().rounded(px(2.)).active(move |s| s.bg(t.pressed))
            .map(|d| if self.keys { d.focus(move |s| s.bg(t.accent).text_color(t.ground)) } else { d.hover(move |s| s.bg(t.hover)) }).child(label.into())
    }

    fn process(&self, r: &Running, now: i64, off: i64, t: Theme, cx: &mut Context<Self>) -> Div {
        let (pid, started) = (r.pid, r.started);
        let shown = self.detail.as_ref().and_then(|d| d.view.shown.as_ref()).filter(|s| (s.pid, s.started) == (pid, started));
        let inside = proc::services(&r.services).iter().map(|s| s.1.as_str()).collect::<Vec<_>>().join(", ");
        let about = [inside, listening(&r.listening, 3)].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(". ");
        div().w_full().flex().flex_col().border_t_1().border_color(t.line)
            .child(div().id(("process", pid as usize)).tab_index(0).h(px(32.)).flex_none().px(px(2.)).border_2().border_color(gpui::transparent_black()).flex().items_center().gap(px(12.)).cursor_pointer().hover(move |s| s.bg(t.hover)).active(move |s| s.bg(t.pressed))
                .when(self.keys, |d| d.focus(move |s| s.border_color(t.accent)))
                .child(icon(if shown.is_some() { "caret-down" } else { "caret-right" }, 12., t.muted))
                .child(div().w(px(104.)).flex_none().child(format!("Process {pid}")))
                .child(div().w(px(132.)).flex_none().text_color(t.muted).whitespace_nowrap().child(if started > 0 { format!("since {}", time::stamp(started, now, off)) } else { String::new() }))
                .child(div().w(px(136.)).flex_none().text_color(t.muted).truncate().child(r.user.clone().unwrap_or_else(|| "User not known".into())))
                .child(div().flex_1().min_w_0().truncate().child(about))
                .on_click(cx.listener(move |w, _, _, cx| w.show_process(pid, started, cx))))
            .when_some(shown, |d, s| d.child(self.process_facts(r, s, t, cx)))
    }

    fn process_facts(&self, r: &Running, s: &Shown, t: Theme, cx: &mut Context<Self>) -> Div {
        let fact = |name: &'static str| div().flex().gap(px(12.)).child(small(t, name).w(px(104.)).flex_none().pt(px(2.)));
        let words = |s: String| div().flex_1().min_w_0().child(s);
        let line = match &s.line {
            None => words("Reading it".into()).text_color(t.muted),
            Some(Err(Refused::Rights)) => words("Not readable with your rights".into()).text_color(t.muted),
            Some(Err(Refused::Ended)) => words("This process has ended".into()).text_color(t.muted),
            Some(Ok(l)) if l.trim().is_empty() => words("Empty".into()).text_color(t.muted),
            Some(Ok(l)) => {
                let (total, all) = (l.chars().count(), l.clone());
                let text = l.chars().take(LINE).map(|c| if c.is_control() { ' ' } else { c }).collect::<String>();
                let note = if total > LINE { format!("The first {LINE} of {total} characters. ") } else { String::new() };
                words(text).child(div().pt(px(4.)).flex().flex_wrap().gap_x(px(12.)).text_size(px(12.)).line_height(px(16.))
                    .child(self.word(("copy-line", 0), "Copy command line", t).on_click(cx.listener(move |w, _, _, cx| w.copy(all.clone(), "Command line", cx))))
                    .child(small(t, format!("{note}It can hold passwords, so take care where you paste it."))))
            }
        };
        let services = proc::services(&r.services);
        div().pl(px(28.)).pr(px(12.)).py(px(8.)).flex().flex_col().gap(px(8.)).bg(t.plot).border_t_1().border_color(t.line)
            .child(fact("Command line").child(line))
            .when(!services.is_empty(), |d| d.child(fact("Services inside").child(div().flex_1().min_w_0().children(services.iter().map(|s| div().child(if s.0 == s.1 { s.0.clone() } else { format!("{} ({})", s.1, s.0) }))))))
            .when(!r.listening.is_empty(), |d| d.child(fact("Open ports").child(words(listening(&r.listening, usize::MAX)))))
            .child(fact("Started by").child(if r.parents.is_empty() { words("Not known. That program has ended.".into()) } else {
                div().flex_1().min_w_0().flex().flex_col().gap(px(4.)).children(r.parents.iter().map(|p| div().child(format!("{}, process {}", p.name, p.pid)).child(small(t, p.path.clone().unwrap_or_else(|| "File not known".into())))))
            }))
    }

    // ---- Addresses and blocks ----

    fn addresses(&self, t: Theme) -> AnyElement {
        let at = self.detail.as_ref().map(|d| d.view.addresses.clone()).unwrap_or_default();
        match self.detail.as_ref().and_then(|d| d.remotes.clone()) {
            None => div().flex_1().px(px(PAD)).pt(px(24.)).text_color(t.muted).child("Reading the addresses").into_any_element(),
            Some(r) if r.is_empty() => empty(t, "No addresses in this period", "Addresses are kept for 90 days."),
            Some(r) => div().flex_1().min_h_0().flex().flex_col()
                .child(head(t).child(div().flex_1().child("Address")).child(div().w(px(160.)).flex_none().child("Service")).child(col(COL).child("Downloaded")).child(col(COL).child("Uploaded")))
                .child(crate::scroll::keyed("remotes-bar", &at, self.keys, t, uniform_list("remotes", r.len(), move |range, _, _| range.map(|i| {
                    let (remote, b) = &r[i];
                    let port = remote.port.to_string();
                    row(t).child(country(remote, t))
                        .child(div().flex_1().min_w_0().child(div().truncate().child(place(remote))).child(small(t, if remote.host.is_some() { remote.addr.to_string() } else { "No name known".into() }).truncate()))
                        .child(div().w(px(160.)).flex_none().text_color(t.muted).truncate().child(port_name(&port).map_or(format!("Port {port}"), |n| format!("{n} ({port})"))))
                        .child(figure(b.down, false, t).w(px(COL)).flex_none()).child(figure(b.up, false, t).w(px(COL)).flex_none())
                }).collect::<Vec<_>>()).track_scroll(at.clone()).flex_1())).into_any_element(),
        }
    }

    fn blocked_here(&self, app: AppId, t: Theme, cx: &mut Context<Self>) -> AnyElement {
        let rows: Vec<usize> = self.blocked.iter().enumerate().filter(|(_, b)| b.app == app).map(|(i, _)| i).collect();
        if rows.is_empty() {
            return empty(t, "Nothing blocked recently", "Connections OrcaWire blocks for this app show here, with the reason.");
        }
        let at = self.detail.as_ref().map(|d| d.view.blocked.clone()).unwrap_or_default();
        div().flex_1().min_h_0().flex().flex_col()
            .child(head(t).child(div().flex_1().child("Address")).child(div().w(px(180.)).flex_none().child("Reason")).child(col(COL).child("Attempts")).child(col(COL).child("Last")))
            .child(crate::scroll::keyed("stopped-bar", &at, self.keys, t, uniform_list("stopped", rows.len(), cx.processor(move |w: &mut Self, range: std::ops::Range<usize>, _, _| {
                let (now, off) = (time::now(), time::offset());
                range.filter_map(|i| {
                    let b = w.blocked.get(*rows.get(i)?)?;
                    Some(row(t).child(country(&b.remote, t))
                        .child(div().flex_1().min_w_0().child(div().truncate().child(place(&b.remote))).child(small(t, format!("{}, port {}", b.remote.addr, b.remote.port)).truncate()))
                        .child(div().w(px(180.)).flex_none().flex().items_center().gap(px(8.)).child(icon("prohibit", 14., t.blocked)).child(div().min_w_0().truncate().child(why(b.reason))))
                        .child(col(COL).child(b.count.to_string())).child(col(COL).text_color(t.muted).child(time::stamp(b.at, now, off))))
                }).collect::<Vec<_>>()
            })).track_scroll(at.clone()).flex_1())).into_any_element()
    }
}

/// The graph on an app's own page.
pub fn graph_height(window: &Window) -> f32 {
    (f32::from(window.viewport_size().height) * 0.19).clamp(104., 220.)
}

pub fn scroll_by(s: &ScrollHandle, key: &str) -> bool {
    let (at, end, page) = (s.offset().y, -s.max_offset().height, s.bounds().size.height * 0.9);
    let to = match key {
        "down" => at - px(40.),
        "up" => at + px(40.),
        "pagedown" => at - page,
        "pageup" => at + page,
        "home" => px(0.),
        "end" => end,
        _ => return false,
    };
    s.set_offset(gpui::point(px(0.), to.max(end).min(px(0.))));
    true
}

fn section(name: &'static str, t: Theme) -> Div {
    div().mx(px(PAD)).py(px(16.)).flex().gap(px(20.)).border_t_1().border_color(t.line).child(strong(name).w(px(SIDE)).flex_none())
}

/// A picture in a fixed slot, level with the first line of what follows.
fn line(glyph: &'static str, ink: gpui::Hsla) -> Div {
    div().flex().gap(px(8.)).child(div().w(px(20.)).h(px(20.)).flex_none().flex().items_center().child(icon(glyph, 16., ink)))
}

fn country(r: &Remote, t: Theme) -> Div {
    lead(match r.country.and_then(flag) { Some(f) => f, None => icon("globe", 18., t.muted).into_any_element() })
}

fn what_it_is(a: &AppInfo, file: Option<&FileFacts>, late: bool, t: Theme) -> Div {
    let body = div().flex_1().min_w_0().max_w(px(668.)).flex().flex_col().gap(px(8.));
    let warn = |fact: String, more: String| line("warning", t.text).child(div().flex_1().min_w_0().child(strong(fact)).child(small(t, more)));
    let name = a.path.rsplit('\\').next().unwrap_or_default();
    // Any file can describe itself as anything, so its words are always marked as its own.
    let claim = || match file {
        Some(FileFacts { description, company, .. }) if description.is_some() || company.is_some() => {
            let says = match (description, company) {
                (Some(d), Some(c)) => format!("\u{201c}{d}\u{201d}, by \u{201c}{c}\u{201d}"),
                (Some(s), None) | (None, Some(s)) => format!("\u{201c}{s}\u{201d}"),
                (None, None) => String::new(),
            };
            div().child(says).child(small(t, "This is what the file says about itself. Any file can say anything here."))
        }
        Some(f) if known::missing(f) => div().child("The file is gone or couldn't be read.").child(small(t, "OrcaWire keeps its traffic history and any rule you set.")),
        Some(_) => div().child("The file doesn't say what it is."),
        None if late => div().text_color(t.muted).child("The file's details aren't available."),
        None => div().text_color(t.muted).child("Reading the file"),
    };
    match known::what(a, &known::FOLDERS) {
        What::Kernel => body.child(div().child("Windows itself. File sharing, VPNs and drivers move their traffic here instead of through a program.").child(small(t, "It has no file and nothing started it. The Addresses tab shows what it talks to."))),
        What::Known(text) => body.child(div().child(text).child(small(t, "A Windows program: the name, folder and publisher all match."))),
        What::Checking => body.child(claim()),
        What::Elsewhere(home) => body
            .child(warn("This has the name of a Windows program but is in another folder".into(), format!("Windows keeps {name} in {home}. {}", match &a.publisher { Some(p) => format!("This copy is signed by {p}."), None if a.checked => "This copy has no verified publisher.".into(), None => String::new() })))
            .child(claim()),
        What::Unsigned => body
            .child(warn("This has the name and folder of a Windows program, but Microsoft's signature wasn't verified".into(), "The file may be damaged or replaced, or its signature couldn't be checked. Look at when it changed and what started it.".into()))
            .child(claim()),
        What::Claim => body.child(claim()),
    }
}

fn file_facts(a: &AppInfo, f: &FileFacts, now: i64, off: i64, t: Theme) -> Div {
    let facts = [
        ("Path", Some(a.path.clone())),
        ("Product", f.product.clone().filter(|p| f.description.as_ref() != Some(p))),
        ("Version", f.version.clone()),
        ("Size", (f.size > 0).then(|| model::human(f.size))),
        ("Dated", f.modified.map(|m| known::when(m, now, off))),
        ("SHA-256", Some(f.sha256.clone().unwrap_or_else(|| "Not available".into()))),
    ];
    div().flex_1().min_w_0().flex().flex_col().gap(px(4.)).children(facts.into_iter().filter_map(|(n, v)| Some(div().flex().gap(px(12.)).child(div().w(px(72.)).flex_none().text_color(t.muted).child(n)).child(div().flex_1().min_w_0().child(v?)))))
}

fn listening(ports: &[(u16, bool)], most: usize) -> String {
    if ports.is_empty() {
        return String::new();
    }
    let list = ports.iter().take(most).map(|(p, udp)| if *udp { format!("{p} (UDP)") } else { p.to_string() }).collect::<Vec<_>>().join(", ");
    let more = ports.len().saturating_sub(most);
    format!("Accepts connections on {list}{}", if more > 0 { format!(" and {more} more") } else { String::new() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detail(app: AppId, view: View) -> Detail {
        Detail { app, range: Range::Week, past: None, remotes: None, trace: Some(Trace::default()), view }
    }

    #[test]
    fn links_leave_a_way_back() {
        let (view, trace) = View::next(None, 1);
        assert!(view.trail.is_empty() && trace.is_none());
        // Another period of the same app keeps the page as it was.
        let (view, trace) = View::next(Some(detail(1, View { tab: Tab::Blocked, all: true, ..view })), 1);
        assert!(view.trail.is_empty() && view.tab == Tab::Blocked && view.all && trace.is_some());
        let (mut view, trace) = View::next(Some(detail(1, view)), 2);
        assert!(view.trail == [(1, Range::Week, Tab::Blocked)] && view.tab == Tab::Origin && trace.is_none());
        for i in 2..60 {
            view = View::next(Some(detail(i, view)), i + 1).0;
        }
        assert_eq!((view.trail.len(), view.trail.last().unwrap().0), (20, 59));
    }

    #[test]
    fn a_row_closes_with_its_process() {
        let run = |pid, started| Running { pid, started, user: None, services: vec![], listening: vec![], parents: vec![] };
        let mut d = detail(1, View { shown: Some(Shown { pid: 5, started: 9, line: None }), ..Default::default() });
        d.traced(Trace { running: vec![run(5, 9)], ..Default::default() });
        assert!(d.view.shown.is_some());
        d.traced(Trace { running: vec![run(5, 10)], ..Default::default() });
        assert!(d.view.shown.is_none());
    }

    #[test]
    fn ports_in_words() {
        assert_eq!(listening(&[], 3), "");
        assert_eq!(listening(&[(80, false), (53, true)], 3), "Accepts connections on 80, 53 (UDP)");
        assert_eq!(listening(&[(1, false), (2, false), (3, false)], 1), "Accepts connections on 1 and 2 more");
    }
}
