#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! OrcaWire's interface. `--demo` shows sample data; with it, `--dark`, `--light`, `--size=900x600` and
//! `--page=usage|log|devices|theft|settings|app|span|menu|long|mini|setup|replace|stopped` (more in `scene`) open a given view, and `--no-alert`
//! leaves the request alert out. `--tray` starts without the window, as Windows does at sign-in; with `--demo`, Details in
//! the alert opens it. `--page=sweep` keeps a pointer moving over the graph, for tools/compare.ps1.
mod alert;
mod assets;
mod chrome;
mod detail;
mod dock;
mod export;
mod glide;
mod graph;
mod icons;
mod input;
mod known;
mod link;
mod mini;
mod model;
mod motion;
mod news;
mod pages;
mod popup;
mod prefs;
mod proc;
mod scene;
mod scroll;
mod settings;
mod shut;
mod theft;
mod theme;
mod time;
mod traffic;
mod tray;
mod ui;
mod undo;
mod usage;
mod views;
mod wave;

use gpui::{actions, prelude::*, px, size, App, Application, Bounds, Context, Entity, FocusHandle, Focusable, KeyBinding, TitlebarOptions, Window, WindowBounds, WindowOptions};
use graph::{Past, Range};
use model::{Model, Sort, WINDOW};
use std::time::{Duration, Instant};
use theme::Appearance;
use time::now;
use orcawire_proto::*;

actions!(orcawire, [Next, Previous, Traffic, Usage, Log, Devices, Theft, Settings, Find, Waiting, Back]);

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Page {
    Traffic,
    Usage,
    Log,
    Devices,
    /// What changed on the PC, called Anti-theft.
    Theft,
    Settings,
}

#[derive(Clone, PartialEq)]
pub enum Service {
    Connecting,
    Missing,
    Installing,
    Failed(String),
    /// Installed, but not answering.
    Stopped,
    Running,
}

/// One app's own view.
pub struct Detail {
    pub app: AppId,
    pub range: Range,
    pub past: Option<Past>,
    pub remotes: Option<Vec<(Remote, Bytes)>>,
    pub trace: Option<Trace>,
    pub view: detail::View,
}

/// Something that just happened, with a way back where there is one.
pub struct Notice {
    pub text: String,
    pub undo: Option<Undo>,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Undo {
    Rule(AppId, Rule),
    /// Turns the firewall on again.
    Firewall,
    /// Takes back the last change that was undone.
    Change,
}

/// Request numbers. A reply that matches none of them belongs to a view already left.
#[derive(Default)]
struct Wanted {
    last: u32,
    page: u32,
    alerts: u32,
    older: u32,
    blocked: u32,
    range: u32,
    span: u32,
    detail: u32,
    remotes: u32,
    scan: u32,
    trace: u32,
    changes: u32,
    older_changes: u32,
}

impl Wanted {
    fn next(&mut self) -> u32 {
        self.last += 1;
        self.last
    }
}

pub struct OrcaWire {
    pub model: Model,
    /// What a paused screen shows; the live model keeps counting behind it.
    pub frozen: Option<Model>,
    pub demo: bool,
    pub page: Page,
    /// When a click last opened another page. Shortcuts don't count.
    pub clicked: Option<Instant>,
    pub service: Service,
    /// Weir, OrcaWire's earlier name, is on this PC.
    pub old: bool,
    /// OrcaWire is installed, and this program is another version of it.
    pub newer: bool,
    /// What the installer had to say, kept until the service answers.
    outcome: Option<(&'static str, bool)>,
    /// Off means nothing is held back or blocked; `mode` is what it returns to.
    pub firewall: bool,
    pub mode: Mode,
    /// When the switch or the mode last changed while OrcaWire looked on.
    pub switched: Option<Instant>,
    pub recording: bool,
    /// Changes to the PC are watched, as long as history is recorded.
    pub tracking: bool,
    pub profiles: Vec<Profile>,
    pub profile: ProfileId,
    pub prompts: Vec<Prompt>,
    pub at: usize,
    /// The request on screen, and since when. An answer counts from `alert::SETTLE` after that.
    pub front: Option<(u64, Instant)>,
    /// The request answered last. News of it may still be on its way.
    answered: Option<u64>,
    /// The request a notification stood in for, because its alert could not open.
    pub told: Option<u64>,
    pub lifetime: Lifetime,
    pub alert: Option<alert::Open>,
    pub no_alert: bool,
    /// When the last press in the alert began.
    pub pressed: Option<Instant>,
    pub mini: Option<mini::Open>,
    pub notice: Option<Notice>,
    notices: u32,
    pub problem: Option<String>,

    pub range: Range,
    pub past: Option<Past>,
    pub span: Option<(i64, i64)>,
    pub span_rows: Vec<(AppId, Bytes)>,
    pub hover: Option<usize>,
    pub drag: Option<(usize, usize)>,
    /// The pointer was over the window when it was last drawn.
    pub inside: bool,
    pub sort: Sort,
    pub over_list: bool,
    pub undoing: undo::Undoing,
    pub news: news::News,
    pub selected: Option<AppId>,
    pub menu: Option<AppId>,
    /// The rule the user asked for last, until the service confirms it, and the lines under rules just confirmed.
    asked_rule: Option<(AppId, Rule)>,
    pub lines: std::collections::HashMap<AppId, glide::Line>,
    pub detail: Option<Detail>,

    pub by: Dimension,
    pub days: i64,
    /// From when to when the figures last asked for run.
    pub asked: (i64, i64),
    pub usage: Option<usage::Table>,
    /// How far the bars on the usage page have risen, and whether they rise with the next answer.
    pub risen: motion::Value,
    pub rising: bool,
    pub filter: Entity<input::TextInput>,
    /// The dialog for a CSV file is open, or the file is being written.
    pub exporting: bool,
    pub alerts: Vec<Alert>,
    pub blocked: Vec<BlockedRow>,
    pub log: pages::Log,
    pub theft: theft::View,
    pub devices: Option<Vec<Device>>,
    /// Since when the network is being scanned.
    pub scanning: Option<Instant>,
    pub plan: (Plan, u64),
    /// What the settings page is asking about, one thing at a time, with its text field.
    pub asking: Option<settings::Ask>,
    pub field: Entity<input::TextInput>,
    pub wrong: Option<&'static str>,
    pub settings_at: gpui::ScrollHandle,
    pub setup_at: gpui::ScrollHandle,
    pub devices_at: gpui::UniformListScrollHandle,
    /// When the scan under way began.
    scan_from: i64,
    pub section: settings::Section,
    /// The list of profiles on the traffic page is open.
    pub picking: bool,
    pub appearance: Appearance,
    /// Saved for next time; call `keep` after changing it.
    pub prefs: prefs::Prefs,
    keeping: Option<gpui::Task<()>>,

    pub search: Entity<input::TextInput>,
    pub list: gpui::UniformListScrollHandle,
    pub root: FocusHandle,
    pub list_focus: FocusHandle,
    pub menu_focus: FocusHandle,
    /// The rule on an app's own page.
    pub rule_focus: FocusHandle,
    pub alert_focus: FocusHandle,
    /// The last input was Tab, so focus rings are shown.
    pub keys: bool,
    /// The same for the alert, which is a window of its own.
    pub alert_keys: bool,
    /// The graph worked out for `graph`, `pointer` and `readout`, until something changes.
    pub drawn: Option<std::rc::Rc<graph::Plot>>,
    pub graph: Entity<views::Part>,
    pub pointer: Entity<views::Part>,
    pub readout: Entity<views::Part>,
    /// New figures for the readout are on their way.
    pub reading: bool,
    pub controls: Entity<views::Part>,
    pub title: Entity<views::Part>,
    pub body: Entity<views::Part>,
    pub ledger: Entity<views::Part>,
    /// `None` while loading, or when the file has no icon.
    pub icons: std::collections::HashMap<String, Option<std::sync::Arc<gpui::RenderImage>>>,
    to: Option<async_channel::Sender<ToService>>,
    want: Wanted,
    ticks: u32,
}

impl OrcaWire {
    fn new(demo: bool, appearance: Appearance, prefs: prefs::Prefs, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let me = cx.entity();
        let root = cx.focus_handle();
        let mut w = Self {
            model: Model::default(), frozen: None, demo, page: Page::Traffic, clicked: None, service: Service::Connecting, old: false, newer: false, outcome: None, firewall: true, mode: Mode::Monitor, switched: None, recording: true, tracking: true, profiles: vec![], profile: 0,
            prompts: vec![], at: 0, front: None, answered: None, told: None, lifetime: Lifetime::Always, alert: None, no_alert: false, pressed: None, mini: None, notice: None, notices: 0, problem: None,
            range: Range::Live, past: None, span: None, span_rows: vec![], hover: None, drag: None, inside: false, sort: prefs.sort, over_list: false, undoing: Default::default(), news: Default::default(), selected: None, menu: None, asked_rule: None, lines: Default::default(), detail: None,
            by: Dimension::App, days: 1, asked: (0, 0), usage: None, risen: motion::Value::new(1.), rising: false, filter: cx.new(|cx| input::TextInput::new(cx, "Find an app").max_len(80)), exporting: false, alerts: vec![], blocked: vec![], log: Default::default(), theft: Default::default(), devices: None, scanning: None, plan: Default::default(), asking: None, field: cx.new(|cx| input::TextInput::new(cx, "")), wrong: None, settings_at: Default::default(), setup_at: Default::default(), devices_at: Default::default(), scan_from: 0, section: Default::default(), picking: false, appearance, prefs, keeping: None,
            search: cx.new(|cx| input::TextInput::new(cx, "Find an app").max_len(80)), list: Default::default(),
            root: root.clone(), list_focus: cx.focus_handle().tab_index(0).tab_stop(true), menu_focus: cx.focus_handle(), rule_focus: cx.focus_handle().tab_index(0).tab_stop(true), alert_focus: cx.focus_handle(), keys: false, alert_keys: false,
            drawn: None, graph: cx.new(|cx| views::Part::new(&me, OrcaWire::graph, cx)),
            pointer: cx.new(|cx| views::Part::new(&me, OrcaWire::pointer, cx)), readout: cx.new(|cx| views::Part::new(&me, OrcaWire::readout, cx)), reading: false,
            controls: cx.new(|cx| views::Part::still(&me, OrcaWire::controls, OrcaWire::controls_show, cx)), title: cx.new(|cx| views::Part::still(&me, OrcaWire::title, OrcaWire::title_shows, cx)), ledger: cx.new(|cx| views::Part::new(&me, OrcaWire::ledger, cx)), body: cx.new(|cx| views::Part::new(&me, OrcaWire::body, cx)),
            icons: Default::default(), to: None, want: Wanted::default(), ticks: 0,
        };
        let t = appearance.theme(window.appearance());
        cx.set_global(t);
        chrome::frame(window, t);
        cx.background_executor().spawn(async { std::sync::LazyLock::force(&known::FOLDERS); }).detach();
        cx.observe_window_appearance(window, |w, window, cx| w.show_theme(window, cx)).detach();
        cx.observe_self(|w, _| w.drawn = None).detach();
        cx.on_focus_lost(window, |w, window, _| window.focus(&w.root)).detach();
        window.focus(&root);
        cx.observe_self(|w, cx| {
            w.sync_alert(cx);
            w.sync_mini(cx);
            w.sync_news(cx);
        }).detach();
        cx.notify();
        cx.subscribe(&w.search, |_, _, _: &input::InputEvent, cx| cx.notify()).detach();
        let list = w.list_focus.clone();
        cx.on_focus(&list, window, |w, _, cx| if w.keys { w.mark_first(cx) }).detach();
        cx.subscribe(&w.filter, |w, _, _: &input::InputEvent, cx| w.sift(cx)).detach();
        cx.subscribe_in(&w.field, window, |w, _, e: &input::InputEvent, window, cx| match e {
            input::InputEvent::Submit => w.submit(window, cx),
            input::InputEvent::Changed => {
                w.wrong = None;
                cx.notify();
            }
        }).detach();
        if demo {
            w.demo_start(cx);
        } else {
            let (to, events) = link::start();
            w.to = Some(to);
            cx.spawn(async move |this, cx| {
                while let Ok(e) = events.recv().await {
                    let ok = this.update(cx, |w, cx| {
                        match e {
                            link::Event::Up => w.up(cx),
                            link::Event::Replaced => cx.quit(),
                            link::Event::Down { installed, old, newer } => w.down(installed, old, newer, cx),
                            link::Event::Msg(m) => w.on(m, cx),
                        }
                    });
                    if ok.is_err() {
                        break;
                    }
                }
            }).detach();
        }
        w
    }

    fn demo_start(&mut self, cx: &mut Context<Self>) {
        self.service = Service::Running;
        self.mode = Mode::Ask;
        (self.profiles, self.profile) = (vec![Profile { id: 1, name: "Home".into() }, Profile { id: 2, name: "Public Wi-Fi".into() }], 1);
        self.prompts = model::demo_prompts();
        self.front_changed();
        model::demo_apps().into_iter().for_each(|a| self.model.put_app(a));
        let start = now() - WINDOW as i64;
        let tick = move |n: u64| Tick { unix_ms: (start + n as i64) * 1000, ..model::demo_tick(n) };
        (1..=WINDOW as u64).for_each(|n| self.model.tick(tick(n)));
        self.model.sort(self.sort);
        self.put_rule(5, Rule::Unset, Lifetime::Always); // So that there is one to allow in Settings.
        (self.alerts, self.blocked) = model::demo_log(now());
        self.relog();
        self.log.older = true;
        cx.spawn(async move |this, cx| {
            for n in WINDOW as u64 + 1.. {
                cx.background_executor().timer(Duration::from_secs(1)).await;
                if this.update(cx, |w, cx| { 
                    if n % 20 == 0 {
                        w.on(ToUi::NewBlocked(model::demo_blocked(start + n as i64)), cx);
                    }
                    w.on(ToUi::Tick(tick(n)), cx)
                }).is_err() {
                    break;
                }
            }
        }).detach();
    }

    /// Opens the view named on the command line, for looking at each one with sample data.
    fn scene(&mut self, name: &str, cx: &mut Context<Self>) {
        self.no_alert |= !matches!(name, "" | "long");
        match name {
            "usage" => self.open(Page::Usage, cx),
            "hosts" | "countries" | "types" => {
                self.by = match name { "hosts" => Dimension::Host, "countries" => Dimension::Country, _ => Dimension::Port };
                self.open(Page::Usage, cx);
                self.usage_scene(cx);
            }
            "log-live" => {
                self.open(Page::Log, cx);
                cx.spawn(async move |this, cx| {
                    cx.background_executor().timer(Duration::from_secs(1)).await;
                    let _ = this.update(cx, |w, cx| {
                        w.over_list = true; // As if the pointer were there: the new line waits.
                        let mut b = w.blocked[0].clone();
                        (b.at, b.count) = (now(), 1);
                        w.on(ToUi::NewBlocked(b.clone()), cx);
                        b.remote.port = 80;
                        w.on(ToUi::NewBlocked(b), cx);
                    });
                }).detach();
            }
            "log" => self.open(Page::Log, cx),
            "devices" => self.open(Page::Devices, cx),
            "theft" => self.open(Page::Theft, cx),
            "theft-programs" | "theft-program" | "theft-open" | "theft-empty" | "theft-off" | "theft-files" | "theft-undo" | "theft-news" => {
                self.open(Page::Theft, cx);
                let first = model::demo_changers(now()).remove(0);
                match name {
                    "theft-programs" => self.turn_to(theft::Tab::Processes, None, cx),
                    "theft-program" => self.turn_to(theft::Tab::Processes, Some((first.path, first.name)), cx),
                    "theft-files" => self.turn_to(theft::Tab::In(Area::Files), None, cx),
                    "theft-open" => self.theft.open_first(),
                    "theft-empty" => self.theft.set(vec![]),
                    "theft-undo" => if let Some(c) = model::demo_changes(now()).iter().find(|c| c.what == "Kiln Updater") {
                        self.theft.show(Some(c.id));
                        self.undo_change(c, cx);
                    },
                    "theft-news" => {
                        self.prefs.news = true;
                        let mut all = model::demo_changes(now());
                        all.iter_mut().for_each(|c| c.id += 100);
                        let wanted = ["Kiln Daily", "EnableLUA", "Kiln Update Service", "Kiln Updater", "Old notes.txt", "Budget.xlsx"];
                        let rows: Vec<_> = wanted.iter().filter_map(|w| all.iter().find(|c| c.what == *w && c.action != Action::Stopped).cloned()).collect();
                        self.news.show(rows);
                    }
                    _ => self.set_tracking(false, cx),
                }
            }
            "devices-long" => {
                self.open(Page::Devices, cx);
                self.devices = Some((0..5).flat_map(|_| model::demo_devices(now())).collect());
            }
            "settings" => self.open(Page::Settings, cx),
            "app" => self.open_app(1, cx),
            "menu" => self.menu = Some(1),
            "span" => {
                self.prompts.clear();
                self.set_range(Range::Day, cx);
                if let Some(p) = &self.past {
                    self.set_span(Some((p.from + 90 * p.step, p.from + 130 * p.step)), cx);
                }
                self.say("Kiln Updater is blocked.".into(), Some((4, Rule::Unset)), cx);
            }
            s if s.starts_with("app-") => self.detail_scene(s, cx),
            "long" => self.browse(1, cx),
            "mini" => self.prefs.mini = true,
            "firewall-off" => self.set_firewall(false, cx),
            "firewall-off-later" => {
                self.set_firewall(false, cx);
                self.set_recording(false, cx);
                self.notice = None;
            }
            "profiles" => {
                self.prompts.clear();
                self.picking = true;
            }
            "settings-allow" | "settings-profiles" | "settings-limit" | "settings-data" | "settings-window" | "settings-about" => {
                self.prompts.clear();
                self.open(Page::Settings, cx);
                let what = match name {
                    "settings-allow" => Some(settings::Ask::AllowSeen),
                    "settings-profiles" => Some(settings::Ask::Remove(2)),
                    "settings-limit" => Some(settings::Ask::Limit),
                    _ => None,
                };
                self.show_section(match name {
                    "settings-limit" | "settings-data" => settings::Section::Data,
                    "settings-window" => settings::Section::Window,
                    "settings-about" => settings::Section::About,
                    _ => settings::Section::Firewall,
                });
                self.prepare(what, cx);
            }
            "setup" => self.service = Service::Missing,
            "replace" => (self.service, self.old) = (Service::Missing, true),
            "stopped" => self.service = Service::Stopped,
            "newer" => (self.service, self.newer) = (Service::Stopped, true),
            _ => {}
        }
    }

    // ---- Connection ----

    fn up(&mut self, cx: &mut Context<Self>) {
        // A repair that failed halfway matters more once the old service runs again.
        self.problem = match std::mem::replace(&mut self.service, Service::Running) { Service::Failed(e) => Some(e), _ => None };
        (self.log.ready, self.log.asking) = (false, false);
        self.want.alerts = self.want.next();
        self.send(ToService::Alerts { request: self.want.alerts, before: None });
        self.ask_blocked();
        self.refresh(cx);
        self.set_range(self.range, cx);
        if let Some(app) = self.detail.as_ref().map(|d| d.app) {
            self.open_app(app, cx);
        }
        self.show_tray();
        self.report(cx);
        self.tick_mini(cx);
    }

    /// Says what the installer reported, once there is a page to say it on.
    fn report(&mut self, cx: &mut Context<Self>) {
        if self.service != Service::Running {
            return;
        }
        match self.outcome.take() {
            Some((text, true)) => self.problem = Some(text.into()),
            Some((text, false)) => self.tell_for(60, text.into(), None, cx),
            None => {}
        }
    }

    fn down(&mut self, installed: bool, old: bool, newer: bool, cx: &mut Context<Self>) {
        (self.old, self.newer) = (old, newer && installed);
        // The installer reports its own result.
        if self.service != Service::Installing && !(matches!(self.service, Service::Failed(_)) && !installed) {
            self.service = if installed { Service::Stopped } else { Service::Missing };
        }
        self.prompts.clear();
        self.front_changed();
        self.answered = None;
        (self.scanning, self.asked_rule) = (None, None);
        self.undoing.stop();
        self.news.clear();
        self.menu = None;
        self.show_tray();
        self.tick_mini(cx);
        cx.notify();
    }

    pub fn send(&self, m: ToService) {
        self.sent(m);
    }

    /// Never waits on the interface thread. False when the service is too far behind to take it.
    fn sent(&self, m: ToService) -> bool {
        self.to.as_ref().is_none_or(|to| to.try_send(m).is_ok())
    }

    fn ask_blocked(&mut self) {
        if !self.recording && self.log.ready {
            return; // The list lacks what was blocked meanwhile, and would wipe it here.
        }
        self.want.blocked = self.want.next();
        self.send(ToService::Blocked { request: self.want.blocked });
    }

    fn on(&mut self, m: ToUi, cx: &mut Context<Self>) {
        let want = &self.want;
        match m {
            ToUi::Welcome { firewall, mode, recording, tracking, apps, .. } => {
                (self.firewall, self.mode, self.recording, self.tracking) = (firewall, mode, recording, tracking);
                apps.into_iter().for_each(|a| self.model.put_app(a));
                self.show_tray();
            }
            ToUi::Tick(t) => return self.ticked(t, cx),
            ToUi::App(a) => {
                if let Some(f) = &mut self.frozen {
                    f.put_app(a.clone());
                }
                self.confirmed(a.id, a.rule);
                self.model.put_app(a);
            }
            ToUi::ModeChanged(m) => {
                self.switched = Some(Instant::now());
                self.mode = m;
                self.show_tray();
            }
            ToUi::FirewallChanged(on) => {
                if on && matches!(self.notice, Some(Notice { undo: Some(Undo::Firewall), .. })) {
                    self.notice = None;
                } else if !on && self.firewall {
                    self.tell("The firewall is off. OrcaWire blocks nothing, not even apps you blocked.".into(), Some(Undo::Firewall), cx);
                }
                self.firewall = on;
                self.switched = Some(Instant::now());
                self.show_tray();
            }
            ToUi::RecordingChanged(on) => self.recording = on,
            ToUi::TrackingChanged(on) => self.tracking = on,
            ToUi::Undone { change, how, result, back } => self.undone(change, how, result, back, cx),
            ToUi::Changed(rows) => {
                self.tell_news(&rows, cx);
                self.theft_news(rows, cx);
                if self.page != Page::Theft { return }
            }
            ToUi::Changes { request, rows } if request == want.changes => self.theft.set(rows),
            ToUi::Changes { request, rows } if request == want.older_changes => self.theft.extend(rows),
            ToUi::Changers { request, rows } if request == want.changes => self.theft.changers = Some(rows),
            ToUi::Profiles { list, current } => {
                if current != self.profile && matches!(self.notice, Some(Notice { undo: Some(Undo::Rule(..)), .. })) {
                    self.notice = None; // That rule is in the profile just left.
                }
                (self.profiles, self.profile) = (list, current);
            }
            ToUi::SeenAllowed(0) => self.say("No apps were allowed. Set rules for the rest in the app list.".into(), None, cx),
            ToUi::SeenAllowed(n) => self.say(format!("{n} {} allowed.", if n == 1 { "app is" } else { "apps are" }), None, cx),
            ToUi::Trace { request, trace } if request == want.trace => {
                if let Some(d) = &mut self.detail {
                    d.traced(trace);
                }
            }
            ToUi::NewBlocked(b) => {
                let room = self.log.block(&b, time::offset());
                self.blocked.insert(0, b);
                self.blocked.truncate(pages::PAGE);
                if !room {
                    self.relog();
                }
            }
            ToUi::Prompt(p) => self.prompted(p),
            ToUi::PromptClosed(id) => {
                self.at = alert::without(&mut self.prompts, self.at, id);
                self.front_changed();
            }
            ToUi::Usage { request, rows } if request == want.page => self.show_usage(rows, cx),
            ToUi::Usage { request, rows } if request == want.span => self.span_rows = rows.into_iter().filter_map(|r| Some((r.key.parse().ok()?, r.bytes))).collect(),
            ToUi::Alerts { request, rows } if request == want.alerts => {
                self.log.older = rows.len() >= pages::PAGE;
                self.alerts = rows;
                self.read_log();
                self.relog();
            }
            ToUi::Alerts { request, rows } if request == want.older => self.add_older(rows),
            ToUi::Blocked { request, rows } if request == want.blocked => {
                // Asked for often, and mostly unchanged.
                if self.blocked != rows || !self.log.ready {
                    self.blocked = rows;
                    self.relog();
                }
            }
            ToUi::Show => tray::show(),
            ToUi::NewAlert(a) => {
                if a.kind == AlertKind::Tampering {
                    tray::notify("Something interfered with OrcaWire", &a.detail);
                }
                self.log.alert(&a);
                self.alerts.insert(0, a);
                self.alerts.truncate(pages::PAGE * 10); // Room for older ones asked for.
                self.read_log();
            }
            ToUi::History { request, buckets } if request == want.range => {
                if let Some(p) = &mut self.past {
                    p.fill(buckets);
                }
            }
            ToUi::History { request, buckets } if request == want.detail => {
                if let Some(p) = self.detail.as_mut().and_then(|d| d.past.as_mut()) {
                    p.fill(buckets);
                }
            }
            ToUi::Remotes { request, rows } if request == want.remotes => {
                if let Some(d) = &mut self.detail {
                    d.remotes = Some(rows);
                }
            }
            ToUi::Devices { request, rows } if request == want.page || request == want.scan => {
                if self.scanning.is_some() && request == want.scan {
                    self.scanning = None;
                    let n = rows.iter().filter(|d| d.last_seen >= self.scan_from).count();
                    let text = match n {
                        0 => "The scan found no devices. Check that this PC is connected to a local network.".into(),
                        1 => "The scan found 1 device.".into(),
                        n => format!("The scan found {n} devices."),
                    };
                    self.say(text, None, cx);
                }
                self.devices = Some(pages::latest_first(rows));
            }
            ToUi::Plan { plan, used } => self.plan = (plan, used),
            ToUi::HistoryCleared => self.cleared(cx),
            ToUi::Error(e) => {
                // It may be about the very thing just reported as done.
                self.notice = None;
                self.problem = Some(e);
            }
            _ => return,
        }
        cx.notify();
    }

    fn ticked(&mut self, t: Tick, cx: &mut Context<Self>) {
        self.model.tick(t);
        self.tick_mini(cx);
        self.watch_alert(cx);
        self.ticks = self.ticks.wrapping_add(1);
        // Speeds jump about, so rows sorted by them move seldom, and never under the pointer.
        if self.sort == Sort::Total || (self.ticks % 5 == 0 && !self.over_list) {
            self.model.sort(self.sort);
        }
        let stale = self.past.as_ref().is_some_and(|p| now() >= p.from + p.step * p.count as i64);
        if self.page != Page::Traffic || self.detail.is_some() || self.service != Service::Running {
            return; // Recorded, but nothing on screen changed.
        }
        if stale && self.frozen.is_none() {
            self.ask_range();
        }
        if self.ticks % 30 == 0 {
            self.ask_blocked();
        }
        if self.span.is_some_and(|s| self.range == Range::Live && self.view().samples.front().is_some_and(|f| s.1 * 1000 <= f.unix_ms)) {
            self.span = None; // It has scrolled off the graph.
        }
        if self.frozen.is_none() && (self.range == Range::Live || self.span.is_none()) {
            cx.notify();
        }
    }

    /// The tray shows the most serious thing: no service, then block all, then waiting apps.
    fn show_tray(&self) {
        if self.demo {
            return;
        }
        tray::stay(!self.newer && !matches!(self.service, Service::Missing | Service::Failed(_) | Service::Connecting));
        let (state, tip) = match (&self.service, self.mode, self.prompts.len()) {
            (Service::Stopped, ..) if self.newer => (tray::State::Normal, "OrcaWire update, not installed yet".into()),
            (Service::Stopped, ..) => (tray::State::Stopped, "OrcaWire can't reach its service".into()),
            (Service::Running, ..) if !self.firewall => (tray::State::Off, "OrcaWire: the firewall is off".into()),
            (Service::Running, Mode::BlockAll, _) => (tray::State::BlockAll, "OrcaWire: Block all is on".into()),
            (_, _, 0) => (tray::State::Normal, "OrcaWire".to_string()),
            (_, _, 1) => (tray::State::Waiting, "OrcaWire: 1 app is waiting for your answer".into()),
            (_, _, n) => (tray::State::Waiting, format!("OrcaWire: {n} apps are waiting for your answer")),
        };
        tray::look(state, tip, (self.service == Service::Running).then_some((self.firewall, self.mode)));
    }

    // ---- Requests from apps ----

    fn prompted(&mut self, p: Prompt) {
        if self.answered == Some(p.id) {
            return; // Sent before the answer arrived.
        }
        if let Some(x) = self.prompts.iter_mut().find(|x| x.id == p.id) {
            *x = p;
            return;
        }
        self.prompts.push(p);
        self.front_changed();
    }

    /// Restarts the settling time and forgets the chosen length whenever another request shows.
    fn front_changed(&mut self) {
        self.at = self.at.min(self.prompts.len().saturating_sub(1));
        let id = self.prompts.get(self.at).map(|p| p.id);
        if id != self.front.map(|f| f.0) {
            self.front = id.map(|id| (id, Instant::now()));
            self.lifetime = Lifetime::Always;
        }
        self.show_tray();
    }

    /// The request has only now come into view.
    pub fn settle(&mut self, cx: &mut Context<Self>) {
        if let Some(f) = &mut self.front {
            f.1 = Instant::now();
            cx.notify(); // The alert shows how long is left.
        }
    }

    pub fn browse(&mut self, by: usize, cx: &mut Context<Self>) {
        self.at = (self.at + by) % self.prompts.len().max(1);
        self.front_changed();
        cx.notify();
    }

    /// Answers the request that was drawn, or nothing: never whichever happens to be first now.
    /// `began` is when the click or key press started.
    pub fn answer(&mut self, id: u64, rule: Rule, began: Instant, cx: &mut Context<Self>) {
        if !self.front.is_some_and(|f| alert::meant(f, id, began)) {
            return;
        }
        if !self.sent(ToService::Answer { prompt: id, rule, lifetime: self.lifetime }) {
            self.problem = Some("OrcaWire's service is busy, so your answer was not used. Try again.".into());
            return cx.notify();
        }
        let p = self.prompts.remove(self.at);
        self.answered = Some(id);
        self.asked_rule = Some((p.app.id, rule));
        if self.demo {
            self.model.put_app(AppInfo { rule, until: until(self.lifetime), ..p.app.clone() });
            self.confirmed(p.app.id, rule);
        }
        let text = match rule {
            Rule::Allow => format!("{} is allowed. If it still looks offline, try again in the app.", p.app.name),
            _ => format!("{} is blocked.", p.app.name),
        };
        self.say(text, p.app.until.is_none().then_some((p.app.id, p.app.rule)), cx);
        self.front_changed();
        cx.notify();
    }

    /// Shows a line at the bottom for a while.
    fn say(&mut self, text: String, undo: Option<(AppId, Rule)>, cx: &mut Context<Self>) {
        self.tell(text, undo.map(|(app, rule)| Undo::Rule(app, rule)), cx);
    }

    fn tell(&mut self, text: String, undo: Option<Undo>, cx: &mut Context<Self>) {
        self.tell_for(12, text, undo, cx);
    }

    fn tell_for(&mut self, seconds: u64, text: String, undo: Option<Undo>, cx: &mut Context<Self>) {
        self.notices += 1;
        let mine = self.notices;
        self.notice = Some(Notice { text, undo });
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_secs(seconds)).await;
            let _ = this.update(cx, |w, cx| if w.notices == mine {
                w.notice = None;
                cx.notify();
            });
        }).detach();
    }

    // ---- Rules and mode ----

    pub fn set_rule(&mut self, app: AppId, rule: Rule, lifetime: Lifetime, cx: &mut Context<Self>) {
        self.menu = None;
        let Some(old) = self.model.apps.get(&app).map(|r| r.info.clone()) else { return };
        self.asked_rule = Some((app, rule));
        self.put_rule(app, rule, lifetime);
        let how_long = match lifetime { Lifetime::Minutes(_) => " for 1 hour", _ => "" };
        let text = match rule {
            Rule::Allow | Rule::Block if !self.firewall => format!("{} is set to {}{how_long}. That counts once the firewall is on.", old.name, if rule == Rule::Allow { "Allowed" } else { "Blocked" }),
            Rule::Allow => format!("{} is set to Allowed{how_long}.", old.name),
            Rule::Block => format!("{} is set to Blocked{how_long}.", old.name),
            Rule::Unset if self.asks() => format!("{} has no rule. OrcaWire asks the next time it connects.", old.name),
            Rule::Unset => format!("{} has no rule.", old.name),
        };
        // The time left on a temporary rule cannot be given back, so no undo is offered for one.
        self.say(text, (old.until.is_none() && old.rule != rule).then_some((app, old.rule)), cx);
        cx.notify();
    }

    fn put_rule(&mut self, app: AppId, rule: Rule, lifetime: Lifetime) {
        self.send(ToService::SetRule { app, rule, lifetime });
        if self.demo {
            for m in [Some(&mut self.model), self.frozen.as_mut()].into_iter().flatten() {
                if let Some(r) = m.apps.get_mut(&app) {
                    (r.info.rule, r.info.until) = (rule, until(lifetime));
                }
            }
            self.confirmed(app, rule);
        }
    }

    /// The service has this rule now. If it is the one the user just asked for, a line under it says so.
    fn confirmed(&mut self, app: AppId, rule: Rule) {
        self.lines.retain(|_, l| l.moving());
        if self.asked_rule == Some((app, rule)) {
            self.asked_rule = None;
            if rule == Rule::Unset {
                self.lines.remove(&app);
            } else {
                self.lines.insert(app, glide::Line::new(rule, self.lines.get(&app)));
            }
        }
    }

    pub fn undo(&mut self, cx: &mut Context<Self>) {
        let (app, rule) = match self.notice.as_mut().and_then(|n| n.undo.take()) {
            Some(Undo::Rule(app, rule)) => (app, rule),
            Some(Undo::Firewall) => {
                self.notice = None;
                self.set_firewall(true, cx);
                return;
            }
            Some(Undo::Change) => return self.redo_change(cx),
            None => return,
        };
        self.asked_rule = Some((app, rule));
        self.put_rule(app, rule, Lifetime::Always);
        let name = self.model.apps.get(&app).map_or_else(|| "The app".to_string(), |r| r.info.name.clone());
        self.say(match rule {
            Rule::Unset if self.asks() => format!("Undone. OrcaWire asks the next time {name} connects."),
            Rule::Unset => format!("Undone. {name} has no rule."),
            // Not "is allowed": Block all overrides the rule, and off nothing is blocked.
            Rule::Allow => format!("Undone. {name} is set to Allowed again."),
            Rule::Block => format!("Undone. {name} is set to Blocked again."),
        }, None, cx);
        cx.notify();
    }

    pub fn set_mode(&mut self, mode: Mode, cx: &mut Context<Self>) {
        self.send(ToService::SetMode(mode));
        if self.demo && self.mode != mode {
            (self.mode, self.switched) = (mode, Some(Instant::now()));
        }
        cx.notify();
    }

    /// New apps are held back and asked about.
    pub fn asks(&self) -> bool {
        self.firewall && self.mode == Mode::Ask
    }

    pub fn set_firewall(&mut self, on: bool, cx: &mut Context<Self>) {
        self.send(ToService::SetFirewall(on));
        if self.demo {
            self.on(ToUi::FirewallChanged(on), cx);
            if !on {
                self.prompts.clear();
                self.front_changed();
            }
        }
        cx.notify();
    }

    pub fn set_recording(&mut self, on: bool, cx: &mut Context<Self>) {
        self.send(ToService::SetRecording(on));
        if self.demo {
            self.recording = on;
        }
        cx.notify();
    }

    pub fn set_tracking(&mut self, on: bool, cx: &mut Context<Self>) {
        self.send(ToService::SetTracking(on));
        if self.demo {
            self.tracking = on;
        }
        cx.notify();
    }

    pub fn use_profile(&mut self, id: ProfileId, cx: &mut Context<Self>) {
        self.send(ToService::UseProfile(id));
        if self.demo {
            self.profile = id;
        }
        self.picking = false;
        cx.notify();
    }

    pub fn add_profile(&mut self, name: String) {
        if self.demo {
            self.profile = self.profiles.iter().map(|p| p.id).max().unwrap_or(0) + 1;
            self.profiles.push(Profile { id: self.profile, name: name.clone() });
        }
        self.send(ToService::AddProfile { name });
    }

    pub fn rename_profile(&mut self, id: ProfileId, name: String) {
        if let (true, Some(p)) = (self.demo, self.profiles.iter_mut().find(|p| p.id == id)) {
            p.name = name.clone();
        }
        self.send(ToService::RenameProfile { id, name });
    }

    pub fn remove_profile(&mut self, id: ProfileId, cx: &mut Context<Self>) {
        self.asking = None;
        self.send(ToService::RemoveProfile(id));
        if self.demo {
            self.profiles.retain(|p| p.id != id);
        }
        cx.notify();
    }

    /// Apps seen so far that have a verified publisher, no rule yet and no request waiting.
    pub fn unruled(&self) -> impl Iterator<Item = AppId> + '_ {
        self.model.apps.values().filter(|r| r.info.rule == Rule::Unset && r.info.publisher.is_some() && !self.prompts.iter().any(|p| p.app.id == r.info.id)).map(|r| r.info.id)
    }

    pub fn allow_seen(&mut self, cx: &mut Context<Self>) {
        self.asking = None;
        self.send(ToService::AllowSeen);
        if self.demo {
            let apps: Vec<AppId> = self.unruled().collect();
            apps.iter().for_each(|&a| self.put_rule(a, Rule::Allow, Lifetime::Always));
            self.on(ToUi::SeenAllowed(apps.len() as u32), cx);
        }
        cx.notify();
    }

    // ---- What is on screen ----

    pub fn view(&self) -> &Model {
        self.frozen.as_ref().unwrap_or(&self.model)
    }

    pub fn pause(&mut self, cx: &mut Context<Self>) {
        self.frozen = if self.frozen.is_some() { None } else { Some(self.model.clone()) };
        cx.notify();
    }

    pub fn open(&mut self, page: Page, cx: &mut Context<Self>) {
        (self.page, self.detail, self.menu, self.asking, self.wrong, self.picking) = (page, None, None, None, None, false);
        (self.over_list, self.log.stale) = (false, true);
        (self.clicked, self.rising) = (None, false);
        self.read_log();
        self.refresh(cx);
    }

    /// `open` by a click on the page's tab, which is seen moving. The page itself is there at once.
    pub fn click_page(&mut self, page: Page, cx: &mut Context<Self>) {
        let other = self.page != page;
        self.open(page, cx);
        if other {
            self.clicked = Some(Instant::now());
            // With the last figures while newer ones are on their way.
            if page == Page::Usage {
                if self.usage.is_some() { self.raise() } else { self.rising = true }
            }
        }
    }

    /// Asks for what the open page shows, and nothing else.
    pub fn refresh(&mut self, cx: &mut Context<Self>) {
        self.want.page = self.want.next();
        let request = self.want.page;
        match self.page {
            Page::Usage if self.demo => {
                self.asked = (now() - self.days * 86_400, now());
                self.show_usage(model::demo_usage(self.by), cx);
            }
            Page::Usage => {
                self.asked = (now() - self.days * 86_400, now());
                self.send(ToService::Usage { request, by: self.by, from: self.asked.0, to: self.asked.1 });
            }
            Page::Devices if self.demo => self.devices = Some(pages::latest_first(model::demo_devices(now()))),
            Page::Devices => self.send(ToService::Devices { request, scan: false }),
            Page::Log if !self.demo => self.ask_blocked(),
            Page::Theft => self.ask_changes(cx),
            _ => {}
        }
        cx.notify();
    }

    /// For the open tab of Anti-theft. What is there stays until the answer comes.
    fn ask_changes(&mut self, cx: &mut Context<Self>) {
        let request = self.want.next();
        self.want.changes = request;
        let (area, by) = (self.theft.tab.area(), self.theft.by.as_ref().map(|b| b.0.clone()));
        if self.demo {
            if self.theft.listing() {
                self.on(ToUi::Changers { request, rows: model::demo_changers(now()) }, cx);
            } else {
                self.theft.set(vec![]);
                let rows = model::demo_changes(now());
                self.theft.add(&rows);
            }
        } else if self.theft.listing() {
            self.send(ToService::Changers { request });
        } else {
            self.theft.expect();
            self.send(ToService::Changes { request, area, by, before: None });
        }
    }

    pub fn older_changes(&mut self, cx: &mut Context<Self>) {
        let Some(before) = self.theft.oldest().filter(|_| !self.theft.asking) else { return };
        self.theft.asking = true;
        self.want.older_changes = self.want.next();
        self.send(ToService::Changes { request: self.want.older_changes, area: self.theft.tab.area(), by: self.theft.by.as_ref().map(|b| b.0.clone()), before: Some(before) });
        cx.notify();
    }

    pub fn scan(&mut self, cx: &mut Context<Self>) {
        self.want.scan = self.want.next();
        self.send(ToService::Devices { request: self.want.scan, scan: true });
        (self.scanning, self.scan_from) = (Some(Instant::now()), now());
        if self.demo {
            let request = self.want.scan;
            cx.spawn(async move |this, cx| {
                cx.background_executor().timer(Duration::from_secs(4)).await;
                let _ = this.update(cx, |w, cx| w.on(ToUi::Devices { request, rows: model::demo_devices(now()) }, cx));
            }).detach();
        }
        cx.notify();
    }

    /// While the log is open, everything in it counts as read.
    fn read_log(&mut self) {
        if self.page == Page::Log && self.alerts.iter().any(|a| !a.read) {
            self.alerts.iter_mut().for_each(|a| a.read = true);
            self.send(ToService::MarkAlertsRead);
        }
    }

    fn relog(&mut self) {
        self.log.set(&self.alerts, &self.blocked, time::offset());
    }

    pub fn show_older(&mut self, cx: &mut Context<Self>) {
        let Some(before) = self.alerts.last().map(|a| a.id).filter(|_| !self.log.asking) else { return };
        self.want.older = self.want.next();
        if self.demo {
            self.add_older(model::demo_older(now()));
        } else {
            self.log.asking = true;
            self.send(ToService::Alerts { request: self.want.older, before: Some(before) });
        }
        cx.notify();
    }

    fn add_older(&mut self, rows: Vec<Alert>) {
        (self.log.asking, self.log.older) = (false, rows.len() >= pages::PAGE);
        self.log.extend(&rows);
        self.alerts.extend(rows);
        self.read_log();
    }

    pub fn clear_history(&mut self, cx: &mut Context<Self>) {
        self.asking = None;
        self.send(ToService::ClearHistory);
        if self.demo {
            self.cleared(cx);
        }
        cx.notify();
    }

    fn cleared(&mut self, cx: &mut Context<Self>) {
        (self.alerts, self.blocked, self.span, self.usage) = (vec![], vec![], None, None);
        (self.log.older, self.log.asking) = (false, false);
        self.relog();
        self.theft.clear();
        self.ask_range();
        self.say("History, log and listed changes deleted.".into(), None, cx);
    }

    pub fn set_range(&mut self, range: Range, cx: &mut Context<Self>) {
        (self.range, self.span, self.hover, self.drag) = (range, None, None, None);
        self.past = None;
        self.ask_range();
        cx.notify();
    }

    fn ask_range(&mut self) {
        let Some(mut p) = Past::new(self.range, now()) else { return };
        self.want.range = self.want.next();
        if self.demo {
            p.fill(model::demo_history(p.from, p.step, p.count));
        } else {
            self.send(p.ask(self.want.range, None));
            // The old picture stays until the new one arrives.
            if let Some(old) = self.past.take() {
                p.keep(old);
            }
        }
        self.past = Some(p);
    }

    /// Limits the list to one stretch of the graph.
    pub fn set_span(&mut self, span: Option<(i64, i64)>, cx: &mut Context<Self>) {
        self.span = span;
        self.span_rows.clear();
        if let (Some((from, to)), true) = (span, self.range != Range::Live) {
            self.want.span = self.want.next();
            if self.demo {
                self.span_rows = [(1, 1_204_000_000, 41_000_000), (2, 388_000_000, 512_000_000), (3, 40_200_000, 6_100_000)].map(|(a, down, up)| (a, Bytes { down, up })).into();
            }
            self.send(ToService::Usage { request: self.want.span, by: Dimension::App, from, to });
        }
        cx.notify();
    }

    pub fn open_app(&mut self, app: AppId, cx: &mut Context<Self>) {
        let range = self.detail.as_ref().filter(|d| d.app == app).map_or(Range::Day, |d| d.range);
        self.open_app_for(app, range, cx);
    }

    pub fn open_app_for(&mut self, app: AppId, range: Range, cx: &mut Context<Self>) {
        if !self.model.apps.contains_key(&app) {
            return;
        }
        self.menu = None;
        let mut past = Past::new(range, now());
        let (view, trace) = detail::View::next(self.detail.take(), app);
        let mut remotes = None;
        if let (true, Some(p)) = (self.demo, &mut past) {
            p.fill(model::demo_history(p.from, p.step, p.count));
            remotes = Some(model::demo_remotes());
        } else if let Some(p) = &past {
            (self.want.detail, self.want.remotes, self.want.trace) = (self.want.next(), self.want.next(), self.want.next());
            self.send(ToService::Trace { request: self.want.trace, app });
            self.await_trace(cx);
            self.send(p.ask(self.want.detail, Some(app)));
            self.send(ToService::Remotes { request: self.want.remotes, app, from: p.from, to: now() });
            self.ask_blocked();
        }
        self.detail = Some(Detail { app, range, past, remotes, trace, view });
        if self.demo {
            self.ask_trace(cx);
        }
        cx.notify();
    }

    /// Escape undoes the innermost thing that is open. It never answers a request.
    fn back(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.menu.take().is_some() || std::mem::take(&mut self.picking) || self.leave_app(cx) || self.asking.take().is_some() {
            window.focus(if matches!(self.page, Page::Traffic | Page::Usage | Page::Log | Page::Theft) { &self.list_focus } else { &self.root });
        } else if self.page == Page::Theft {
            if !self.theft.close() && self.theft.by.is_some() {
                self.turn_to(theft::Tab::Processes, None, cx);
            }
            window.focus(&self.list_focus);
        } else if self.page == Page::Usage {
            self.filter.update(cx, |s, cx| s.clear(cx));
            self.sift(cx);
            window.focus(&self.root);
        } else if self.span.is_some() {
            self.set_span(None, cx);
        } else {
            self.search.update(cx, |s, cx| s.clear(cx));
            window.focus(&self.root);
        }
        cx.notify();
    }

    pub fn set_appearance(&mut self, a: Appearance, window: &mut Window, cx: &mut Context<Self>) {
        self.appearance = a;
        self.show_theme(window, cx);
        self.keep(cx);
    }

    /// Tabbing into a list shows where in it the keys are.
    fn mark_first(&mut self, cx: &mut Context<Self>) {
        match self.page {
            Page::Traffic if self.selected.is_none() => self.selected = self.listed(cx).first().map(|r| r.0),
            Page::Usage => if let Some(u) = self.usage.as_mut() { u.mark_first() },
            Page::Log => self.log.mark_first(),
            Page::Theft => self.theft.mark_first(),
            _ => {}
        }
        cx.notify();
    }

    fn show_theme(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let t = self.appearance.theme(window.appearance());
        cx.set_global(t);
        chrome::frame(window, t);
        cx.notify();
    }

    /// The app's icon if it is ready. The first call for a path starts loading it.
    pub fn app_icon(&mut self, path: &str, cx: &mut Context<Self>) -> Option<std::sync::Arc<gpui::RenderImage>> {
        if let Some(known) = self.icons.get(path) {
            return known.clone();
        }
        self.icons.insert(path.into(), None);
        let path = path.to_string();
        let job = cx.background_executor().spawn(async move { (icons::load(&path), path) });
        cx.spawn(async move |this, cx| {
            if let (Some(image), path) = job.await {
                let _ = this.update(cx, |w, cx| { w.icons.insert(path, Some(image)); cx.notify() });
            }
        }).detach();
        None
    }

    pub fn install(&mut self, cx: &mut Context<Self>) {
        if self.demo {
            return; // Looking around must never change the PC.
        }
        self.service = Service::Installing;
        cx.notify();
        let replacing = self.old;
        let job = cx.background_executor().spawn(async { link::install() });
        cx.spawn(async move |this, cx| {
            let r = job.await;
            // On success the pipe thread connects and moves the state to Running.
            if let Ok(done) = r {
                let _ = this.update(cx, |w, cx| {
                    w.outcome = link::outcome(done, replacing);
                    w.report(cx);
                    cx.notify();
                });
                cx.background_executor().timer(Duration::from_secs(20)).await;
            }
            let _ = this.update(cx, |w, cx| {
                match r {
                    // A repair may put the service back, and it can answer before the installer is done.
                    Err(e) if w.service == Service::Running => w.problem = Some(e),
                    Err(e) => w.service = Service::Failed(e),
                    Ok(_) if w.service == Service::Installing => w.service = Service::Stopped,
                    Ok(_) => return,
                }
                w.show_tray();
                cx.notify();
            });
        }).detach();
    }

    // ---- Keys ----

    pub fn keyed<E: Focusable>(&mut self, to: Option<&E>, forward: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.keys = true;
        match to {
            Some(e) => window.focus(&e.focus_handle(cx)),
            None if forward => window.focus_next(),
            None => window.focus_prev(),
        }
        cx.notify();
    }
}

pub fn mode_name(m: Mode) -> &'static str {
    match m {
        Mode::Monitor => "Don't ask",
        Mode::Ask => "Ask to connect",
        Mode::BlockAll => "Block all",
    }
}

/// How the service reports the end of a rule with this lifetime.
fn until(l: Lifetime) -> Option<i64> {
    match l {
        Lifetime::Always => None,
        Lifetime::UntilRestart => Some(0),
        Lifetime::Minutes(m) => Some(now() + m as i64 * 60),
    }
}

fn main() {
    shut::keep();
    let args: Vec<String> = std::env::args().collect();
    let has = |f: &str| args.iter().any(|a| a == f);
    let value = |f: &str| args.iter().find_map(|a| a.strip_prefix(f)).map(String::from);
    let demo = has("--demo");
    link::take(value("--link=").and_then(|h| h.parse().ok()).filter(|_| !demo));
    let prefs = if demo { prefs::Prefs::default() } else { prefs::Prefs::read() };
    let appearance = if has("--ocean") { Appearance::Ocean } else if has("--dark") { Appearance::Dark } else if has("--light") { Appearance::Light } else { prefs.appearance };
    let scene = value("--page=").unwrap_or_default();
    let no_alert = has("--no-alert");
    let (w, h) = value("--size=").and_then(|s| s.split_once('x').and_then(|(w, h)| Some((w.parse().ok()?, h.parse().ok()?)))).unwrap_or((1080., 740.));
    let quiet = has("--tray");
    if quiet && !prefs.sign_in && !link::guarded() {
        return;
    }
    // Sample mode is for looking around, so it runs beside the real one and has no tray icon.
    // The window belongs to the service, which starts it so that other programs cannot end or steer it.
    let newer = !demo && !link::guarded() && link::newer();
    if !demo && !newer && !link::guarded() && link::hand_over(quiet) {
        return;
    }
    if !demo && !newer && !tray::claim_single_instance(quiet, link::guarded()) {
        return;
    }
    Application::new().with_assets(assets::Assets).run(move |cx: &mut App| {
        cx.text_system().add_fonts(assets::fonts()).expect("bundled fonts");
        input::bind_keys(cx);
        cx.bind_keys([
            KeyBinding::new("tab", Next, None), KeyBinding::new("shift-tab", Previous, None), KeyBinding::new("escape", Back, None),
            KeyBinding::new("ctrl-1", Traffic, None), KeyBinding::new("ctrl-2", Usage, None), KeyBinding::new("ctrl-3", Log, None),
            KeyBinding::new("ctrl-4", Devices, None), KeyBinding::new("ctrl-5", Theft, None), KeyBinding::new("ctrl-6", Settings, None), KeyBinding::new("ctrl-f", Find, None), KeyBinding::new("f6", Waiting, None),
        ]);
        // Never larger than the screen, which at 200% scaling can be under 600 units high.
        let screen = cx.primary_display().map_or(size(px(w), px(h)), |d| d.bounds().size);
        let last = prefs.window.map(prefs::window_on_screen);
        let centred = Bounds::centered(None, size(px(w).min(screen.width), px(h).min(screen.height - px(48.))), cx);
        if quiet {
            if let Some(r) = prefs.window.or_else(|| prefs::rect(centred, cx)) {
                tray::show_later(r, prefs.maximized);
            }
        }
        let opts = WindowOptions {
            show: !quiet,
            focus: !quiet,
            window_bounds: Some(WindowBounds::Windowed(last.and_then(|r| prefs::bounds(r, cx)).unwrap_or(centred))),
            titlebar: Some(TitlebarOptions { title: Some("OrcaWire".into()), appears_transparent: true, traffic_light_position: None }),
            window_min_size: Some(size(px(900.), px(480.))),
            app_id: Some("orcawire".into()),
            ..Default::default()
        };
        let main = cx.open_window(opts, move |window, cx| {
            if let Some(h) = chrome::hwnd(window) {
                tray::set_main(h as isize);
            }
            if !demo {
                // Alt+F4 and the taskbar's Close do what the close button does.
                window.on_window_should_close(cx, |_, _| {
                    let close = !tray::hide_instead();
                    if close {
                        link::meant();
                    }
                    close
                });
            }
            cx.new(|cx| {
                let maximized = prefs.maximized;
                let mut w = OrcaWire::new(demo, appearance, prefs, window, cx);
                w.no_alert = no_alert;
                if demo {
                    w.scene(&scene, cx);
                    if scene == "sweep" {
                        graph::sweep(cx);
                    }
                } else {
                    let orders = tray::start();
                    cx.spawn(async move |this, cx| {
                        while let Ok(o) = orders.recv().await {
                            let _ = this.update(cx, |w: &mut OrcaWire, cx| match o {
                                tray::Order::Quit => {
                                    link::meant();
                                    cx.quit()
                                }
                                tray::Order::Mini => w.toggle_mini(cx),
                                tray::Order::Firewall(on) => w.set_firewall(on, cx),
                                tray::Order::Mode(m) => w.set_mode(m, cx),
                            });
                        }
                    }).detach();
                    w.remember_window(last.filter(|_| !quiet).map(|r| (r, maximized)), window, cx);
                }
                w
            })
        }).expect("open window");
        cx.on_app_quit(move |_| async move {
            if !demo {
                link::leaving();
                tray::remove();
                // The pipe has its own thread.
                std::thread::sleep(Duration::from_millis(30));
            }
        }).detach();
        // The alert and the mini graph never outlive the main window.
        cx.on_window_closed(move |cx| if !cx.windows().contains(&main.into()) { cx.quit() } else {
            let _ = main.update(cx, |w, _, cx| w.alert_closed(cx));
        }).detach();
        if !quiet {
            cx.activate(true);
        }
    });
}
