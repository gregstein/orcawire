//! The one owner of OrcaWire's state. A single loop takes `Input`s, updates memory and hands slow work
//! to other threads: SQLite, firewall transactions, file verification, network polling, clients.
//! Nothing the loop calls can wait on disk, a signature check or a client.
use crate::alerts::{Snapshot, Watch};
use crate::changes::{Ledger, Row as ChangeRow, Seen};
use crate::pipe::{encode, Outbox};
use crate::store::{rule_key, AppRow, Batch, Identity, Loaded, ProfileRow, RemoteUse, RuleRow, Stamp, Store, Write, PAGE};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use orcawire_proto::*;

const TICK: Duration = Duration::from_secs(1);
const FLUSH_EVERY: Duration = Duration::from_secs(10);
const RECHECK_EVERY: Duration = Duration::from_secs(30);
const RETRY_FIREWALL: Duration = Duration::from_secs(30);
/// How often to look whether the filters are still there.
const CHECK_FILTERS: Duration = if cfg!(test) { Duration::from_millis(50) } else { Duration::from_secs(30) };
/// An unanswered file check does not hide a prompt longer than this.
const PROMPT_ANYWAY: Duration = Duration::from_secs(5);
const STALL_LIMIT: u32 = 10;
/// Seconds one firewall transaction may take before the process gives up its filters by exiting.
const FIREWALL_STALL: u32 = 20;
const QUEUE: usize = 4_096;
const MAX_REMOTES: usize = 8_192;
const MAX_SECONDS: usize = 100_000;
const MAX_BLOCKED: usize = 2_000;
/// Time between two looks at what changed on the PC.
const LOOK: Duration = Duration::from_millis(500);
const MAX_BUCKETS: u16 = 4_096;
const APPS_PER_WELCOME: usize = 500;
/// Destinations announced one by one as they are blocked; further ones are summed per app.
const MAX_LIVE: usize = 256;
const MAX_PROFILES: usize = 12;
const MAX_PROFILE_NAME: usize = 40;
/// Programs that run whatever they are given, without version numbers or `.exe`: a verified
/// publisher says nothing about what they do.
const RUNS_OTHERS: [&str; 41] = [
    "autohotkey", "backgroundtaskhost", "bash", "bun", "cmd", "conhost", "cscript", "deno", "dllhost", "dotnet", "electron",
    "installutil", "java", "javaw", "javaws", "lua", "mono", "msbuild", "mshta", "msiexec", "node", "perl", "php", "powershell",
    "powershell_ise", "pwsh", "py", "python", "pythonw", "pyw", "regasm", "regsvcs", "regsvr", "ruby", "rubyw", "rundll", "sh",
    "svchost", "taskhostw", "wscript", "wsl",
];

// ---- What the platform modules provide ----

/// Bytes moved between one program and one remote end.
#[derive(Clone, Debug)]
pub struct Flow {
    /// Win32 path in its on-disk case, or "System" for the kernel.
    pub path: Arc<str>,
    /// For inbound connections, use the local port: it is the one that names the service.
    pub remote: SocketAddr,
    pub host: Option<Arc<str>>,
    pub bytes: Bytes,
}

/// A connection that one of OrcaWire's own filters dropped.
#[derive(Clone, Debug)]
pub struct Dropped {
    pub path: Arc<str>,
    pub remote: SocketAddr,
    pub host: Option<Arc<str>>,
    pub inbound: bool,
}

pub trait Capture: Send {
    /// Everything counted since the last call. Called once a second on its own thread. After an
    /// error it is called again in five seconds, and should then restart what broke.
    fn drain(&mut self) -> Result<Vec<Flow>, String>;
}

/// The complete wanted state, so applying it twice is harmless.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub mode: Mode,
    /// Win32 paths, sorted. They matter in Ask.
    pub allow: Vec<String>,
    /// Blocked in every mode, for good: these may stay in force while the service is not running.
    pub block: Vec<String>,
    /// Blocked in every mode until a time or a restart. Never make these persistent.
    pub block_for_now: Vec<String>,
}

/// Runs on its own thread. Drops are reported with `Sink::dropped`, from any thread.
///
/// Loopback always passes. In Ask, the implementation must also permit what Windows needs before
/// any app can connect (DHCP, the DNS client), or no app would get far enough to be asked about.
pub trait Firewall: Send {
    /// Puts `policy` in force. Returns paths whose rule could not be, such as a file on a drive that
    /// is not mounted; the engine calls again in 30 seconds while there are any.
    fn apply(&mut self, policy: &Policy) -> Result<Vec<String>, String>;
    /// Closes the dynamic session, so nothing is held back but `Policy::block`. Called after a
    /// failed `apply` and at shutdown; `apply` may follow.
    fn reset(&mut self);
    /// False when something else removed what the last `apply` set up. Then `apply` puts it back.
    fn intact(&mut self) -> bool {
        true
    }
}

/// Slow file checks, called from two worker threads at once.
pub trait Identify: Send + Sync {
    /// `signer` only if the signature verified. `sha256` is required when there is no signer.
    fn identify(&self, path: &str) -> Result<Identity, String>;
    /// Where the program at `path` comes from. The engine fills in `Parent::app`.
    fn trace(&self, _path: &str) -> Trace {
        Trace::default()
    }
    /// Name of the program that started the newest running copy of `path`.
    fn started_by(&self, _path: &str) -> Option<String> {
        None
    }
}

/// In-memory lookups, called on the engine loop.
pub trait Geo: Send {
    fn country(&self, ip: IpAddr) -> Option<[u8; 2]>;
    fn vendor(&self, _mac: [u8; 6]) -> Option<String> {
        None
    }
}

/// Reads network settings; see `alerts::SystemProbe`.
pub trait Probe: Send {
    fn snapshot(&mut self, sweep: bool) -> Snapshot;
}

/// Notices what changes on the PC; see `watch::Pc`. Called on a thread of its own.
pub trait Changes: Send {
    /// `known` is what `Look::known` gave last, by kind. What differs from it happened in between.
    fn start(&mut self, known: HashMap<String, Vec<u8>>);
    /// Lets go of everything that costs anything.
    fn stop(&mut self);
    /// Twice a second between `start` and `stop`.
    fn look(&mut self) -> Look;
}

/// Undoes a change, or takes that back; see `undo::Undo`. Called on a thread of its own, and may take a while.
pub trait Undoer: Send {
    fn run(&mut self, row: &ChangeRow, how: How) -> Result<Undone, String>;
}

#[derive(Debug, Default, PartialEq)]
pub struct Undone {
    /// It can be taken back.
    pub back: bool,
    pub note: Option<String>,
}

#[derive(Default)]
pub struct Look {
    pub seen: Vec<Seen>,
    /// Readings to keep for the next start, each replacing the last of its kind.
    pub known: Vec<(&'static str, Vec<u8>)>,
}

pub struct Parts {
    pub capture: Box<dyn Capture>,
    pub firewall: Box<dyn Firewall>,
    pub identify: Arc<dyn Identify>,
    pub geo: Box<dyn Geo>,
    pub probe: Box<dyn Probe>,
    pub changes: Box<dyn Changes>,
    /// The SID of the user at the PC, who may see what changed in their own folders. Called on the engine loop.
    pub viewer: Box<dyn Fn() -> Option<String> + Send>,
    pub undo: Box<dyn Undoer>,
}

// ---- Inputs ----

pub enum Input {
    Traffic(Vec<Flow>),
    Dropped(Dropped),
    Checked { path: String, result: Checked },
    Applied { seq: u64, result: Result<Vec<String>, String> },
    Connected(Arc<Outbox>),
    Command { client: u64, msg: ToService },
    Disconnected(u64),
    Network(Snapshot),
    Scanned { client: u64, request: u32 },
    StartedBy { prompt: u64, name: Option<String> },
    /// `None` when looking into the program failed.
    Traced { client: u64, request: u32, trace: Option<Trace> },
    PlanUsed { from: i64, used: u64 },
    Changes(Look),
    Undone { client: u64, row: ChangeRow, how: How, result: Result<Undone, String> },
    Problem(String),
    /// Another program tried to stop or change OrcaWire.
    Tamper(String),
    /// The window is asked for while it runs.
    Show,
    Stop,
}

pub enum Checked {
    Same,
    File(Stamp, Identity),
    Missing,
    Unreadable,
}

#[derive(Clone)]
pub struct Sink {
    tx: SyncSender<Input>,
    stop: Arc<AtomicBool>,
}

pub fn channel() -> (Sink, Receiver<Input>) {
    let (tx, rx) = mpsc::sync_channel(QUEUE);
    (Sink { tx, stop: Arc::default() }, rx)
}

impl Sink {
    /// Waits for room. False once the engine is gone.
    pub fn send(&self, i: Input) -> bool {
        self.tx.send(i).is_ok()
    }
    /// Never waits, so it is safe in a WFP callback. A lost report only lowers a counter; the app
    /// will try again.
    pub fn dropped(&self, d: Dropped) {
        let _ = self.tx.try_send(Input::Dropped(d));
    }
    pub fn stopping(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.tx.try_send(Input::Stop);
    }
}

// ---- Engine state ----

#[derive(Clone, Copy, Debug)]
pub struct Now {
    pub unix_ms: i64,
    pub mono: Duration,
}

impl Now {
    fn s(&self) -> i64 {
        self.unix_ms.div_euclid(1_000)
    }
}

pub struct Env {
    /// Changes with every Windows start, for "until restart" rules.
    pub boot: i64,
    /// Seconds to add to UTC for local time, for the data plan's first day.
    pub utc_offset: fn() -> i64,
}

struct App {
    row: AppRow,
    /// `None` until identified.
    key: Option<String>,
    /// Answers given before the file check finished, at most one per profile.
    early: Vec<(ProfileId, Rule, Lifetime)>,
    /// The first drop, held until the file check says who is asking.
    waiting: Option<(Dropped, u32, Duration)>,
    checking: bool,
    failures: u8,
    seen_since_check: bool,
    tick: Bytes,
    blocked_alert: i64,
}

struct RuleSet {
    name: String,
    /// The mode last confirmed in this profile.
    mode: Mode,
    rules: HashMap<String, RuleRow>,
    /// Timed rules also end on the monotonic clock, so setting the PC's clock back cannot extend them.
    deadlines: HashMap<String, Duration>,
}

/// Drops towards one destination not announced yet.
struct Live {
    row: BlockedRow,
    sent: Option<Duration>,
}

struct UndoJob {
    client: u64,
    row: ChangeRow,
    how: How,
}

struct TraceJob {
    client: u64,
    request: u32,
    path: String,
}

enum Query {
    History { request: u32, from: i64, to: i64, buckets: u16, app: Option<AppId> },
    Remotes { request: u32, app: AppId, from: i64, to: i64 },
    Usage { request: u32, by: Dimension, from: i64, to: i64 },
    Alerts { request: u32, before: Option<i64> },
    /// With the rows that have not reached the database.
    Blocked { request: u32, unsaved: Vec<BlockedRow> },
    Changes { request: u32, viewer: Option<String>, area: Option<Area>, by: Option<String>, before: Option<i64>, unsaved: Vec<ChangeRow> },
    Changers { request: u32, viewer: Option<String> },
}

enum Db {
    Write(Vec<Write>),
    Batch(Batch, i64),
    Query(Arc<Outbox>, Query, i64),
    PlanUsed(i64),
    /// Has it done if the change is there and the user may see it.
    Undo { client: u64, out: Arc<Outbox>, change: i64, how: How, viewer: Option<String> },
    Clear(Arc<Outbox>),
    Stop,
}

enum Check {
    File { path: String, known: Option<Stamp> },
    StartedBy { path: String, prompt: u64 },
}

enum Order {
    /// With what is known from last time.
    Watch(HashMap<String, Vec<u8>>),
    Rest,
}

/// Holds only the newest wanted policy: a slow transaction never builds a backlog.
#[derive(Default)]
struct PolicySlot {
    next: Mutex<(Option<(u64, Policy)>, bool)>,
    wake: Condvar,
}

/// Where the engine sends slow work.
struct Out {
    db: SyncSender<Db>,
    checks: SyncSender<Check>,
    scans: SyncSender<(u64, u32)>,
    traces: SyncSender<TraceJob>,
    firewall: Arc<PolicySlot>,
    changes: SyncSender<Order>,
    undo: SyncSender<UndoJob>,
}

struct Client {
    out: Arc<Outbox>,
    ready: bool,
}

type RemoteTotals = (Option<Arc<str>>, Option<[u8; 2]>, Bytes);

pub struct Engine {
    env: Env,
    out: Out,
    geo: Box<dyn Geo>,
    viewer: Box<dyn Fn() -> Option<String> + Send>,
    clients: HashMap<u64, Client>,

    apps: Vec<App>,
    by_id: HashMap<AppId, usize>,
    by_path: HashMap<String, usize>,
    /// Spelling seen in traffic to position, to avoid lowercasing every flow.
    by_spelling: HashMap<Arc<str>, usize>,
    next_app: AppId,

    profiles: BTreeMap<ProfileId, RuleSet>,
    prompts: HashMap<AppId, Prompt>,
    /// Prompts the clients have now. The rest are kept until they hold something back again.
    prompts_shown: HashSet<AppId>,
    prompts_changed: HashSet<AppId>,
    prompts_unsaved: HashSet<AppId>,
    next_prompt: u64,

    /// The state in force: the switch, the profile and its mode.
    firewall: bool,
    current: ProfileId,
    mode: Mode,
    policy: Option<Policy>,
    policy_changed: bool,
    policy_seq: u64,
    applying: Option<u32>,
    retry_firewall: Option<Duration>,
    /// Paths whose rule could not be applied, as last reported.
    missing: Vec<String>,

    plan: Plan,
    period: i64,
    used: u64,
    plan_alerted: u8,
    plan_shown: u64,
    /// Period, use and warnings as last written.
    plan_saved: (i64, u64, u8),

    watch: Watch,
    next_alert: i64,
    problems: HashMap<String, Duration>,

    writes: Vec<Write>,
    recording: bool,
    /// Whether the user wants to know what changes on the PC. Without recording nothing is watched either.
    tracking: bool,
    ledger: Ledger,
    /// Changes not written yet, by id. Bounded, as the ledger limits how many a minute may bring.
    changes: BTreeMap<i64, ChangeRow>,
    /// The newest change there was when history was last deleted.
    cleared: i64,
    seconds: Vec<(i64, AppId, Bytes)>,
    remotes: HashMap<(i64, AppId, IpAddr, u16), RemoteTotals>,
    remotes_other: HashMap<(i64, AppId, Option<[u8; 2]>), Bytes>,
    blocked: HashMap<(AppId, IpAddr, u16, u8), BlockedRow>,
    live: HashMap<(AppId, IpAddr, u16), Live>,
    flushed: Duration,
    rechecked: Duration,
}

impl Engine {
    fn new(l: Loaded, env: Env, out: Out, geo: Box<dyn Geo>, viewer: Box<dyn Fn() -> Option<String> + Send>, now: Now) -> Self {
        let set = |p: ProfileRow| (p.profile.id, RuleSet { name: p.profile.name, mode: p.mode, rules: p.rules, deadlines: HashMap::new() });
        let profiles: BTreeMap<_, _> = l.profiles.into_iter().map(set).collect();
        let period = period_start(now.s(), l.plan.reset_day, (env.utc_offset)());
        let mut e = Self {
            out,
            geo,
            viewer,
            clients: HashMap::new(),
            next_app: l.apps.iter().map(|a| a.id).max().unwrap_or(0) + 1,
            apps: vec![],
            by_id: HashMap::new(),
            by_path: HashMap::new(),
            by_spelling: HashMap::new(),
            mode: profiles[&l.current].mode,
            profiles,
            prompts: HashMap::new(),
            prompts_shown: HashSet::new(),
            prompts_changed: HashSet::new(),
            prompts_unsaved: HashSet::new(),
            // Never reused across restarts, so a late answer cannot hit a newer prompt.
            next_prompt: now.unix_ms.max(1) as u64,
            firewall: l.firewall,
            current: l.current,
            policy: None,
            policy_changed: true,
            policy_seq: 0,
            applying: None,
            retry_firewall: None,
            missing: vec![],
            plan: l.plan,
            period,
            used: 0,
            plan_alerted: 0,
            plan_shown: u64::MAX,
            plan_saved: (period, 0, 0),
            watch: Watch::load(&l.settings, l.devices),
            next_alert: l.last_alert + 1,
            problems: HashMap::new(),
            writes: vec![],
            recording: l.recording,
            tracking: l.tracking,
            ledger: Ledger::new(l.last_change),
            changes: BTreeMap::new(),
            cleared: 0,
            seconds: vec![],
            remotes: HashMap::new(),
            remotes_other: HashMap::new(),
            blocked: HashMap::new(),
            live: HashMap::new(),
            flushed: now.mono,
            rechecked: now.mono,
            env,
        };
        for row in l.apps {
            let key = row.identity.as_ref().map(|i| rule_key(&row.path, i));
            e.insert_app(App { key, ..App::new(row) });
        }
        for mut p in l.prompts {
            if let Some(&i) = e.by_id.get(&p.app.id) {
                p.app = e.info(i);
                e.prompts.insert(p.app.id, p);
            }
        }
        let boot = e.env.boot;
        for (id, k) in e.rules_where(|_, _, r| r.boot.is_some_and(|b| b != boot)) {
            e.end_rule(id, &k);
        }
        for set in e.profiles.values_mut() {
            for (k, r) in &set.rules {
                if let Some(at) = r.expires {
                    set.deadlines.insert(k.clone(), now.mono + Duration::from_secs((at - now.s()).max(0) as u64));
                }
            }
        }
        // The counter outlives cleared history: the provider still counts those bytes.
        let saved: Option<Vec<u64>> = l.settings.get("plan_used").and_then(|s| s.split(' ').map(|n| n.parse().ok()).collect());
        match saved.as_deref() {
            Some(&[from, used, alerted]) if from as i64 == e.period => {
                (e.used, e.plan_alerted) = (used, alerted as u8);
                e.plan_saved = (e.period, e.used, e.plan_alerted);
            }
            _ => e.ask_plan_used(),
        }
        if let Some(p) = l.problem {
            e.problem(p, now);
        }
        for i in 0..e.apps.len() {
            if e.rule_of(i) != Rule::Unset {
                e.check(i);
            }
        }
        if e.watching() {
            let _ = e.out.changes.try_send(Order::Watch(l.known));
        }
        e.settle();
        e
    }

    pub fn handle(&mut self, input: Input, now: Now) {
        match input {
            Input::Traffic(flows) => self.traffic(flows, now),
            Input::Dropped(d) => self.dropped(d, now),
            Input::Checked { path, result } => self.checked(&path, result, now),
            Input::Applied { seq, result } => self.applied(seq, result, now),
            Input::Connected(out) => {
                self.clients.insert(out.id, Client { out, ready: false });
            }
            Input::Command { client, msg } => self.command(client, msg, now),
            Input::Disconnected(id) => {
                self.clients.remove(&id);
            }
            Input::Network(s) => self.network(s, now),
            Input::Scanned { client, request } => {
                let rows = self.watch.devices();
                self.reply(client, &ToUi::Devices { request, rows });
            }
            Input::StartedBy { prompt, name } => {
                if let Some(p) = self.prompts.values_mut().find(|p| p.id == prompt).filter(|_| name.is_some()) {
                    p.started_by = name;
                    let app = p.app.id;
                    self.show_prompt(app);
                }
            }
            Input::Traced { client, request, trace } => match trace {
                Some(mut trace) => {
                    let ran = trace.running.iter_mut().map(|r| &mut r.parents).chain(trace.launches.iter_mut().map(|l| &mut l.parents));
                    for p in ran.flatten() {
                        let known = p.path.as_ref().and_then(|p| self.by_path.get(&p.to_lowercase()));
                        p.app = known.map(|&i| self.apps[i].row.id);
                    }
                    self.reply(client, &ToUi::Trace { request, trace });
                }
                None => self.reply(client, &ToUi::Error("OrcaWire could not find out where that app comes from. Go back and open the app again.".into())),
            },
            Input::PlanUsed { from, used } => {
                if from == self.period {
                    self.used = used;
                    self.plan_changed(now);
                }
            }
            Input::Changes(l) => {
                // What is still on its way when watching ends is not wanted any more.
                if self.watching() {
                    l.seen.into_iter().for_each(|s| self.ledger.add(s));
                    self.writes.extend(l.known.into_iter().map(|(k, v)| Write::Known(k, v)));
                }
            }
            Input::Undone { client, row, how, result } => self.undone(client, row, how, result),
            Input::Problem(p) => self.problem(p, now),
            Input::Tamper(p) => self.alert(AlertKind::Tampering, None, p, now),
            Input::Show => self.broadcast(&ToUi::Show),
            Input::Stop => {}
        }
        self.settle();
    }

    /// Once a second.
    pub fn tick(&mut self, now: Now) {
        self.clients.retain(|_, c| !c.out.is_closed());
        self.send_tick(now);
        self.tell_blocked(now, false);
        self.tell_changes(now);
        self.expire_rules(now);
        for id in std::mem::take(&mut self.prompts_changed) {
            self.show_prompt(id);
        }
        let late = |a: &App| a.waiting.as_ref().is_some_and(|w| now.mono >= w.2 + PROMPT_ANYWAY);
        for i in 0..self.apps.len() {
            if late(&self.apps[i]) {
                self.ask_held(i, now);
            }
            if self.apps[i].key.is_none() {
                self.check(i);
            }
        }
        if now.mono >= self.rechecked + RECHECK_EVERY {
            self.rechecked = now.mono;
            for i in 0..self.apps.len() {
                if std::mem::take(&mut self.apps[i].seen_since_check) || self.rule_of(i) != Rule::Unset {
                    self.check(i);
                }
            }
            self.problems.retain(|_, at| now.mono < *at + Duration::from_secs(600));
        }
        if self.retry_firewall.is_some_and(|at| now.mono >= at) {
            self.retry_firewall = None;
            self.policy = None;
            self.policy_changed = true;
        }
        if let Some(n) = &mut self.applying {
            *n += 1;
        }
        if now.mono >= self.flushed + FLUSH_EVERY {
            self.flush(now);
        }
        self.settle();
    }

    /// True when a firewall transaction hangs while filters may be holding traffic back. Counted in
    /// ticks, not time, so sleep and resume do not look like a hang.
    pub fn firewall_stuck(&self) -> bool {
        self.applying.is_some_and(|n| n >= FIREWALL_STALL)
    }

    /// Hands over what this step produced.
    fn settle(&mut self) {
        if std::mem::take(&mut self.policy_changed) {
            // Off is an empty policy in Monitor: every filter goes, the lasting blocks included.
            let mut p = Policy { mode: if self.firewall { self.mode } else { Mode::Monitor }, allow: vec![], block: vec![], block_for_now: vec![] };
            let rules = &self.set().rules;
            for (i, a) in self.apps.iter().enumerate().filter(|_| self.firewall) {
                let kept = self.early(i).is_none() && a.key.as_ref().and_then(|k| rules.get(k)).is_some_and(|r| r.expires.is_none() && r.boot.is_none());
                let list = match self.rule_of(i) {
                    Rule::Allow => &mut p.allow,
                    Rule::Block if kept => &mut p.block,
                    Rule::Block => &mut p.block_for_now,
                    Rule::Unset => continue,
                };
                list.push(a.row.path.clone());
            }
            p.allow.sort();
            p.block.sort();
            p.block_for_now.sort();
            if self.policy.as_ref() != Some(&p) {
                self.policy = Some(p.clone());
                self.policy_seq += 1;
                self.applying.get_or_insert(0);
                self.out.firewall.next.lock().unwrap().0 = Some((self.policy_seq, p));
                self.out.firewall.wake.notify_one();
            }
            self.sync_prompts();
        }
        if !self.writes.is_empty() {
            if let Err(TrySendError::Full(Db::Write(w))) = self.out.db.try_send(Db::Write(std::mem::take(&mut self.writes))) {
                self.writes = w; // The disk is behind; the next step tries again.
            }
        }
    }

    // ---- Apps ----

    fn insert_app(&mut self, a: App) -> usize {
        let i = self.apps.len();
        self.by_id.insert(a.row.id, i);
        self.by_path.insert(a.row.path.to_lowercase(), i);
        self.apps.push(a);
        i
    }

    fn app_for(&mut self, path: &Arc<str>, now: Now) -> usize {
        if let Some(&i) = self.by_spelling.get(path) {
            return i;
        }
        let i = match self.by_path.get(&path.to_lowercase()) {
            Some(&i) => i,
            None => {
                let row = AppRow {
                    id: self.next_app,
                    path: path.to_string(),
                    first_seen: now.s(),
                    identity: None,
                    stamp: Stamp::default(),
                    reask: false,
                };
                self.next_app += 1;
                self.writes.push(Write::App(row.clone()));
                let i = self.insert_app(App::new(row));
                self.check(i);
                self.show_app(i);
                i
            }
        };
        if self.by_spelling.len() < 20_000 {
            self.by_spelling.insert(path.clone(), i);
        }
        i
    }

    fn info(&self, i: usize) -> AppInfo {
        let r = &self.apps[i].row;
        let id = r.identity.as_ref();
        AppInfo {
            id: r.id,
            path: r.path.clone(),
            name: id.map(|i| i.name.clone()).filter(|n| !n.is_empty()).unwrap_or_else(|| file_stem(&r.path)),
            publisher: id.and_then(|i| i.signer.clone()),
            rule: self.rule_of(i),
            until: self.until_of(i),
            checked: self.apps[i].key.is_some(),
            first_seen: r.first_seen,
        }
    }

    fn show_app(&self, i: usize) {
        self.broadcast(&ToUi::App(self.info(i)));
    }

    fn check(&mut self, i: usize) {
        let a = &mut self.apps[i];
        if !a.checking {
            let known = a.row.identity.is_some().then_some(a.row.stamp);
            a.checking = self.out.checks.try_send(Check::File { path: a.row.path.clone(), known }).is_ok();
        }
    }

    fn checked(&mut self, path: &str, result: Checked, now: Now) {
        let Some(&i) = self.by_path.get(&path.to_lowercase()) else { return };
        let a = &mut self.apps[i];
        a.checking = false;
        let known = a.row.identity.is_some();
        match result {
            Checked::Same => a.failures = 0,
            Checked::File(stamp, id) => {
                a.failures = 0;
                self.identified(i, stamp, id, now);
            }
            Checked::Missing if known => {}
            Checked::Missing => self.identified(i, Stamp::default(), unverified(path), now),
            // A file being replaced is often locked for a moment. One that stays unreadable is not
            // the file the rule was made for.
            Checked::Unreadable => {
                a.failures = a.failures.saturating_add(1);
                a.seen_since_check = true;
                if !known || a.failures == 3 {
                    self.identified(i, Stamp::default(), unverified(path), now);
                }
            }
        }
    }

    fn identified(&mut self, i: usize, stamp: Stamp, id: Identity, now: Now) {
        let path = self.apps[i].row.path.clone();
        let key = rule_key(&path, &id);
        let signer = id.signer.clone().unwrap_or_else(|| "no verified publisher".into());
        let name = if id.name.is_empty() { file_stem(&path) } else { id.name.clone() };
        let same_file = |old: &Identity, old_stamp: Stamp| {
            old.signer == id.signer && if old.sha256.is_some() || id.sha256.is_some() { old.sha256 == id.sha256 } else { old_stamp == stamp }
        };
        let old = self.apps[i].row.identity.clone();
        let old_stamp = self.apps[i].row.stamp;
        let old_key = self.apps[i].key.replace(key.clone());
        let replaced = old_key.as_ref().is_some_and(|k| *k != key);
        let app = self.apps[i].row.id;
        let sibling = self.apps.iter().enumerate().any(|(j, a)| j != i && a.key.as_ref() == Some(&key));
        self.apps[i].row.identity = Some(id.clone());
        self.apps[i].row.stamp = stamp;
        match (&old, old_key) {
            (Some(old), Some(old_key)) if old_key != key => {
                let was = old.signer.clone().unwrap_or_else(|| "no verified publisher".into());
                let previous = self.set().rules.get(&old_key).map(|r| r.rule).filter(|_| !self.set().rules.contains_key(&key));
                let mut detail = format!("{name} changed. Publisher before: {was}. Publisher now: {signer}.");
                if old.signer == id.signer {
                    detail = format!("The file of {name} is not the one it was ({signer}).");
                }
                // Dropping a block because the file changed would let it out, in any profile.
                let mut blocks = vec![];
                for (p, set) in &mut self.profiles {
                    let block = set.rules.get(&old_key).copied().filter(|r| r.rule == Rule::Block && !set.rules.contains_key(&key));
                    if let Some(r) = block {
                        if let Some(until) = set.deadlines.get(&old_key).copied() {
                            set.deadlines.insert(key.clone(), until);
                        }
                        blocks.push((*p, r));
                    }
                }
                self.apps[i].row.reask |= !blocks.is_empty();
                detail += match previous {
                    Some(Rule::Block) if self.firewall => " It stays blocked until you allow it.",
                    Some(Rule::Block) => " Its block stays for when the firewall is on.",
                    Some(Rule::Allow) => " You allowed the earlier version, so OrcaWire treats this one as new.",
                    _ if !blocks.is_empty() => " It stays blocked in another profile.",
                    _ => "",
                };
                for (p, r) in blocks {
                    self.put_rule(p, &key, r);
                }
                self.alert(AlertKind::AppChanged, Some(app), detail, now);
            }
            (Some(old), _) => {
                if !same_file(old, old_stamp) {
                    self.alert(AlertKind::AppChanged, Some(app), format!("{name} was updated. Same publisher: {signer}."), now);
                }
            }
            (None, _) if sibling => {
                if let Some(r) = self.set().rules.get(&key) {
                    let still = if r.rule == Rule::Block { "blocked" } else { "allowed" };
                    let detail = format!("{name} now also runs from {path}. It is still {still}.");
                    self.alert(AlertKind::AppChanged, Some(app), detail, now);
                }
            }
            // A first connection is history; a changed file above is a warning, recorded or not.
            (None, _) if !self.recording => {}
            (None, _) => self.alert(AlertKind::FirstActivity, Some(app), format!("OrcaWire had not seen {name} before ({signer})."), now),
        }
        for (p, rule, lifetime) in std::mem::take(&mut self.apps[i].early) {
            if p == self.current {
                self.set_rule(i, rule, lifetime, now);
            } else {
                self.write_rule(p, &key, rule, lifetime, now);
            }
        }
        self.policy_changed = true;
        self.writes.push(Write::App(self.apps[i].row.clone()));
        self.show_app(i);
        if self.prompts.contains_key(&app) {
            if !self.asks(i) {
                self.close_prompt(app);
            } else {
                if replaced {
                    // Another program now: an answer to the old prompt must not count for it.
                    let mut p = self.prompts[&app].clone();
                    self.close_prompt(app);
                    (p.id, p.started_by) = (self.next_prompt, None);
                    self.next_prompt += 1;
                    self.ask_who_started(i, p.id);
                    self.prompts.insert(app, p);
                    self.prompts_unsaved.insert(app);
                }
                self.prompts_changed.insert(app);
            }
        }
        self.ask_held(i, now);
    }

    // ---- Traffic and drops ----

    fn traffic(&mut self, flows: Vec<Flow>, now: Now) {
        let hour = now.s() - now.s().rem_euclid(3_600);
        for f in flows {
            if f.remote.ip().is_loopback() {
                continue;
            }
            let i = self.app_for(&f.path, now);
            let a = &mut self.apps[i];
            a.seen_since_check = true;
            add(&mut a.tick, f.bytes);
            if !self.recording {
                continue;
            }
            let id = a.row.id;
            let full = self.remotes.len() >= MAX_REMOTES;
            match self.remotes.entry((hour, id, f.remote.ip(), f.remote.port())) {
                std::collections::hash_map::Entry::Occupied(mut e) => {
                    let e = e.get_mut();
                    add(&mut e.2, f.bytes);
                    if f.host.is_some() {
                        e.0 = f.host;
                    }
                }
                std::collections::hash_map::Entry::Vacant(e) => {
                    let cc = self.geo.country(f.remote.ip());
                    if full {
                        add(self.remotes_other.entry((hour, id, cc)).or_default(), f.bytes);
                    } else {
                        e.insert((f.host, cc, f.bytes));
                    }
                }
            }
        }
    }

    fn send_tick(&mut self, now: Now) {
        let mut t = Tick { unix_ms: now.unix_ms, total: Bytes::default(), apps: vec![] };
        for a in &mut self.apps {
            let b = std::mem::take(&mut a.tick);
            if b != Bytes::default() {
                add(&mut t.total, b);
                t.apps.push((a.row.id, b));
                if self.recording && self.seconds.len() < MAX_SECONDS {
                    self.seconds.push((now.s(), a.row.id, b));
                }
            }
        }
        let period = period_start(now.s(), self.plan.reset_day, (self.env.utc_offset)());
        // Forward only: a clock corrected by minutes around midnight must not reset it twice.
        if period > self.period {
            (self.period, self.used, self.plan_alerted) = (period, 0, 0);
        }
        self.used = self.used.saturating_add(t.total.down).saturating_add(t.total.up);
        if t.total != Bytes::default() && self.plan.limit > 0 {
            self.plan_changed(now);
        }
        self.broadcast(&ToUi::Tick(t));
    }

    fn dropped(&mut self, d: Dropped, now: Now) {
        if d.remote.ip().is_loopback() {
            return;
        }
        let i = self.app_for(&d.path, now);
        let rule = self.rule_of(i);
        let reason = match (self.mode, rule) {
            (Mode::BlockAll, _) => BlockReason::BlockAll,
            (_, Rule::Block) => BlockReason::UserRule,
            (Mode::Ask, Rule::Unset) => BlockReason::AwaitingAnswer,
            _ => return, // A report from before the last change of rules.
        };
        if !self.firewall {
            return; // From before it was turned off.
        }
        self.apps[i].seen_since_check = true;
        let (id, ip, port) = (self.apps[i].row.id, d.remote.ip(), d.remote.port());
        let (at, remote) = (now.s(), self.remote(&d));
        let row = BlockedRow { at, app: id, remote, reason, count: 0 };
        let mut key = (id, ip, port);
        if self.live.len() >= MAX_LIVE && !self.live.contains_key(&key) {
            key = (id, Ipv4Addr::UNSPECIFIED.into(), 0);
        }
        let l = self.live.entry(key).or_insert_with(|| Live { row: row.clone(), sent: None });
        l.row = BlockedRow { count: l.row.count.saturating_add(1), ..row.clone() };
        if l.sent.is_none() {
            self.tell_blocked(now, false);
        }
        if self.recording {
            let mut key = (id, ip, port, reason as u8);
            if self.blocked.len() >= MAX_BLOCKED && !self.blocked.contains_key(&key) {
                key = (id, Ipv4Addr::UNSPECIFIED.into(), 0, reason as u8);
            }
            let row = self.blocked.entry(key).or_insert(row);
            row.at = at;
            row.count = row.count.saturating_add(1);
        }
        if self.recording && reason == BlockReason::UserRule && at >= self.apps[i].blocked_alert + 86_400 {
            self.apps[i].blocked_alert = at;
            let detail = format!("{} was blocked by your rule.", self.info(i).name);
            self.alert(AlertKind::Blocked, Some(id), detail, now);
        }
        if reason == BlockReason::AwaitingAnswer || (reason == BlockReason::UserRule && self.apps[i].row.reask) {
            if let Some(p) = self.prompts.get_mut(&id) {
                p.attempts = p.attempts.saturating_add(1);
                self.prompts_changed.insert(id);
                self.prompts_unsaved.insert(id);
                return;
            }
            match &mut self.apps[i].waiting {
                Some(w) => w.1 = w.1.saturating_add(1),
                w => *w = Some((d, 1, now.mono)),
            }
            if self.apps[i].key.is_some() {
                self.ask_held(i, now);
            }
        }
    }

    /// Announces drops, each destination at most once a second. `all` announces the rest early, so
    /// that a list of blocked connections sent right after contains everything announced before it.
    fn tell_blocked(&mut self, now: Now, all: bool) {
        let mut live = std::mem::take(&mut self.live);
        live.retain(|_, l| {
            let due = l.sent.is_none_or(|t| now.mono >= t + TICK);
            if l.row.count > 0 && (due || all) {
                self.broadcast(&ToUi::NewBlocked(l.row.clone()));
                (l.row.count, l.sent) = (0, Some(now.mono));
                return true;
            }
            l.row.count > 0 || !due
        });
        self.live = live;
    }

    fn remote(&self, d: &Dropped) -> Remote {
        Remote {
            addr: d.remote.ip(),
            port: d.remote.port(),
            host: d.host.as_deref().map(Into::into),
            country: self.geo.country(d.remote.ip()),
        }
    }

    // ---- Prompts ----

    /// Turns a held drop into a prompt, unless a rule turned up for it.
    fn ask_held(&mut self, i: usize, _now: Now) {
        let Some((d, attempts, _)) = self.apps[i].waiting.take() else { return };
        let app = self.info(i);
        if self.prompts.contains_key(&app.id) || !self.asks(i) {
            return;
        }
        let p = Prompt { id: self.next_prompt, remote: self.remote(&d), inbound: d.inbound, attempts, started_by: None, app };
        self.next_prompt += 1;
        self.writes.push(Write::Prompt(p.clone()));
        let id = p.app.id;
        self.ask_who_started(i, p.id);
        self.prompts.insert(id, p);
        self.show_prompt(id);
    }

    /// The prompt does not wait for the name: it is shown again when that is known.
    fn ask_who_started(&self, i: usize, prompt: u64) {
        let _ = self.out.checks.try_send(Check::StartedBy { path: self.apps[i].row.path.clone(), prompt });
    }

    /// Whether an attempt by this app is a question for the user, as far as rules go.
    fn asks(&self, i: usize) -> bool {
        match self.rule_of(i) {
            Rule::Unset => true,
            Rule::Block => self.apps[i].row.reask,
            Rule::Allow => false,
        }
    }

    /// Prompts are kept in every state but only shown while they hold something back.
    fn visible(&self, app: AppId) -> bool {
        let Some(&i) = self.by_id.get(&app) else { return false };
        self.firewall && self.asks(i) && (self.mode == Mode::Ask || self.apps[i].row.reask && self.rule_of(i) == Rule::Block)
    }

    fn show_prompt(&mut self, app: AppId) {
        if !self.visible(app) {
            return;
        }
        let info = self.info(self.by_id[&app]);
        if let Some(p) = self.prompts.get_mut(&app) {
            p.app = info;
            self.prompts_shown.insert(app);
            self.broadcast(&ToUi::Prompt(self.prompts[&app].clone()));
        }
    }

    /// Shows and hides prompts after a change of rules, mode, profile or the switch.
    fn sync_prompts(&mut self) {
        for (app, id) in self.prompts.values().map(|p| (p.app.id, p.id)).collect::<Vec<_>>() {
            match (self.visible(app), self.prompts_shown.contains(&app)) {
                (true, false) => self.show_prompt(app),
                (false, true) => {
                    self.prompts_shown.remove(&app);
                    self.broadcast(&ToUi::PromptClosed(id));
                }
                _ => {}
            }
        }
    }

    fn close_prompt(&mut self, app: AppId) {
        self.prompts_changed.remove(&app);
        self.prompts_unsaved.remove(&app);
        self.prompts_shown.remove(&app);
        if let Some(p) = self.prompts.remove(&app) {
            self.writes.push(Write::PromptClosed(p.id));
            self.broadcast(&ToUi::PromptClosed(p.id));
        }
    }

    // ---- Rules ----

    /// The profile in use.
    fn set(&self) -> &RuleSet {
        &self.profiles[&self.current]
    }

    fn early(&self, i: usize) -> Option<Rule> {
        self.apps[i].early.iter().find(|e| e.0 == self.current).map(|e| e.1)
    }

    fn rule_of(&self, i: usize) -> Rule {
        self.early(i).unwrap_or_else(|| self.apps[i].key.as_ref().and_then(|k| self.set().rules.get(k)).map_or(Rule::Unset, |r| r.rule))
    }

    fn until_of(&self, i: usize) -> Option<i64> {
        let r = self.set().rules.get(self.apps[i].key.as_ref()?)?;
        r.expires.or(r.boot.map(|_| 0))
    }

    fn put_rule(&mut self, p: ProfileId, key: &str, r: RuleRow) {
        let Some(set) = self.profiles.get_mut(&p) else { return };
        set.rules.insert(key.into(), r);
        self.policy_changed = true;
        self.writes.push(Write::Rule(p, key.into(), r));
    }

    /// Drops a temporary rule, going back to the permanent one it covered.
    fn end_rule(&mut self, p: ProfileId, key: &str) {
        let Some(set) = self.profiles.get_mut(&p) else { return };
        self.policy_changed = true;
        set.deadlines.remove(key);
        match set.rules.remove(key).map(|r| r.base) {
            Some(base) if base != Rule::Unset => self.put_rule(p, key, RuleRow { rule: base, expires: None, boot: None, base: Rule::Unset }),
            _ => self.writes.push(Write::DeleteRule(p, key.into())),
        }
    }

    fn write_rule(&mut self, p: ProfileId, key: &str, rule: Rule, lifetime: Lifetime, now: Now) {
        let Some(set) = self.profiles.get_mut(&p) else { return };
        self.policy_changed = true;
        set.deadlines.remove(key);
        if rule == Rule::Unset {
            set.rules.remove(key);
            self.writes.push(Write::DeleteRule(p, key.into()));
            return;
        }
        let base = set.rules.get(key).map_or(Rule::Unset, |r| if r.expires.is_some() || r.boot.is_some() { r.base } else { r.rule });
        let mut r = RuleRow { rule, expires: None, boot: None, base: Rule::Unset };
        match lifetime {
            Lifetime::Always => {}
            Lifetime::UntilRestart => (r.boot, r.base) = (Some(self.env.boot), base),
            Lifetime::Minutes(m) => {
                let secs = m.clamp(1, 525_600) as u64 * 60;
                (r.expires, r.base) = (Some(now.s() + secs as i64), base);
                set.deadlines.insert(key.into(), now.mono + Duration::from_secs(secs));
            }
        }
        self.put_rule(p, key, r);
    }

    /// Sets a rule in the profile in use, which also answers the app's prompt.
    fn set_rule(&mut self, i: usize, rule: Rule, lifetime: Lifetime, now: Now) {
        let Some(key) = self.apps[i].key.clone() else {
            self.policy_changed = true;
            self.apps[i].early.retain(|e| e.0 != self.current);
            if rule != Rule::Unset {
                self.apps[i].early.push((self.current, rule, lifetime));
                self.apps[i].waiting = None;
                self.close_prompt(self.apps[i].row.id);
            }
            self.show_app(i);
            return;
        };
        self.write_rule(self.current, &key, rule, lifetime, now);
        for j in self.with_key(&key) {
            if std::mem::take(&mut self.apps[j].row.reask) {
                self.writes.push(Write::App(self.apps[j].row.clone()));
            }
            self.show_app(j);
            if rule != Rule::Unset {
                self.apps[j].waiting = None;
                self.close_prompt(self.apps[j].row.id);
            }
        }
    }

    /// Allows apps nobody has to be asked about: a verified publisher, no rule, and not a program
    /// that runs others. Apps with a request waiting are left for the user to answer.
    fn allow_seen(&mut self) -> u32 {
        let asked: HashSet<&String> = self.prompts.keys().filter_map(|a| self.apps[*self.by_id.get(a)?].key.as_ref()).collect();
        let fits = |i: &usize| {
            let a = &self.apps[*i];
            a.row.identity.as_ref().is_some_and(|id| id.signer.is_some())
                && a.key.as_ref().is_some_and(|k| !asked.contains(k))
                && !a.row.reask
                && !runs_others(&a.row.path)
                && self.rule_of(*i) == Rule::Unset
        };
        let found: Vec<usize> = (0..self.apps.len()).filter(fits).collect();
        for &i in &found {
            if let Some(key) = self.apps[i].key.clone().filter(|k| !self.set().rules.contains_key(k)) {
                self.put_rule(self.current, &key, RuleRow { rule: Rule::Allow, expires: None, boot: None, base: Rule::Unset });
            }
            self.show_app(i);
        }
        found.len() as u32
    }

    fn with_key(&self, key: &str) -> Vec<usize> {
        (0..self.apps.len()).filter(|&i| self.apps[i].key.as_deref() == Some(key)).collect()
    }

    fn rules_where(&self, over: impl Fn(&RuleSet, &String, &RuleRow) -> bool) -> Vec<(ProfileId, String)> {
        let of = |(p, set): (&ProfileId, &RuleSet)| set.rules.iter().filter(|(k, r)| over(set, k, r)).map(|(k, _)| (*p, k.clone())).collect::<Vec<_>>();
        self.profiles.iter().flat_map(of).collect()
    }

    fn expire_rules(&mut self, now: Now) {
        let over = |set: &RuleSet, k: &String, r: &RuleRow| {
            r.expires.is_some_and(|at| at <= now.s()) || set.deadlines.get(k).is_some_and(|d| *d <= now.mono)
        };
        for (p, k) in self.rules_where(over) {
            self.end_rule(p, &k);
            if p == self.current {
                for i in self.with_key(&k) {
                    self.show_app(i);
                }
            }
        }
    }

    // ---- Mode, profile and the firewall switch ----
    //
    // What the user chooses is in force and saved at once, and stays until they choose again. Only a
    // failure of the firewall changes it for them.

    fn change(&mut self, firewall: bool, profile: ProfileId, mode: Mode) {
        self.enter(firewall, profile, mode);
        self.keep();
    }

    /// Makes the state in force the saved one.
    fn keep(&mut self) {
        let mode = self.mode;
        if let Some(set) = self.profiles.get_mut(&self.current) {
            set.mode = mode;
        }
        self.save_profile(self.current);
        self.writes.push(Write::Setting("profile", self.current.to_string()));
        self.writes.push(Write::Setting("firewall", on_off(self.firewall)));
    }

    fn save_profile(&mut self, id: ProfileId) {
        if let Some(set) = self.profiles.get(&id) {
            self.writes.push(Write::Profile(Profile { id, name: set.name.clone() }, set.mode));
        }
    }

    fn enter(&mut self, firewall: bool, profile: ProfileId, mode: Mode) {
        self.policy_changed = true;
        if profile != self.current {
            let rules = |e: &Self| (0..e.apps.len()).map(|i| (e.rule_of(i), e.until_of(i))).collect::<Vec<_>>();
            let before = rules(self);
            self.current = profile;
            for (i, (was, is)) in before.into_iter().zip(rules(self)).enumerate() {
                if was != is {
                    self.show_app(i);
                }
                if is.0 != Rule::Unset {
                    self.check(i);
                }
            }
            self.prompts_changed.extend(self.prompts.keys());
            self.broadcast(&self.profiles_msg());
        }
        self.mode = mode;
        self.broadcast(&ToUi::ModeChanged(mode));
        if firewall != self.firewall {
            self.firewall = firewall;
            self.broadcast(&ToUi::FirewallChanged(firewall));
        }
    }

    fn set_firewall(&mut self, on: bool) {
        if on != self.firewall {
            self.change(on, self.current, self.mode);
        }
    }

    fn applied(&mut self, seq: u64, result: Result<Vec<String>, String>, now: Now) {
        let latest = seq == self.policy_seq;
        self.applying = if latest { None } else { Some(0) };
        let why = match result {
            Ok(missing) => {
                if !missing.is_empty() {
                    self.retry_firewall = Some(now.mono + RETRY_FIREWALL);
                    if missing != self.missing {
                        self.problem(format!("These rules are not in force yet: {}. OrcaWire keeps trying. If the app is on another drive, connect that drive.", missing.join(", ")), now);
                    }
                }
                self.missing = missing;
                return;
            }
            // The newer policy is on its way and reports for itself; this one no longer matters.
            Err(_) if !latest => return,
            Err(why) => why,
        };
        // The worker has closed its session, so only lasting blocks can still be in place.
        self.retry_firewall = Some(now.mono + RETRY_FIREWALL);
        if !self.firewall {
            return self.problem(format!("Apps you blocked may stay blocked although the firewall is off. OrcaWire will try again in a moment. ({why})"), now);
        }
        if self.mode == Mode::Monitor {
            return self.problem(format!("Blocked apps may be able to connect. OrcaWire will try again in a moment. ({why})"), now);
        }
        self.change(true, self.current, Mode::Monitor);
        let text = format!("OrcaWire could not apply its firewall rules, so it went back to Don't ask. Your blocks may not be working. If this keeps happening, restart your PC. ({why})");
        if self.problems.contains_key(&text) {
            // Not another alert, but whoever just tried again has to hear why it ended.
            self.broadcast(&ToUi::Error(text.clone()));
        }
        self.problem(text, now);
    }

    fn profiles_msg(&self) -> ToUi {
        ToUi::Profiles { list: self.profiles.iter().map(|(id, s)| Profile { id: *id, name: s.name.clone() }).collect(), current: self.current }
    }

    /// The name as it will be stored, or why it can't be. `id` is the profile being renamed.
    fn profile_name(&self, name: &str, id: Option<ProfileId>) -> Result<String, String> {
        let name = name.trim();
        if name.is_empty() || name.chars().count() > MAX_PROFILE_NAME || name.chars().any(char::is_control) {
            return Err(format!("A profile name needs 1 to {MAX_PROFILE_NAME} characters."));
        }
        let taken = |(other, s): (&ProfileId, &RuleSet)| Some(*other) != id && s.name.to_lowercase() == name.to_lowercase();
        if self.profiles.iter().any(taken) {
            return Err("Another profile already has this name.".into());
        }
        Ok(name.into())
    }

    fn use_profile(&mut self, id: ProfileId) -> Result<(), String> {
        let mode = self.profiles.get(&id).ok_or(NO_PROFILE)?.mode;
        if id != self.current {
            self.change(self.firewall, id, mode);
        }
        Ok(())
    }

    /// The copy has the same rules, temporary ones included, so changing over to it changes nothing
    /// that is in force.
    fn add_profile(&mut self, name: &str) -> Result<(), String> {
        if self.profiles.len() >= MAX_PROFILES {
            return Err(format!("There can be {MAX_PROFILES} profiles. Delete one first."));
        }
        let name = self.profile_name(name, None)?;
        let id = self.profiles.keys().next_back().map_or(1, |id| id + 1);
        let from = self.set();
        let copy = RuleSet { name, mode: from.mode, rules: from.rules.clone(), deadlines: from.deadlines.clone() };
        self.writes.extend(copy.rules.iter().map(|(k, r)| Write::Rule(id, k.clone(), *r)));
        self.profiles.insert(id, copy);
        self.save_profile(id);
        for a in &mut self.apps {
            if let Some(&(_, rule, lifetime)) = a.early.iter().find(|e| e.0 == self.current) {
                a.early.push((id, rule, lifetime));
            }
        }
        self.writes.push(Write::Setting("profile", id.to_string()));
        self.current = id;
        self.broadcast(&self.profiles_msg());
        Ok(())
    }

    fn rename_profile(&mut self, id: ProfileId, name: &str) -> Result<(), String> {
        let name = self.profile_name(name, Some(id))?;
        self.profiles.get_mut(&id).ok_or(NO_PROFILE)?.name = name;
        self.save_profile(id);
        self.broadcast(&self.profiles_msg());
        Ok(())
    }

    fn remove_profile(&mut self, id: ProfileId) -> Result<(), String> {
        if id == self.current {
            return Err("That profile is in use. Switch to another one first.".into());
        }
        self.profiles.remove(&id).ok_or(NO_PROFILE)?;
        self.apps.iter_mut().for_each(|a| a.early.retain(|e| e.0 != id));
        self.writes.push(Write::DeleteProfile(id));
        self.broadcast(&self.profiles_msg());
        Ok(())
    }

    // ---- Alerts, network and plan ----

    /// Writes down what a command did to the switch, the mode or the profile.
    fn note_switch(&mut self, before: (bool, Mode, ProfileId), now: Now) {
        let name = |m| match m {
            Mode::Monitor => "Don't ask",
            Mode::Ask => "Ask to connect",
            Mode::BlockAll => "Block all",
        };
        let mut said = vec![];
        if before.0 != self.firewall {
            said.push(format!("The firewall was turned {}.", on_off(self.firewall)));
        }
        if before.2 != self.current {
            let profile = self.profiles.get(&self.current).map_or("", |p| &p.name);
            said.push(format!("The profile {profile} was put to use."));
        }
        if before.1 != self.mode {
            said.push(format!("The mode went from {} to {}.", name(before.1), name(self.mode)));
        }
        if !said.is_empty() {
            self.alert(AlertKind::Switched, None, said.join(" "), now);
        }
    }

    fn alert(&mut self, kind: AlertKind, app: Option<AppId>, detail: String, now: Now) {
        // The user did it, so it is no news.
        let read = kind == AlertKind::Switched;
        let a = Alert { id: self.next_alert, at: now.s(), kind, app, detail, read };
        self.next_alert += 1;
        self.broadcast(&ToUi::NewAlert(a.clone()));
        if self.writes.len() < 10_000 {
            self.writes.push(Write::Alert(a));
        }
    }

    /// The same problem is reported once in ten minutes.
    fn problem(&mut self, text: String, now: Now) {
        if self.problems.insert(text.clone(), now.mono).is_none() {
            self.broadcast(&ToUi::Error(text.clone()));
            self.alert(AlertKind::ServiceProblem, None, text, now);
        }
    }

    fn network(&mut self, s: Snapshot, now: Now) {
        let geo = &self.geo;
        let c = self.watch.observe(&s, now.s(), |mac| geo.vendor(mac));
        self.writes.extend(c.writes);
        for (kind, detail) in c.alerts {
            self.alert(kind, None, detail, now);
        }
    }

    fn ask_plan_used(&mut self) {
        let _ = self.out.db.try_send(Db::PlanUsed(self.period));
    }

    fn plan_changed(&mut self, now: Now) {
        if self.plan.limit > 0 {
            let percent = (self.used as u128 * 100 / self.plan.limit as u128).min(255) as u8;
            let level = [100, 80].into_iter().find(|l| percent >= *l).unwrap_or(0);
            if level > self.plan_alerted {
                self.plan_alerted = level;
                let detail = if level == 100 { "Your data plan is used up.".into() } else { format!("{percent}% of your data plan is used.") };
                self.alert(AlertKind::PlanThreshold, None, detail, now);
            }
        }
        if self.used != self.plan_shown {
            self.plan_shown = self.used;
            self.broadcast(&self.plan_msg());
        }
    }

    fn plan_msg(&self) -> ToUi {
        ToUi::Plan { plan: self.plan, used: self.used }
    }

    // ---- Clients ----

    fn broadcast(&self, msg: &ToUi) {
        if self.clients.values().any(|c| c.ready) {
            let Some(f) = encode(msg) else { return };
            for c in self.clients.values().filter(|c| c.ready) {
                c.out.push_frame(matches!(msg, ToUi::Tick(_)), f.clone());
            }
        }
    }

    fn reply(&self, client: u64, msg: &ToUi) {
        if let Some(c) = self.clients.get(&client) {
            c.out.push(msg);
        }
    }

    fn command(&mut self, client: u64, msg: ToService, now: Now) {
        let Some(c) = self.clients.get_mut(&client) else { return };
        let out = c.out.clone();
        if let ToService::Hello { protocol } = msg {
            if protocol != PROTOCOL {
                out.push(&ToUi::Error("OrcaWire and its service are different versions. Quit OrcaWire from its icon in the notification area and open it again. If that doesn't help, install it again.".into()));
                return out.close();
            }
            c.ready = true;
            return self.welcome(&out);
        }
        if !c.ready {
            return out.close();
        }
        let before = (self.firewall, self.mode, self.current);
        self.obey(client, msg, out, now);
        self.note_switch(before, now);
    }

    fn obey(&mut self, client: u64, msg: ToService, out: Arc<Outbox>, now: Now) {
        let mut query = match msg {
            // The pipe deals with the other two.
            ToService::Hello { .. } | ToService::Open { .. } | ToService::Leaving => return,
            ToService::SetMode(_) if !self.firewall => return out.push(&ToUi::Error("The firewall is off. Turn it on to change the mode.".into())),
            ToService::SetMode(m) => return self.change(true, self.current, m),
            ToService::SetFirewall(on) => return self.set_firewall(on),
            ToService::SetRule { app, rule, lifetime } => {
                return match self.by_id.get(&app) {
                    Some(&i) => self.set_rule(i, rule, lifetime, now),
                    None => out.push(&ToUi::Error(NO_APP.into())),
                };
            }
            ToService::Answer { prompt, rule, lifetime } => {
                match self.prompts.values().find(|p| p.id == prompt).and_then(|p| self.by_id.get(&p.app.id)) {
                    Some(&i) if rule != Rule::Unset => self.set_rule(i, rule, lifetime, now),
                    _ => out.push(&ToUi::Error("That request changed before your answer arrived, so the answer was not used. Answer it again if it still shows.".into())),
                }
                return;
            }
            ToService::UseProfile(id) => return complain(&out, self.use_profile(id)),
            ToService::AddProfile { name } => return complain(&out, self.add_profile(&name)),
            ToService::RenameProfile { id, name } => return complain(&out, self.rename_profile(id, &name)),
            ToService::RemoveProfile(id) => return complain(&out, self.remove_profile(id)),
            ToService::AllowSeen => {
                let n = self.allow_seen();
                return out.push(&ToUi::SeenAllowed(n));
            }
            ToService::SetRecording(on) => {
                if on != self.recording {
                    // What was seen until now was still to be recorded.
                    self.tell_changes(now);
                    self.flush(now);
                    let before = self.watching();
                    self.recording = on;
                    self.writes.push(Write::Setting("recording", on_off(on)));
                    self.broadcast(&ToUi::RecordingChanged(on));
                    self.watch_again(before);
                }
                return;
            }
            ToService::SetTracking(on) => {
                if on != self.tracking {
                    self.tell_changes(now);
                    let before = self.watching();
                    self.tracking = on;
                    self.writes.push(Write::Setting("tracking", on_off(on)));
                    self.broadcast(&ToUi::TrackingChanged(on));
                    self.watch_again(before);
                }
                return;
            }
            ToService::Trace { request, app } => {
                let Some(&i) = self.by_id.get(&app) else { return out.push(&ToUi::Error(NO_APP.into())) };
                if self.out.traces.try_send(TraceJob { client, request, path: self.apps[i].row.path.clone() }).is_err() {
                    out.push(&ToUi::Error("OrcaWire is still looking into other apps. Try again in a moment.".into()));
                }
                return;
            }
            ToService::MarkAlertsRead => return self.writes.push(Write::AlertsRead),
            ToService::Devices { request, scan } => {
                if !scan || self.out.scans.try_send((client, request)).is_err() {
                    out.push(&ToUi::Devices { request, rows: self.watch.devices() });
                }
                return;
            }
            ToService::SetPlan(p) => {
                let plan = Plan { limit: p.limit, reset_day: p.reset_day.clamp(1, 28) };
                let day_changed = plan.reset_day != self.plan.reset_day;
                (self.plan, self.plan_alerted, self.plan_shown) = (plan, 0, u64::MAX);
                self.writes.push(Write::Setting("plan", format!("{} {}", plan.limit, plan.reset_day)));
                if day_changed {
                    self.period = period_start(now.s(), plan.reset_day, (self.env.utc_offset)());
                    self.flush(now);
                    self.ask_plan_used();
                }
                return self.plan_changed(now);
            }
            ToService::ClearHistory => {
                self.settle();
                self.seconds.clear();
                self.remotes.clear();
                self.remotes_other.clear();
                self.blocked.clear();
                self.cleared = self.ledger.last();
                self.ledger.clear();
                self.changes.clear();
                if self.out.db.try_send(Db::Clear(out.clone())).is_err() {
                    out.push(&ToUi::Error("The history database is busy. Try again.".into()));
                }
                return;
            }
            ToService::History { request, from, to, buckets, app } => Query::History { request, from, to, buckets: buckets.min(MAX_BUCKETS), app },
            ToService::Remotes { request, app, from, to } => Query::Remotes { request, app, from, to },
            ToService::Usage { request, by, from, to } => Query::Usage { request, by, from, to },
            ToService::Alerts { request, before } => Query::Alerts { request, before },
            ToService::Blocked { request } => {
                self.tell_blocked(now, true);
                Query::Blocked { request, unsaved: vec![] }
            }
            ToService::Changes { request, area, by, before } => {
                self.tell_changes(now);
                Query::Changes { request, viewer: (self.viewer)(), area, by, before, unsaved: vec![] }
            }
            ToService::Changers { request } => {
                self.tell_changes(now);
                Query::Changers { request, viewer: (self.viewer)() }
            }
            ToService::Undo { change, how } => {
                self.tell_changes(now);
                let viewer = (self.viewer)();
                // Nobody waits for more than a few at a time, and whoever does can press again.
                let taken = match self.changes.get(&change) {
                    Some(r) if r.shown_to(viewer.as_deref()) => self.out.undo.try_send(UndoJob { client, row: r.clone(), how }).is_ok(),
                    _ => self.out.db.try_send(Db::Undo { client, out: out.clone(), change, how, viewer }).is_ok(),
                };
                if !taken {
                    out.push(&not_undone(change, how, BUSY));
                }
                return;
            }
        };
        // Answers include the last seconds, but a client cannot force more than one write a second.
        if now.mono >= self.flushed + TICK {
            self.flush(now);
        }
        self.settle();
        if let Query::Blocked { unsaved, .. } = &mut query {
            unsaved.extend(self.blocked.values().cloned());
            unsaved.sort_by_key(|r| std::cmp::Reverse(r.at));
        }
        if let Query::Changes { unsaved, .. } = &mut query {
            unsaved.extend(self.changes.values().cloned());
        }
        if self.out.db.try_send(Db::Query(out.clone(), query, now.s())).is_err() {
            out.push(&ToUi::Error("The history database is busy. Try again.".into()));
        }
    }

    fn welcome(&self, out: &Outbox) {
        let mut infos: Vec<AppInfo> = (0..self.apps.len()).map(|i| self.info(i)).collect();
        let rest = infos.split_off(infos.len().min(APPS_PER_WELCOME));
        out.push(&ToUi::Welcome { protocol: PROTOCOL, firewall: self.firewall, mode: self.mode, recording: self.recording, tracking: self.tracking, apps: infos });
        for a in rest {
            out.push(&ToUi::App(a));
        }
        out.push(&self.profiles_msg());
        out.push(&self.plan_msg());
        for p in self.prompts.values().filter(|p| self.visible(p.app.id)) {
            out.push(&ToUi::Prompt(p.clone()));
        }
    }

    // ---- Changes to the PC ----

    fn watching(&self) -> bool {
        self.recording && self.tracking
    }

    /// After either switch: starts or ends watching if that makes a difference.
    fn watch_again(&mut self, before: bool) {
        if self.watching() == before {
            return;
        }
        // The worker takes its orders twice a second, and there is room for more than anyone can click.
        let _ = self.out.changes.try_send(if before { Order::Rest } else { Order::Watch(HashMap::new()) });
        // What changes from now on is not to be found out when it is on again.
        self.writes.push(Write::ForgetKnown);
    }

    fn tell_changes(&mut self, now: Now) {
        let rows = self.ledger.take(now.s());
        if rows.is_empty() {
            return;
        }
        if self.clients.values().any(|c| c.ready) {
            let viewer = (self.viewer)();
            let mine: Vec<Change> = rows.iter().filter(|r| r.shown_to(viewer.as_deref())).map(|r| r.change.clone()).collect();
            if !mine.is_empty() {
                self.broadcast(&ToUi::Changed(mine));
            }
        }
        self.changes.extend(rows.into_iter().map(|r| (r.change.id, r)));
    }

    fn undone(&mut self, client: u64, mut row: ChangeRow, how: How, result: Result<Undone, String>) {
        let id = row.change.id;
        if result.is_ok() && id > self.cleared {
            let undone = matches!(how, How::Undo | How::Done(true));
            // It may have grown meanwhile.
            row = self.ledger.mark(id, undone).or_else(|| self.changes.get(&id).cloned()).unwrap_or(row);
            row.change.undone = undone;
            self.broadcast(&ToUi::Changed(vec![row.change.clone()]));
            self.changes.insert(id, row);
        }
        self.reply(client, &match result {
            Ok(u) => ToUi::Undone { change: id, how, result: Ok(u.note), back: u.back },
            Err(e) => not_undone(id, how, &e),
        });
    }

    // ---- Database ----

    fn flush(&mut self, now: Now) {
        self.flushed = now.mono;
        for id in std::mem::take(&mut self.prompts_unsaved) {
            if let Some(p) = self.prompts.get(&id) {
                self.writes.push(Write::Prompt(p.clone()));
            }
        }
        let plan = (self.period, self.used, self.plan_alerted);
        if plan != self.plan_saved {
            self.plan_saved = plan;
            self.writes.push(Write::Setting("plan_used", format!("{} {} {}", plan.0, plan.1, plan.2)));
        }
        self.writes.extend(std::mem::take(&mut self.changes).into_values().map(Write::Change));
        if self.seconds.is_empty() && self.remotes.is_empty() && self.remotes_other.is_empty() && self.blocked.is_empty() {
            return;
        }
        let batch = Batch {
            seconds: self.seconds.clone(),
            remotes: (self.remotes.iter())
                .map(|(&(hour, app, addr, port), (host, country, bytes))| RemoteUse {
                    hour,
                    app,
                    remote: Remote { addr, port, host: host.as_deref().map(Into::into), country: *country },
                    bytes: *bytes,
                })
                .chain(self.remotes_other.iter().map(|(&(hour, app, country), bytes)| RemoteUse {
                    hour,
                    app,
                    remote: Remote { addr: Ipv4Addr::UNSPECIFIED.into(), port: 0, host: None, country },
                    bytes: *bytes,
                }))
                .collect(),
            blocked: self.blocked.values().cloned().collect(),
        };
        // If the disk is behind, the same (bounded) totals keep growing and go out next time.
        if self.out.db.try_send(Db::Batch(batch, now.s())).is_ok() {
            self.seconds.clear();
            self.remotes.clear();
            self.remotes_other.clear();
            self.blocked.clear();
        }
    }
}

const NO_APP: &str = "OrcaWire no longer has a record of that app.";
const NO_PROFILE: &str = "That profile no longer exists.";

fn complain(out: &Outbox, result: Result<(), String>) {
    if let Err(why) = result {
        out.push(&ToUi::Error(why));
    }
}

fn on_off(on: bool) -> String {
    if on { "on" } else { "off" }.into()
}

/// `python3.12.exe` counts as python and `rundll32.exe` as rundll.
fn runs_others(path: &str) -> bool {
    let name = file_stem(path).to_lowercase();
    RUNS_OTHERS.contains(&name.trim_end_matches(|c: char| c.is_ascii_digit() || matches!(c, '.' | '-')))
}

impl App {
    fn new(row: AppRow) -> Self {
        Self {
            row,
            key: None,
            early: vec![],
            waiting: None,
            checking: false,
            failures: 0,
            seen_since_check: true,
            tick: Bytes::default(),
            blocked_alert: 0,
        }
    }
}

fn add(a: &mut Bytes, b: Bytes) {
    a.down = a.down.saturating_add(b.down);
    a.up = a.up.saturating_add(b.up);
}

fn file_stem(path: &str) -> String {
    let file = path.rsplit('\\').next().unwrap_or(path);
    match file.rsplit_once('.') {
        Some((stem, ext)) if ext.eq_ignore_ascii_case("exe") && !stem.is_empty() => stem.into(),
        _ => file.into(),
    }
}

fn unverified(path: &str) -> Identity {
    Identity { name: file_stem(path), ..Identity::default() }
}

/// Start of the plan period that contains `now`, as unix seconds. `offset` is local time minus UTC.
pub fn period_start(now: i64, reset_day: u8, offset: i64) -> i64 {
    let days = (now + offset).div_euclid(86_400);
    // Day of month, from Howard Hinnant's public-domain civil calendar algorithm.
    let day_of_month = |days: i64| {
        let doe = (days + 719_468).rem_euclid(146_097);
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        doy - (153 * ((5 * doy + 2) / 153) + 2) / 5 + 1
    };
    let reset = reset_day.clamp(1, 28) as i64;
    let mut d = days;
    while day_of_month(d) != reset {
        d -= 1;
    }
    d * 86_400 - offset
}

// ---- Threads ----

/// Ends the process if its thread panics: a half-dead firewall service must not keep filters up.
struct AbortOnPanic;
impl Drop for AbortOnPanic {
    fn drop(&mut self) {
        if std::thread::panicking() {
            std::process::abort();
        }
    }
}

fn thread(name: &str, f: impl FnOnce() + Send + 'static) -> JoinHandle<()> {
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            let _guard = AbortOnPanic;
            f()
        })
        .expect("start a thread")
}

pub struct Config {
    pub db: PathBuf,
    /// Ignore the saved mode once, after an install.
    pub start_in_monitor: bool,
    pub env: Env,
    /// Called from the watchdog when the loop or the firewall hangs. `std::process::abort` in the
    /// service, which makes Windows remove the dynamic filters.
    pub on_stall: fn(),
}

/// Starts every thread. Stop it with `Sink::stop`, then join the handle, which returns after the
/// last flush and after the filters are gone.
pub fn start(cfg: Config, sink: Sink, rx: Receiver<Input>, parts: Parts) -> JoinHandle<()> {
    let Parts { capture, firewall, identify, geo, probe, changes, viewer, undo } = parts;
    let slot = Arc::new(PolicySlot::default());
    let (db_tx, db_rx) = mpsc::sync_channel(256);
    let (check_tx, check_rx) = mpsc::sync_channel(1_024);
    let (scan_tx, scan_rx) = mpsc::sync_channel(4);
    let (trace_tx, trace_rx) = mpsc::sync_channel(8);
    let (order_tx, order_rx) = mpsc::sync_channel(64);
    let (undo_tx, undo_rx) = mpsc::sync_channel(8);
    let beat = Arc::new(AtomicU64::new(0));

    thread("engine", move || {
        let clock = Instant::now();
        let now = move || Now {
            unix_ms: SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64),
            mono: clock.elapsed(),
        };
        let (store, mut loaded) = Store::open_or_recover(&cfg.db, now().s());
        if cfg.start_in_monitor {
            loaded.firewall = true;
            loaded.profiles.iter_mut().filter(|p| p.profile.id == loaded.current).for_each(|p| p.mode = Mode::Monitor);
        }
        let db = { let (s, u) = (sink.clone(), undo_tx.clone()); thread("database", move || database(store, db_rx, u, s)) };
        let fw = { let (s, slot) = (sink.clone(), slot.clone()); thread("firewall", move || run_firewall(firewall, &slot, s)) };
        let check_rx = Arc::new(Mutex::new(check_rx));
        for _ in 0..2 {
            let (s, rx, id) = (sink.clone(), check_rx.clone(), identify.clone());
            thread("identify", move || run_checks(&*id, &rx, s));
        }
        { let (s, id) = (sink.clone(), identify.clone()); thread("trace", move || run_traces(&*id, trace_rx, s)); }
        let cap = { let s = sink.clone(); thread("capture", move || run_capture(capture, s)) };
        { let s = sink.clone(); thread("network", move || run_probe(probe, scan_rx, s)); }
        let pc = { let s = sink.clone(); thread("changes", move || run_changes(changes, order_rx, s)) };
        { let s = sink.clone(); thread("undo", move || run_undo(undo, undo_rx, s)); }
        watchdog(Arc::downgrade(&beat), TICK, STALL_LIMIT, cfg.on_stall);

        let out = Out { db: db_tx, checks: check_tx, scans: scan_tx, traces: trace_tx, firewall: slot, changes: order_tx, undo: undo_tx };
        let mut e = Engine::new(loaded, cfg.env, out, geo, viewer, now());
        if cfg.start_in_monitor {
            e.keep();
        }
        let mut next_tick = clock.elapsed() + TICK;
        while !sink.stopping() {
            beat.fetch_add(1, Ordering::Relaxed);
            match rx.recv_timeout(next_tick.saturating_sub(clock.elapsed())) {
                Ok(Input::Stop) | Err(RecvTimeoutError::Disconnected) => break,
                Ok(i) => e.handle(i, now()),
                Err(RecvTimeoutError::Timeout) => {}
            }
            // Checked after inputs too, so a flood of them cannot starve the clock.
            let t = now();
            if t.mono >= next_tick {
                e.tick(t);
                // After a pause (or sleep) continue from now instead of catching up.
                next_tick = (next_tick + TICK).max(t.mono);
                if e.firewall_stuck() {
                    (cfg.on_stall)();
                }
            }
        }
        sink.stop.store(true, Ordering::Release);
        // Filters go first: whatever the disk does, the PC is online again.
        {
            e.out.firewall.next.lock().unwrap().1 = true;
            e.out.firewall.wake.notify_one();
        }
        for c in e.clients.values() {
            c.out.close();
        }
        e.tell_changes(now());
        e.flush(now());
        e.settle();
        let _ = e.out.db.try_send(Db::Stop);
        // Producers blocked on a full queue get an error and finish.
        drop(rx);
        drop(e);
        let until = Instant::now() + Duration::from_secs(8);
        for h in [fw, db, cap, pc] {
            while !h.is_finished() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    })
}

/// Calls `on_stall` when `beat` stays the same for `limit` periods in a row. Periods are counted by
/// this thread, so the time a sleeping PC spends does not count.
fn watchdog(beat: std::sync::Weak<AtomicU64>, period: Duration, limit: u32, on_stall: fn()) -> JoinHandle<()> {
    thread("watchdog", move || {
        let (mut last, mut still) = (u64::MAX, 0);
        while let Some(b) = beat.upgrade() {
            let n = b.load(Ordering::Relaxed);
            drop(b);
            still = if n == last { still + 1 } else { 0 };
            last = n;
            if still >= limit {
                return on_stall();
            }
            std::thread::sleep(period);
        }
    })
}

fn run_firewall(mut fw: Box<dyn Firewall>, slot: &PolicySlot, sink: Sink) {
    // What is in force, and its number.
    let mut held: Option<(u64, Policy)> = None;
    loop {
        let next = {
            let (mut g, _) = slot.wake.wait_timeout_while(slot.next.lock().unwrap(), CHECK_FILTERS, |n| n.0.is_none() && !n.1).unwrap();
            if g.1 {
                break;
            }
            g.0.take()
        };
        // Uninstalling a Weir that came back removes our filters with its own.
        let mending = next.is_none();
        let (seq, policy) = match next.or_else(|| held.take()) {
            Some(p) if mending && fw.intact() => {
                held = Some(p);
                continue;
            }
            Some(p) => p,
            None => continue,
        };
        let result = fw.apply(&policy);
        if result.is_err() {
            fw.reset();
        } else {
            held = Some((seq, policy));
            if mending {
                continue;
            }
        }
        if !sink.send(Input::Applied { seq, result }) {
            break;
        }
    }
    fw.reset();
}

fn run_capture(mut c: Box<dyn Capture>, sink: Sink) {
    while !sink.stopping() {
        let wait = match c.drain() {
            Ok(flows) => {
                if !flows.is_empty() && !sink.send(Input::Traffic(flows)) {
                    return;
                }
                1
            }
            Err(e) => {
                sink.send(Input::Problem(format!("Traffic is not being counted. OrcaWire keeps trying. If this goes on, restart your PC. ({e})")));
                5
            }
        };
        for _ in 0..wait * 4 {
            if !sink.stopping() {
                std::thread::sleep(TICK / 4);
            }
        }
    }
}

fn run_probe(mut p: Box<dyn Probe>, scans: Receiver<(u64, u32)>, sink: Sink) {
    let mut scan = None;
    while sink.send(Input::Network(p.snapshot(scan.is_some()))) {
        if let Some((client, request)) = scan {
            sink.send(Input::Scanned { client, request });
        }
        scan = match scans.recv_timeout(Duration::from_secs(15)) {
            Ok(s) => Some(s),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => return,
        };
    }
}

fn run_changes(mut pc: Box<dyn Changes>, orders: Receiver<Order>, sink: Sink) {
    let mut on = false;
    loop {
        let order = if on { orders.recv_timeout(LOOK) } else { orders.recv().map_err(|_| RecvTimeoutError::Disconnected) };
        // Something unexpected, such as a damaged file, must cost this, not the service.
        let done = catch_unwind(AssertUnwindSafe(|| match order {
            Ok(Order::Watch(known)) => {
                pc.start(known);
                Some(true)
            }
            Ok(Order::Rest) | Err(RecvTimeoutError::Disconnected) => {
                pc.stop();
                order.is_ok().then_some(false)
            }
            Err(RecvTimeoutError::Timeout) => {
                let l = pc.look();
                let news = !l.seen.is_empty() || !l.known.is_empty();
                (!news || sink.send(Input::Changes(l))).then_some(true)
            }
        }));
        on = match done {
            Ok(Some(on)) => on,
            Ok(None) => return,
            Err(_) => {
                let _ = catch_unwind(AssertUnwindSafe(|| pc.stop()));
                sink.send(Input::Problem("OrcaWire stopped watching for changes to your PC because of an error. To start again, turn Track changes off and on.".into()));
                false
            }
        };
    }
}

fn run_checks(id: &dyn Identify, rx: &Mutex<Receiver<Check>>, sink: Sink) {
    loop {
        let next = rx.lock().unwrap().recv();
        let Ok(job) = next else { return };
        // A malformed file must cost one answer, not the service.
        let done = match job {
            Check::File { path, known } => {
                let result = catch_unwind(AssertUnwindSafe(|| check_file(id, &path, known))).unwrap_or(Checked::Unreadable);
                Input::Checked { path, result }
            }
            Check::StartedBy { path, prompt } => {
                Input::StartedBy { prompt, name: catch_unwind(AssertUnwindSafe(|| id.started_by(&path))).unwrap_or(None) }
            }
        };
        if !sink.send(done) {
            return;
        }
    }
}

/// On a thread of its own: looking into a program can take seconds, and file checks must not wait.
fn run_traces(id: &dyn Identify, rx: Receiver<TraceJob>, sink: Sink) {
    for TraceJob { client, request, path } in rx {
        let trace = catch_unwind(AssertUnwindSafe(|| id.trace(&path))).ok();
        if !sink.send(Input::Traced { client, request, trace }) {
            return;
        }
    }
}

const BUSY: &str = "OrcaWire is still busy with another one. Try again.";

fn not_undone(change: i64, how: How, why: &str) -> ToUi {
    ToUi::Undone { change, how, result: Err(why.into()), back: false }
}

fn run_undo(mut undo: Box<dyn Undoer>, rx: Receiver<UndoJob>, sink: Sink) {
    for UndoJob { client, row, how } in rx {
        let result = catch_unwind(AssertUnwindSafe(|| undo.run(&row, how))).unwrap_or_else(|_| Err("OrcaWire couldn't do it because of an error.".into()));
        if !sink.send(Input::Undone { client, row, how, result }) {
            return;
        }
    }
}

fn check_file(id: &dyn Identify, path: &str, known: Option<Stamp>) -> Checked {
    // "System" and the like are not files.
    if !path.contains('\\') {
        return if known.is_some() { Checked::Same } else { Checked::Missing };
    }
    let stamp = || match std::fs::metadata(path) {
        Ok(m) => {
            let mtime = m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_millis() as i64);
            Ok(Stamp { size: m.len(), mtime })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Checked::Missing),
        Err(_) => Err(Checked::Unreadable),
    };
    let before = match stamp() {
        Ok(s) if known == Some(s) => return Checked::Same,
        Ok(s) => s,
        Err(c) => return c,
    };
    match id.identify(path) {
        // Replaced while it was being read: the answer may describe neither file.
        Ok(i) if stamp().is_ok_and(|s| s == before) => Checked::File(before, i),
        _ => Checked::Unreadable,
    }
}

fn database(mut store: Store, rx: Receiver<Db>, undo: SyncSender<UndoJob>, sink: Sink) {
    let mut unsaved: Vec<Write> = vec![];
    let report = |e: rusqlite::Error| {
        // Never wait for the engine here: it may be waiting for this thread to finish.
        let _ = sink.tx.try_send(Input::Problem(format!("OrcaWire could not save its data. Check that the system drive isn't full. ({e})")));
    };
    while let Ok(msg) = rx.recv() {
        let stop = matches!(msg, Db::Stop);
        match msg {
            Db::Write(w) => unsaved.extend(w),
            Db::Batch(b, now) => {
                if let Err(e) = store.flush(&b, now).and_then(|()| store.tidy(now)) {
                    report(e);
                }
            }
            Db::Query(out, q, now) => out.push(&answer(&store, q, now)),
            Db::PlanUsed(from) => {
                if let Ok(used) = store.history.total_since(from) {
                    let _ = sink.tx.try_send(Input::PlanUsed { from, used });
                }
            }
            Db::Undo { client, out, change, how, viewer } => match store.change(change) {
                Ok(Some(row)) if row.shown_to(viewer.as_deref()) => {
                    if undo.try_send(UndoJob { client, row, how }).is_err() {
                        out.push(&not_undone(change, how, BUSY));
                    }
                }
                Ok(_) => out.push(&not_undone(change, how, "This change isn't in the list any more.")),
                Err(e) => out.push(&ToUi::Error(format!("History could not be read. Try again. ({e})"))),
            },
            Db::Clear(out) => {
                out.push(&match store.clear() {
                    Ok(()) => ToUi::HistoryCleared,
                    Err(e) => ToUi::Error(format!("History could not be cleared. Try again. ({e})")),
                });
            }
            Db::Stop => {}
        }
        if !unsaved.is_empty() {
            match store.apply(&unsaved) {
                Ok(()) => unsaved.clear(),
                Err(e) => {
                    report(e);
                    if unsaved.len() > 10_000 {
                        unsaved.retain(|w| matches!(w, Write::Rule(..) | Write::DeleteRule(..) | Write::Setting(..) | Write::Profile(..) | Write::DeleteProfile(_)));
                    }
                }
            }
        }
        if stop {
            return;
        }
    }
}

fn answer(store: &Store, q: Query, now: i64) -> ToUi {
    let r = match q {
        Query::History { request, from, to, buckets, app } => {
            store.history.range(now, from, to, buckets as usize, app).map(|buckets| ToUi::History { request, buckets })
        }
        Query::Remotes { request, app, from, to } => store.remotes(app, from, to).map(|rows| ToUi::Remotes { request, rows }),
        Query::Usage { request, by, from, to } => store.usage(by, now, from, to).map(|rows| ToUi::Usage { request, rows }),
        Query::Alerts { request, before } => store.alerts(before).map(|rows| ToUi::Alerts { request, rows }),
        Query::Blocked { request, unsaved: mut rows } => store.blocked().map(|saved| {
            rows.extend(saved);
            rows.truncate(PAGE as usize);
            ToUi::Blocked { request, rows }
        }),
        Query::Changes { request, viewer, area, by, before, unsaved } => store.changes(viewer.as_deref(), area, by.as_deref(), before).map(|mut rows| {
            let wanted = |r: &ChangeRow| {
                let c = &r.change;
                r.shown_to(viewer.as_deref()) && before.is_none_or(|id| c.id < id)
                    && area.is_none_or(|a| c.area == a || (a == Area::Registry && c.area == Area::Startup && c.place.starts_with("HK")))
                    && by.as_ref().is_none_or(|by| matches!(&c.actor, Actor::Program { path, .. } if path == by.as_str()))
            };
            for r in unsaved.into_iter().filter(wanted) {
                match rows.binary_search_by(|c| r.change.id.cmp(&c.id)) {
                    Ok(i) => rows[i] = r.change,
                    Err(i) => rows.insert(i, r.change),
                }
            }
            rows.truncate(PAGE as usize);
            ToUi::Changes { request, rows }
        }),
        Query::Changers { request, viewer } => store.changers(viewer.as_deref()).map(|rows| ToUi::Changers { request, rows }),
    };
    r.unwrap_or_else(|e| ToUi::Error(format!("History could not be read. Try again. ({e})")))
}

/// Lowercase SHA-256 of a file, for `Identity::sha256`.
pub fn sha256_file(path: &std::path::Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = <sha2::Sha256 as sha2::Digest>::new();
    std::io::copy(&mut f, &mut h)?;
    Ok(sha2::Digest::finalize(h).iter().map(|b| format!("{b:02x}")).collect())
}

/// Product name from a file's version resource, or "", for `Identity::product`. Rules are stored
/// under it, so it must keep reading files the way it always did.
pub fn product_name(path: &str) -> String {
    use windows::core::HSTRING;
    use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW};
    let file = HSTRING::from(path);
    // SAFETY: the buffer has the size that is passed with it.
    let info = unsafe {
        let size = GetFileVersionInfoSizeW(&file, None);
        let mut info = vec![0u32; (size as usize).div_ceil(4)];
        if size == 0 || GetFileVersionInfoW(&file, None, size, info.as_mut_ptr().cast()).is_err() {
            return String::new();
        }
        info
    };
    product_in(&info).unwrap_or_default()
}

/// The lengths inside `info` come from the file, whose maker may have made them up.
fn product_in(info: &[u32]) -> Option<String> {
    use windows::core::{w, HSTRING, PCWSTR};
    use windows::Win32::Storage::FileSystem::VerQueryValueW;
    // SAFETY: a view of the whole block in halves of its words.
    let all = unsafe { std::slice::from_raw_parts(info.as_ptr().cast::<u16>(), info.len() * 2) };
    // `unit` is 2 where Windows counts bytes and 1 where it counts characters.
    let query = |what: PCWSTR, unit: usize| -> Option<&[u16]> {
        let (mut p, mut n) = (std::ptr::null_mut(), 0u32);
        // SAFETY: `info` is a version resource. The answer is used only as far as it lies inside.
        let ok = unsafe { VerQueryValueW(info.as_ptr().cast(), what, &mut p, &mut n) }.as_bool();
        let start = (p as usize).checked_sub(info.as_ptr() as usize)? / 2;
        let rest = all.get(start..).filter(|_| ok)?;
        Some(&rest[..rest.len().min(n as usize / unit)])
    };
    // Pairs of language and code page; the first one is the file's own.
    let &[lang, page, ..] = query(w!("\\VarFileInfo\\Translation"), 2)? else { return None };
    let what = HSTRING::from(format!("\\StringFileInfo\\{lang:04x}{page:04x}\\ProductName"));
    let text = query(PCWSTR(what.as_ptr()), 1)?;
    let end = text.iter().position(|c| *c == 0).unwrap_or(text.len());
    Some(String::from_utf16_lossy(&text[..end]).trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::TempDir;

    const T0: i64 = 1_700_006_400;

    struct NoGeo;
    impl Geo for NoGeo {
        fn country(&self, _: IpAddr) -> Option<[u8; 2]> {
            Some(*b"US")
        }
    }

    /// The engine with its outputs held by the test instead of threads.
    struct Rig {
        e: Engine,
        db: Receiver<Db>,
        checks: Receiver<Check>,
        traces: Receiver<TraceJob>,
        orders: Receiver<Order>,
        undos: Receiver<UndoJob>,
        ui: Arc<Outbox>,
        /// What was written, for `saved`.
        disk: Store,
        t: u64,
        clock_shift: i64,
    }

    impl Rig {
        fn new(l: Loaded) -> Self {
            let ((db, dbr), (checks, cr), (scans, _), (traces, tr)) = (mpsc::sync_channel(256), mpsc::sync_channel(64), mpsc::sync_channel(1), mpsc::sync_channel(2));
            let ((changes, orders), (undo, undos)) = (mpsc::sync_channel(8), mpsc::sync_channel(1));
            let out = Out { db, checks, scans, traces, firewall: Arc::default(), changes, undo };
            let env = Env { boot: 5, utc_offset: || 0 };
            let e = Engine::new(l, env, out, Box::new(NoGeo), Box::new(|| Some("anna".into())), Now { unix_ms: T0 * 1_000, mono: Duration::ZERO });
            let mut r = Self { e, db: dbr, checks: cr, traces: tr, orders, undos, ui: Outbox::new(1), disk: Store::open(std::path::Path::new(":memory:")).unwrap(), t: 0, clock_shift: 0 };
            r.input(Input::Connected(r.ui.clone()));
            r.say(ToService::Hello { protocol: PROTOCOL });
            r
        }
        fn now(&self) -> Now {
            Now { unix_ms: (T0 + self.t as i64 + self.clock_shift) * 1_000, mono: Duration::from_secs(self.t) }
        }
        fn input(&mut self, i: Input) {
            self.e.handle(i, self.now());
        }
        fn say(&mut self, msg: ToService) {
            self.input(Input::Command { client: 1, msg });
        }
        fn pass(&mut self, secs: u64) {
            for _ in 0..secs {
                self.t += 1;
                self.e.tick(self.now());
            }
        }
        fn heard(&self) -> Vec<ToUi> {
            self.ui.drain()
        }
        fn drop_(&mut self, path: &str) {
            self.input(Input::Dropped(Dropped { path: path.into(), remote: "1.1.1.1:443".parse().unwrap(), host: None, inbound: false }));
        }
        fn is(&mut self, path: &str, signer: Option<&str>, hash: &str) {
            let id = Identity { name: "Tool".into(), product: "Suite".into(), signer: signer.map(Into::into), sha256: Some(hash.into()) };
            self.input(Input::Checked { path: path.into(), result: Checked::File(Stamp { size: 1, mtime: hash.len() as i64 }, id) });
        }
        fn policy(&self) -> Policy {
            self.e.policy.clone().unwrap()
        }
        fn rule(&self, path: &str) -> Rule {
            self.e.rule_of(self.e.by_path[&path.to_lowercase()])
        }
        fn id(&self, path: &str) -> AppId {
            self.e.apps[self.e.by_path[&path.to_lowercase()]].row.id
        }
        fn set(&mut self, path: &str, rule: Rule, lifetime: Lifetime) {
            let app = self.id(path);
            self.say(ToService::SetRule { app, rule, lifetime });
        }
        fn ask_mode(&mut self) {
            self.say(ToService::SetMode(Mode::Ask));
        }
    }

    fn prompts(m: &[ToUi]) -> Vec<Prompt> {
        m.iter().filter_map(|m| if let ToUi::Prompt(p) = m { Some(p.clone()) } else { None }).collect()
    }
    fn alerts(m: &[ToUi]) -> Vec<(AlertKind, String)> {
        m.iter().filter_map(|m| if let ToUi::NewAlert(a) = m { Some((a.kind, a.detail.clone())) } else { None }).collect()
    }

    const A: &str = r"C:\Tool\app-1.0.0\tool.exe";
    const A2: &str = r"C:\Tool\app-1.1.0\tool.exe";

    #[test]
    fn every_change_of_the_switch_and_the_mode_is_written_down_and_is_no_news() {
        let mut r = Rig::new(Loaded::default());
        r.heard();
        let mut last = |m| {
            r.say(m);
            r.heard().into_iter().filter_map(|m| if let ToUi::NewAlert(a) = m { Some((a.kind, a.detail, a.read)) } else { None }).collect::<Vec<_>>()
        };
        let is = |text: &str| vec![(AlertKind::Switched, text.to_string(), true)];
        assert_eq!(last(ToService::SetMode(Mode::Ask)), is("The mode went from Don't ask to Ask to connect."));
        assert_eq!(last(ToService::SetMode(Mode::Ask)), []);
        assert_eq!(last(ToService::SetFirewall(false)), is("The firewall was turned off."));
        assert_eq!(last(ToService::SetFirewall(true)), is("The firewall was turned on."));
        assert_eq!(last(ToService::MarkAlertsRead), []);
        r.input(Input::Tamper("x".into()));
        let news = alerts(&r.heard());
        assert_eq!(news, [(AlertKind::Tampering, "x".into())]);
    }

    #[test]
    fn a_fresh_start_monitors_and_blocks_nothing() {
        let mut r = Rig::new(Loaded::default());
        assert_eq!(r.policy(), Policy { mode: Mode::Monitor, allow: vec![], block: vec![], block_for_now: vec![] });
        r.drop_(A);
        r.is(A, Some("Acme"), "1");
        assert!(prompts(&r.heard()).is_empty());
        assert!(r.e.blocked.is_empty());
    }

    #[test]
    fn a_chosen_mode_stays_without_a_confirmation() {
        for m in [Mode::Ask, Mode::BlockAll, Mode::Monitor] {
            let mut r = Rig::new(Loaded::default());
            r.heard();
            r.say(ToService::SetMode(m));
            assert_eq!(r.heard()[0], ToUi::ModeChanged(m));
            assert_eq!((r.policy().mode, r.saved().profiles[0].mode), (m, m), "in force and saved at once");
            (0..2).for_each(|_| r.pass(100));
            assert_eq!(r.state(), (true, m));
            assert!(!r.heard().iter().any(|h| matches!(h, ToUi::ModeChanged(_))));
            assert_eq!(r.restart().state(), (true, m));
        }
    }

    #[test]
    fn drops_become_one_prompt_that_waits_for_identity_and_an_answer() {
        let mut r = Rig::new(Loaded::default());
        r.ask_mode();
        for _ in 0..50 {
            r.drop_(A);
        }
        assert!(prompts(&r.heard()).is_empty());
        r.is(A, Some("Acme"), "1");
        let p = prompts(&r.heard());
        assert_eq!((p.len(), p[0].attempts, p[0].app.publisher.as_deref()), (1, 50, Some("Acme")));
        for _ in 0..50 {
            r.drop_(&A.to_uppercase());
        }
        assert!(prompts(&r.heard()).is_empty());
        r.pass(1);
        assert_eq!(prompts(&r.heard())[0], Prompt { attempts: 100, ..p[0].clone() });
        r.pass(500);
        // A client that connects later still gets it.
        r.say(ToService::Hello { protocol: PROTOCOL });
        assert_eq!(prompts(&r.heard()).last().unwrap().id, p[0].id);
        r.set(A, Rule::Allow, Lifetime::Always);
        assert!(r.heard().contains(&ToUi::PromptClosed(p[0].id)));
        assert_eq!(r.policy().allow, [A]);
        let row = r.e.blocked.values().next();
        assert!(row.is_none() || row.unwrap().reason == BlockReason::AwaitingAnswer);
    }

    #[test]
    fn an_answer_counts_only_for_the_file_the_user_saw() {
        let mut r = Rig::new(Loaded::default());
        r.ask_mode();
        r.drop_(A);
        r.is(A, Some("Acme"), "1");
        let seen = prompts(&r.heard())[0].id;
        r.is(A, Some("Mallory"), "2");
        r.pass(1);
        let h = r.heard();
        assert!(h.contains(&ToUi::PromptClosed(seen)));
        let fresh = prompts(&h)[0].clone();
        assert_eq!((fresh.id != seen, fresh.app.publisher.as_deref()), (true, Some("Mallory")));
        r.say(ToService::Answer { prompt: seen, rule: Rule::Allow, lifetime: Lifetime::Always });
        assert!(r.policy().allow.is_empty());
        assert!(matches!(r.heard()[..], [ToUi::Error(_)]));
        r.say(ToService::Answer { prompt: fresh.id, rule: Rule::Allow, lifetime: Lifetime::Minutes(60) });
        assert_eq!(r.policy().allow, [A]);
        let h = r.heard();
        assert!(h.contains(&ToUi::PromptClosed(fresh.id)));
        assert!(h.iter().any(|m| matches!(m, ToUi::App(a) if a.checked && a.until == Some(r.now().s() + 3_600))), "{h:?}");
    }

    #[test]
    fn a_stuck_file_check_does_not_hide_the_prompt() {
        let mut r = Rig::new(Loaded::default());
        r.ask_mode();
        r.drop_(A);
        r.heard();
        r.pass(6);
        let p = prompts(&r.heard());
        assert_eq!((p.len(), p[0].app.name.as_str()), (1, "tool"));
        // Answered before the check ends: it counts now, and is kept once the file is known.
        r.set(A, Rule::Allow, Lifetime::Always);
        assert_eq!(r.policy().allow, [A]);
        assert!(r.e.set().rules.is_empty());
        r.is(A, None, "1");
        assert_eq!((r.e.set().rules.len(), r.rule(A)), (1, Rule::Allow));
    }

    #[test]
    fn a_versioned_update_keeps_its_rule_and_logs_it() {
        let mut r = Rig::new(Loaded::default());
        r.ask_mode();
        r.drop_(A);
        r.is(A, Some("Acme"), "1");
        r.set(A, Rule::Allow, Lifetime::Always);
        r.heard();
        r.drop_(A2);
        r.is(A2, Some("Acme"), "2");
        let h = r.heard();
        assert!(prompts(&h).is_empty());
        assert!(matches!(&alerts(&h)[..], [(AlertKind::AppChanged, d)] if d.contains("It is still allowed")), "{h:?}");
        assert_eq!(r.policy().allow, [A, A2]);
        // Another signer in the next folder gets nothing.
        let other = r"C:\Tool\app-1.2.0\tool.exe";
        r.drop_(other);
        r.is(other, Some("Mallory"), "3");
        assert_eq!(prompts(&r.heard()).len(), 1);
        assert_eq!(r.rule(other), Rule::Unset);
    }

    #[test]
    fn a_changed_or_missing_signer_asks_again() {
        for signer in [Some("Mallory"), None] {
            let mut r = Rig::new(Loaded::default());
            r.ask_mode();
            r.drop_(A);
            r.is(A, Some("Acme"), "1");
            r.set(A, Rule::Allow, Lifetime::Always);
            r.heard();
            // The same signer in place: updated, still allowed.
            r.is(A, Some("Acme"), "22");
            assert!(matches!(&alerts(&r.heard())[..], [(AlertKind::AppChanged, _)]));
            assert_eq!(r.policy().allow, [A]);
            r.is(A, signer, "333");
            assert!(r.policy().allow.is_empty());
            r.drop_(A);
            assert_eq!(prompts(&r.heard()).len(), 1);
        }
    }

    #[test]
    fn a_blocked_app_stays_blocked_when_its_signer_changes_and_asks_even_in_monitor() {
        let mut r = Rig::new(Loaded::default());
        r.input(Input::Traffic(vec![flow(A, 1)]));
        r.is(A, Some("Acme"), "1");
        r.set(A, Rule::Block, Lifetime::Always);
        r.drop_(A);
        assert!(prompts(&r.heard()).is_empty());
        r.is(A, None, "2");
        assert_eq!(r.policy().block, [A]);
        r.drop_(A);
        assert_eq!(prompts(&r.heard()).len(), 1);
        r.set(A, Rule::Block, Lifetime::Always);
        r.drop_(A);
        assert!(prompts(&r.heard()).is_empty());
    }

    #[test]
    fn a_locked_file_keeps_its_rule_for_a_while_but_not_forever() {
        let mut r = Rig::new(Loaded::default());
        r.input(Input::Traffic(vec![flow(A, 1)]));
        r.is(A, Some("Acme"), "1");
        r.set(A, Rule::Allow, Lifetime::Always);
        let locked = || Input::Checked { path: A.into(), result: Checked::Unreadable };
        r.input(locked());
        r.input(locked());
        assert_eq!(r.rule(A), Rule::Allow);
        r.input(locked());
        assert_eq!(r.rule(A), Rule::Unset);
    }

    #[test]
    fn temporary_rules_end_on_either_clock_and_uncover_the_permanent_one() {
        let mut r = Rig::new(Loaded::default());
        r.input(Input::Traffic(vec![flow(A, 1)]));
        r.is(A, Some("Acme"), "1");
        r.set(A, Rule::Block, Lifetime::Always);
        r.set(A, Rule::Allow, Lifetime::Minutes(10));
        r.set(A, Rule::Allow, Lifetime::Minutes(5));
        r.clock_shift = -86_400;
        r.pass(299);
        assert_eq!(r.rule(A), Rule::Allow);
        r.pass(1);
        assert_eq!((r.rule(A), r.policy().block), (Rule::Block, vec![A.to_string()]));
        r.set(A, Rule::Unset, Lifetime::Always);
        r.set(A, Rule::Block, Lifetime::Minutes(5));
        assert_eq!((r.policy().block, r.policy().block_for_now), (vec![], vec![A.to_string()]));
        r.set(A, Rule::Allow, Lifetime::Minutes(5));
        r.clock_shift = 0;
        r.pass(1);
        assert_eq!(r.rule(A), Rule::Unset);
    }

    #[test]
    fn until_restart_rules_end_with_the_boot_they_were_made_in() {
        let id = Identity { name: "Tool".into(), product: "Suite".into(), signer: Some("Acme".into()), sha256: None };
        for (boot, want) in [(5, Rule::Allow), (4, Rule::Block)] {
            let mut l = Loaded::default();
            l.profiles[0].mode = Mode::Ask;
            l.profiles[0].rules.insert(rule_key(A, &id), RuleRow { rule: Rule::Allow, expires: None, boot: Some(boot), base: Rule::Block });
            l.apps.push(AppRow { id: 9, path: A.into(), first_seen: 1, identity: Some(id.clone()), stamp: Stamp::default(), reask: false });
            let r = Rig::new(l);
            assert_eq!(r.rule(A), want);
            // Rules made on trust in a stored identity are verified straight away.
            assert!(matches!(r.checks.try_recv().unwrap(), Check::File { known: Some(k), .. } if k == Stamp::default()));
        }
    }

    #[test]
    fn a_firewall_failure_ends_in_monitor() {
        let mut r = Rig::new(Loaded::default());
        r.ask_mode();
        r.heard();
        let seq = r.e.policy_seq;
        r.input(Input::Applied { seq, result: Err("no BFE".into()) });
        let h = r.heard();
        assert!(h.contains(&ToUi::ModeChanged(Mode::Monitor)));
        assert_eq!(alerts(&h)[0].0, AlertKind::ServiceProblem);
        assert_eq!((r.policy().mode, r.saved().profiles[0].mode), (Mode::Monitor, Mode::Monitor));
        r.pass(19);
        assert!(!r.e.firewall_stuck());
        r.pass(1);
        assert!(r.e.firewall_stuck());
    }

    #[test]
    fn rules_that_could_not_be_applied_are_tried_again() {
        let mut r = Rig::new(Loaded::default());
        r.heard();
        for expected_alerts in [1, 0] {
            let seq = r.e.policy_seq;
            r.input(Input::Applied { seq, result: Ok(vec![r"X:\gone.exe".into()]) });
            assert_eq!(alerts(&r.heard()).len(), expected_alerts);
            r.pass(31);
            assert_eq!(r.e.policy_seq, seq + 1);
        }
    }

    #[test]
    fn block_all_explains_drops_without_asking() {
        let mut r = Rig::new(Loaded::default());
        r.say(ToService::SetMode(Mode::BlockAll));
        r.drop_(A);
        r.is(A, Some("Acme"), "1");
        r.drop_(A);
        assert!(prompts(&r.heard()).is_empty());
        let b: Vec<_> = r.e.blocked.values().collect();
        assert_eq!((b.len(), b[0].reason, b[0].count), (1, BlockReason::BlockAll, 2));
    }

    fn flow(path: &str, down: u64) -> Flow {
        Flow { path: path.into(), remote: "8.8.8.8:443".parse().unwrap(), host: None, bytes: Bytes { down, up: 0 } }
    }

    #[test]
    fn ticks_are_batched_and_flushed_every_ten_seconds() {
        let mut r = Rig::new(Loaded::default());
        r.heard();
        for _ in 0..5 {
            r.input(Input::Traffic(vec![flow(A, 10), flow(A2, 1)]));
        }
        r.pass(1);
        let h = r.heard();
        let ticks: Vec<_> = h.iter().filter_map(|m| if let ToUi::Tick(t) = m { Some(t) } else { None }).collect();
        assert_eq!((ticks.len(), ticks[0].total.down, ticks[0].apps.len()), (1, 55, 2));
        r.pass(8);
        let batches = |r: &Rig| r.db.try_iter().filter(|m| matches!(m, Db::Batch(..))).count();
        assert_eq!(batches(&r), 0);
        r.pass(1);
        assert_eq!(batches(&r), 1);
        r.pass(20);
        assert_eq!(batches(&r), 0, "nothing to write when idle");
    }

    #[test]
    fn a_stuck_disk_does_not_lose_rules_or_grow_without_bound() {
        let mut r = Rig::new(Loaded::default());
        r.input(Input::Traffic(vec![flow(A, 1)]));
        r.is(A, Some("Acme"), "1");
        while r.e.out.db.try_send(Db::Write(vec![])).is_ok() {}
        r.set(A, Rule::Block, Lifetime::Always);
        for n in 0..20_000u32 {
            let remote = SocketAddr::new(Ipv4Addr::from(0x0b00_0000 + n).into(), 80);
            r.input(Input::Traffic(vec![Flow { remote, ..flow(A, 1) }]));
        }
        r.pass(30);
        assert!(r.e.remotes.len() <= MAX_REMOTES && r.e.remotes_other.len() == 1);
        let _ = r.db.try_iter().count();
        r.pass(11);
        let (mut rule, mut bytes) = (false, 0);
        for m in r.db.try_iter() {
            match m {
                Db::Write(w) => rule |= w.iter().any(|w| matches!(w, Write::Rule(_, _, RuleRow { rule: Rule::Block, .. }))),
                Db::Batch(b, _) => bytes += b.remotes.iter().map(|r| r.bytes.down).sum::<u64>(),
                _ => {}
            }
        }
        assert!(rule);
        assert_eq!(bytes, 20_001);
    }

    #[test]
    fn the_plan_warns_once_per_threshold_and_restarts_each_period() {
        let mut r = Rig::new(Loaded::default());
        r.say(ToService::SetPlan(Plan { limit: 100, reset_day: 40 }));
        r.input(Input::PlanUsed { from: r.e.period, used: 0 });
        r.heard();
        let mut kinds = vec![];
        for _ in 0..12 {
            r.input(Input::Traffic(vec![flow(A, 10)]));
            r.pass(1);
            kinds.extend(alerts(&r.heard()).into_iter().filter(|a| a.0 == AlertKind::PlanThreshold).map(|a| a.1));
        }
        assert_eq!(kinds, ["80% of your data plan is used.", "Your data plan is used up."]);
        r.clock_shift = 31 * 86_400;
        r.pass(1);
        assert_eq!((r.e.used, r.e.plan.reset_day), (0, 28));
    }

    #[test]
    fn plan_periods_follow_local_days() {
        let day = |y: i64, d: i64| (y * 365 + d) * 86_400; // 1970 and 1971 only
        assert_eq!(period_start(day(0, 40), 1, 0), day(0, 31));
        assert_eq!(period_start(day(1, 3), 15, 0), day(0, 348));
        assert_eq!(period_start(day(0, 31) - 3_600, 1, 7_200), day(0, 31) - 7_200);
        assert_eq!(period_start(951_782_400, 28, 0), 951_696_000); // 29 February 2000
    }

    #[test]
    fn strangers_get_nothing_before_a_matching_hello() {
        let mut r = Rig::new(Loaded::default());
        let out = Outbox::new(2);
        r.input(Input::Connected(out.clone()));
        r.input(Input::Command { client: 2, msg: ToService::SetMode(Mode::BlockAll) });
        assert!(out.is_closed() && out.drain().is_empty());
        assert_eq!(r.policy().mode, Mode::Monitor);
        let old = Outbox::new(3);
        r.input(Input::Connected(old.clone()));
        r.input(Input::Command { client: 3, msg: ToService::Hello { protocol: 99 } });
        assert!(old.is_closed() && matches!(old.drain()[..], [ToUi::Error(_)]));
    }

    #[test]
    fn the_watchdog_fires_only_when_the_loop_stands_still() {
        static FIRED: AtomicBool = AtomicBool::new(false);
        let beat = Arc::new(AtomicU64::new(0));
        let ms = Duration::from_millis;
        let w = watchdog(Arc::downgrade(&beat), ms(10), 10, || FIRED.store(true, Ordering::SeqCst));
        for _ in 0..30 {
            beat.fetch_add(1, Ordering::Relaxed);
            std::thread::sleep(ms(10));
        }
        assert!(!FIRED.load(Ordering::SeqCst));
        w.join().unwrap();
        assert!(FIRED.load(Ordering::SeqCst));
    }

    #[test]
    fn a_product_name_with_a_made_up_length_stays_inside_the_file() {
        use windows::core::w;
        use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW};
        let file = w!(r"C:\Windows\System32\svchost.exe");
        // SAFETY: the buffer has the size that is passed with it.
        let mut info = unsafe {
            let size = GetFileVersionInfoSizeW(file, None);
            let mut info = vec![0u32; (size as usize).div_ceil(4)];
            GetFileVersionInfoW(file, None, size, info.as_mut_ptr().cast()).unwrap();
            info
        };
        let honest = product_in(&info).unwrap();
        assert!(honest.contains("Windows"), "{honest}");
        assert_eq!(honest, product_name(r"C:\Windows\System32\svchost.exe"));
        // SAFETY: a view of the whole block in halves of its words.
        let half = unsafe { std::slice::from_raw_parts_mut(info.as_mut_ptr().cast::<u16>(), info.len() * 2) };
        let key: Vec<u16> = "ProductName\0".encode_utf16().collect();
        let at = half.windows(key.len()).position(|w| w == key).unwrap();
        half[at - 2] = u16::MAX; // its value's length
        // No terminator from the name to the end of the block.
        let text = at + key.len() + 1;
        half[text..].fill(b'x' as u16);
        assert!(product_in(&info).unwrap_or_default().len() < info.len() * 2);
    }

    #[test]
    fn file_facts_are_read() {
        assert!(product_name(r"C:\Windows\System32\svchost.exe").contains("Windows"));
        assert_eq!(product_name(r"C:\Windows\win.ini"), "");
        let dir = TempDir::new("hash");
        std::fs::write(dir.0.join("f"), "abc").unwrap();
        assert!(sha256_file(&dir.0.join("f")).unwrap().starts_with("ba7816bf8f01cfea"));
    }

    // ---- The firewall switch, restarts and failures ----

    impl Rig {
        /// Everything written so far, read back the way a restart would.
        fn saved(&mut self) -> Loaded {
            for m in self.db.try_iter() {
                match m {
                    Db::Write(w) => self.disk.apply(&w).unwrap(),
                    Db::Batch(b, now) => self.disk.flush(&b, now).unwrap(),
                    Db::Query(out, q, now) => out.push(&answer(&self.disk, q, now)),
                    _ => {}
                }
            }
            self.disk.load().unwrap()
        }
        fn restart(mut self) -> Rig {
            let l = self.saved();
            Rig { disk: self.disk, ..Rig::new(l) }
        }
        fn fail(&mut self) {
            let seq = self.e.policy_seq;
            self.input(Input::Applied { seq, result: Err("no BFE".into()) });
        }
        fn state(&self) -> (bool, Mode) {
            (self.e.firewall, self.e.mode)
        }
        /// An app that was seen and checked, without a prompt.
        fn seen(&mut self, path: &str, signer: Option<&str>) {
            self.input(Input::Traffic(vec![flow(path, 1)]));
            self.is(path, signer, "1");
        }
        fn welcome(&self) -> Vec<ToUi> {
            let out = Outbox::new(9);
            self.e.welcome(&out);
            out.drain()
        }
    }

    const NOTHING: Policy = Policy { mode: Mode::Monitor, allow: vec![], block: vec![], block_for_now: vec![] };
    const B: &str = r"C:\Other\other.exe";

    #[test]
    fn off_lifts_every_filter_and_on_brings_the_rules_back() {
        let mut r = Rig::new(Loaded::default());
        r.seen(A, Some("Acme"));
        r.seen(B, Some("Acme"));
        r.set(A, Rule::Block, Lifetime::Always);
        r.heard();
        r.say(ToService::SetFirewall(false));
        assert_eq!(r.policy(), NOTHING);
        assert!(r.heard().contains(&ToUi::FirewallChanged(false)));
        assert_eq!(r.rule(A), Rule::Block);
        // A report still under way when the filters went is not a new block.
        r.drop_(A);
        assert!(r.heard().is_empty() && r.e.blocked.is_empty());
        r.set(B, Rule::Block, Lifetime::Minutes(5));
        r.set(A, Rule::Unset, Lifetime::Always);
        r.set(A, Rule::Block, Lifetime::Always);
        assert_eq!(r.policy(), NOTHING);
        let mut r = r.restart();
        assert_eq!((r.state(), r.policy()), ((false, Mode::Monitor), NOTHING));
        assert!(matches!(r.heard()[0], ToUi::Welcome { firewall: false, mode: Mode::Monitor, .. }));
        r.say(ToService::SetFirewall(true));
        assert_eq!((r.policy().block, r.policy().block_for_now), (vec![A.to_string()], vec![B.to_string()]));
        assert!(r.saved().firewall);
    }

    #[test]
    fn turning_on_brings_the_mode_back_and_stays_on() {
        for m in [Mode::Ask, Mode::BlockAll] {
            let mut r = Rig::new(Loaded::default());
            r.say(ToService::SetMode(m));
            r.say(ToService::SetFirewall(false));
            let mut r = r.restart();
            assert_eq!((r.state(), r.policy()), ((false, m), NOTHING));
            r.heard();
            r.say(ToService::SetFirewall(true));
            assert_eq!(r.heard()[..2], [ToUi::ModeChanged(m), ToUi::FirewallChanged(true)]);
            (0..2).for_each(|_| r.pass(100));
            let r = r.restart();
            assert_eq!((r.state(), r.policy().mode), ((true, m), m));
        }
    }

    #[test]
    fn turning_off_hides_prompts_until_it_is_on() {
        let mut r = Rig::new(Loaded::default());
        r.ask_mode();
        r.drop_(A);
        r.is(A, Some("Acme"), "1");
        let id = prompts(&r.heard())[0].id;
        r.say(ToService::SetMode(Mode::BlockAll));
        assert!(r.heard().contains(&ToUi::PromptClosed(id)));
        r.ask_mode();
        r.say(ToService::SetFirewall(false));
        r.heard();
        r.pass(100);
        assert_eq!(r.state(), (false, Mode::Ask));
        assert!(prompts(&r.heard()).is_empty() && prompts(&r.welcome()).is_empty());
        r.say(ToService::SetFirewall(true));
        assert_eq!(prompts(&r.heard())[0].id, id);
        // A rule made while it is off answers the prompt for good.
        r.say(ToService::SetFirewall(false));
        r.set(A, Rule::Allow, Lifetime::Always);
        r.heard();
        r.say(ToService::SetFirewall(true));
        assert!(prompts(&r.heard()).is_empty());
    }

    #[test]
    fn the_mode_cannot_change_while_off() {
        let mut r = Rig::new(Loaded::default());
        r.say(ToService::SetFirewall(false));
        r.heard();
        for m in [Mode::Ask, Mode::BlockAll, Mode::Monitor] {
            r.say(ToService::SetMode(m));
            assert!(matches!(&r.heard()[..], [ToUi::Error(e)] if e.contains("Turn it on")));
        }
        assert_eq!((r.state(), r.policy()), ((false, Mode::Monitor), NOTHING));
    }

    #[test]
    fn a_failure_goes_back_to_dont_ask_and_says_so() {
        let mut r = Rig::new(Loaded::default());
        for m in [Mode::Ask, Mode::BlockAll] {
            r.say(ToService::SetMode(m));
            r.heard();
            r.fail();
            // The second time is no news for the log, but the user still has to hear it.
            assert!(r.heard().iter().any(|m| matches!(m, ToUi::Error(e) if e.contains("went back to Don't ask"))) || m == Mode::Ask);
            assert_eq!(r.state(), (true, Mode::Monitor));
        }
        assert_eq!((r.saved().firewall, r.saved().profiles[0].mode), (true, Mode::Monitor));

        // While off: filters may have stayed, the mode is not to blame, and it is tried again.
        r.ask_mode();
        r.say(ToService::SetFirewall(false));
        r.heard();
        let seq = r.e.policy_seq;
        r.fail();
        assert!(alerts(&r.heard())[0].1.contains("may stay blocked"));
        assert_eq!(r.state(), (false, Mode::Ask));
        r.pass(31);
        assert_eq!((r.e.policy_seq, r.policy()), (seq + 1, NOTHING));
        assert_eq!(r.restart().state(), (false, Mode::Ask));
    }

    #[test]
    fn a_late_failure_of_an_older_policy_does_not_end_the_newer_one() {
        let mut l = Loaded { firewall: false, ..Loaded::default() };
        l.profiles[0].mode = Mode::Ask;
        let mut r = Rig::new(l);
        let old = r.e.policy_seq;
        r.say(ToService::SetFirewall(true));
        r.heard();
        r.input(Input::Applied { seq: old, result: Err("busy".into()) });
        assert_eq!((r.state(), r.heard().len()), ((true, Mode::Ask), 0));
        r.pass(FIREWALL_STALL as u64);
        assert!(r.e.firewall_stuck(), "the newer one is still being waited for");
    }

    // ---- Profiles ----

    fn listed(m: &[ToUi]) -> Option<(Vec<String>, ProfileId)> {
        m.iter().rev().find_map(|m| if let ToUi::Profiles { list, current } = m { Some((list.iter().map(|p| p.name.clone()).collect(), *current)) } else { None })
    }
    fn add_(r: &mut Rig, name: &str) {
        r.say(ToService::AddProfile { name: name.into() });
    }

    #[test]
    fn profiles_start_as_a_copy_and_then_go_their_own_way() {
        let mut r = Rig::new(Loaded::default());
        r.seen(A, Some("Acme"));
        r.seen(B, Some("Acme"));
        r.set(A, Rule::Block, Lifetime::Always);
        r.set(B, Rule::Allow, Lifetime::Minutes(5));
        r.heard();
        add_(&mut r, "  Travel ");
        assert_eq!(listed(&r.heard()), Some((vec!["Default".into(), "Travel".into()], 2)));
        assert_eq!((r.rule(A), r.rule(B)), (Rule::Block, Rule::Allow));
        r.set(A, Rule::Allow, Lifetime::Always);
        r.heard();
        r.say(ToService::UseProfile(1));
        let h = r.heard();
        let changed: Vec<_> = h.iter().filter_map(|m| if let ToUi::App(a) = m { Some((a.id, a.rule)) } else { None }).collect();
        assert_eq!((changed, r.policy().block), (vec![(r.id(A), Rule::Block)], vec![A.to_string()]));
        // The temporary rule ends in the profile not in use as well.
        r.pass(301);
        r.say(ToService::UseProfile(2));
        assert_eq!((r.rule(A), r.rule(B)), (Rule::Allow, Rule::Unset));
        let mut r = r.restart();
        assert_eq!((r.e.current, r.rule(A), listed(&r.heard()).unwrap().1), (2, Rule::Allow, 2));
        r.say(ToService::UseProfile(1));
        assert_eq!(r.rule(A), Rule::Block);
        r.say(ToService::RemoveProfile(2));
        let r = r.restart();
        assert_eq!((r.e.profiles.len(), r.e.current, r.rule(A)), (1, 1, Rule::Block));
    }

    #[test]
    fn profile_names_and_removal_are_checked() {
        let mut r = Rig::new(Loaded::default());
        add_(&mut r, "Straße");
        r.heard();
        let long = "x".repeat(41);
        for bad in ["", "   ", "default", "STRAßE", "a\nb", &long] {
            add_(&mut r, bad);
            r.say(ToService::RenameProfile { id: if bad == "STRAßE" { 1 } else { 2 }, name: bad.into() });
            assert!(matches!(r.heard()[..], [ToUi::Error(_), ToUi::Error(_)]), "{bad}");
        }
        for m in [ToService::RemoveProfile(2), ToService::RemoveProfile(9), ToService::UseProfile(9), ToService::RenameProfile { id: 9, name: "n".into() }] {
            r.say(m);
            assert!(matches!(r.heard()[..], [ToUi::Error(_)]));
        }
        // Its own name in another case is not taken.
        r.say(ToService::RenameProfile { id: 2, name: "straße".into() });
        assert_eq!(listed(&r.heard()).unwrap().0, ["Default", "straße"]);
        for i in 0..20 {
            add_(&mut r, &format!("p{i}"));
        }
        assert_eq!((r.e.profiles.len(), r.saved().profiles.len()), (MAX_PROFILES, MAX_PROFILES));
    }

    #[test]
    fn a_profile_brings_its_rules_and_mode_and_stays() {
        let mut r = Rig::new(Loaded::default());
        r.seen(A, Some("Acme"));
        add_(&mut r, "Strict");
        r.ask_mode();
        r.set(A, Rule::Block, Lifetime::Always);
        r.say(ToService::UseProfile(1));
        assert_eq!((r.state(), r.rule(A)), ((true, Mode::Monitor), Rule::Unset));
        r.say(ToService::UseProfile(2));
        (0..2).for_each(|_| r.pass(100));
        let mut r = r.restart();
        assert_eq!((r.e.current, r.state(), r.rule(A)), (2, (true, Mode::Ask), Rule::Block));
        // Off: any profile can be picked, and turning on brings its mode.
        r.say(ToService::SetFirewall(false));
        r.say(ToService::UseProfile(1));
        r.say(ToService::UseProfile(2));
        assert_eq!((r.state(), r.policy()), ((false, Mode::Ask), NOTHING));
        r.say(ToService::SetFirewall(true));
        assert_eq!(r.state(), (true, Mode::Ask));
        r.say(ToService::RemoveProfile(1));
        assert_eq!(listed(&r.heard()).unwrap(), (vec!["Strict".to_string()], 2));
    }

    #[test]
    fn a_changed_file_stays_blocked_in_every_profile_that_blocked_it() {
        let mut r = Rig::new(Loaded::default());
        r.seen(A, Some("Acme"));
        r.set(A, Rule::Block, Lifetime::Always);
        add_(&mut r, "Open");
        r.set(A, Rule::Unset, Lifetime::Always);
        r.heard();
        r.is(A, Some("Mallory"), "2");
        assert!(alerts(&r.heard())[0].1.ends_with("It stays blocked in another profile."));
        assert_eq!(r.rule(A), Rule::Unset);
        assert!(r.policy().block.is_empty());
        r.say(ToService::UseProfile(1));
        assert_eq!(r.policy().block, [A]);
        r.drop_(A);
        assert_eq!(prompts(&r.heard()).len(), 1);
        r.say(ToService::UseProfile(2));
        assert!(matches!(r.heard().last(), Some(ToUi::PromptClosed(_))));
    }

    #[test]
    fn an_early_answer_belongs_to_the_profile_it_was_given_in() {
        let mut r = Rig::new(Loaded::default());
        r.input(Input::Traffic(vec![flow(A, 1)]));
        r.set(A, Rule::Block, Lifetime::Always);
        add_(&mut r, "Two");
        assert_eq!(r.policy().block_for_now, [A]);
        r.set(A, Rule::Allow, Lifetime::Always);
        r.is(A, Some("Acme"), "1");
        assert_eq!(r.rule(A), Rule::Allow);
        r.say(ToService::UseProfile(1));
        assert_eq!(r.policy().block, [A]);
    }

    // ---- Any order of commands ----

    /// What a client believes from the messages it got.
    #[derive(Debug, Default, PartialEq)]
    struct Mirror {
        state: Option<(bool, Mode, bool)>,
        profiles: Option<(Vec<Profile>, ProfileId)>,
        apps: BTreeMap<AppId, AppInfo>,
        prompts: BTreeMap<u64, Rule>,
    }

    impl Mirror {
        fn hear(&mut self, messages: Vec<ToUi>) {
            for m in messages {
                match m {
                    ToUi::Welcome { firewall, mode, recording, apps, .. } => {
                        *self = Mirror { state: Some((firewall, mode, recording)), ..Mirror::default() };
                        self.apps = apps.into_iter().map(|a| (a.id, a)).collect();
                    }
                    ToUi::ModeChanged(m) => self.state.as_mut().unwrap().1 = m,
                    ToUi::FirewallChanged(on) => self.state.as_mut().unwrap().0 = on,
                    ToUi::RecordingChanged(on) => self.state.as_mut().unwrap().2 = on,
                    ToUi::Profiles { list, current } => self.profiles = Some((list, current)),
                    ToUi::App(a) => drop(self.apps.insert(a.id, a)),
                    ToUi::Prompt(p) => drop(self.prompts.insert(p.id, p.app.rule)),
                    ToUi::PromptClosed(id) => drop(self.prompts.remove(&id)),
                    _ => {}
                }
            }
        }
    }

    /// Random commands, failures and restarts. Checked after each one: a chosen mode is
    /// in force, the disk holds what is in force, and a client that listened all along knows the same as one that just connected.
    #[test]
    fn no_order_of_events_loses_what_was_chosen() {
        for seed in 1..=60u64 {
            let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let mut roll = move |n: u64| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 20) % n
            };
            let blocking = |on: bool, m: Mode| if on { m } else { Mode::Monitor };
            let mut r = Rig::new(Loaded::default());
            let mut ui = Mirror::default();
            let mut log = vec![];
            for path in [A, A2, B] {
                r.seen(path, Some("Acme"));
            }
            for _ in 0..80 {
                let mode = [Mode::Monitor, Mode::Ask, Mode::BlockAll][roll(3) as usize];
                let path = [A, A2, B][roll(3) as usize];
                let profile = 1 + roll(4) as ProfileId;
                let step = roll(18);
                log.push(format!("{step} {mode:?} {path} {profile}"));
                match step {
                    0..=3 => {
                        let on = r.e.firewall;
                        r.say(ToService::SetMode(mode));
                        assert!(!on || r.state() == (true, mode));
                    }
                    4 => r.say(ToService::SetFirewall(false)),
                    5 | 6 => r.say(ToService::SetFirewall(true)),
                    7 | 8 => r.say(ToService::UseProfile(profile)),
                    9 => add_(&mut r, &format!("p{}", roll(6))),
                    10 => r.say(ToService::RemoveProfile(profile)),
                    11 => r.set(path, [Rule::Unset, Rule::Allow, Rule::Block][roll(3) as usize], [Lifetime::Always, Lifetime::Minutes(1), Lifetime::UntilRestart][roll(3) as usize]),
                    12 => r.drop_(path),
                    13 => r.is(path, [Some("Acme"), Some("Mallory"), None][roll(3) as usize], "2"),
                    14 => r.pass(roll(70)),
                    15 => r.fail(),
                    16 => {
                        let seq = r.e.policy_seq - roll(2).min(r.e.policy_seq - 1);
                        r.input(Input::Applied { seq, result: if roll(2) == 0 { Ok(vec![]) } else { Err("late".into()) } });
                    }
                    _ => r = r.restart(),
                }
                let saved = r.saved();
                let set = saved.profiles.iter().find(|p| p.profile.id == saved.current).unwrap();
                let in_force = blocking(r.e.firewall, r.e.mode);
                assert_eq!((saved.firewall, saved.current, set.mode), (r.e.firewall, r.e.current, r.e.mode), "seed {seed} {log:#?}");
                let p = r.policy();
                assert_eq!(p.mode, in_force);
                assert!(r.e.firewall || p == NOTHING);
                assert_eq!(saved.profiles.len(), r.e.profiles.len());
                for p in &saved.profiles {
                    let mine = &r.e.profiles[&p.profile.id];
                    assert_eq!((&p.rules, p.mode, &p.profile.name), (&mine.rules, mine.mode, &mine.name), "seed {seed} {log:#?}");
                    assert!(mine.deadlines.keys().all(|k| mine.rules.get(k).is_some_and(|r| r.expires.is_some())));
                }
                ui.hear(r.heard());
                let mut fresh = Mirror::default();
                fresh.hear(r.welcome());
                assert_eq!(ui, fresh, "seed {seed} {log:#?}");
            }
        }
    }

    // ---- Recording, allowing what was seen, live blocks, tracing ----

    #[test]
    fn recording_off_writes_no_history_but_keeps_counting_and_warning() {
        let mut r = Rig::new(Loaded::default());
        r.ask_mode();
        r.input(Input::Traffic(vec![flow(A, 10)]));
        r.is(A, Some("Acme"), "1");
        r.pass(2);
        r.say(ToService::SetRecording(false));
        assert!(r.heard().contains(&ToUi::RecordingChanged(false)));
        r.saved();
        let count = |r: &Rig, t: &str| r.disk.history.db.query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!((count(&r, "t_sec"), count(&r, "remote")), (1, 1), "what came before is kept");
        r.input(Input::Traffic(vec![flow(A, 10), flow(B, 10)]));
        r.is(B, Some("Acme"), "1");
        r.drop_(A);
        r.is(A, Some("Mallory"), "2");
        r.pass(20);
        let h = r.heard();
        assert!(h.iter().any(|m| matches!(m, ToUi::Tick(t) if t.total.down == 20)));
        assert!(h.iter().any(|m| matches!(m, ToUi::NewBlocked(_))) && !prompts(&h).is_empty());
        assert_eq!(alerts(&h).iter().map(|a| a.0).collect::<Vec<_>>(), [AlertKind::AppChanged]);
        r.saved();
        assert_eq!(["t_sec", "remote", "blocked"].map(|t| count(&r, t)), [1, 1, 0]);
        let mut r = r.restart();
        assert!(matches!(r.heard()[0], ToUi::Welcome { recording: false, .. }));
        assert_eq!(r.e.used, 30, "the plan counter goes on");
        r.say(ToService::SetRecording(true));
        r.t = 40;
        r.input(Input::Traffic(vec![flow(A, 5)]));
        r.pass(10);
        assert!(r.saved().recording);
        let h = r.disk.history.range(T0 + 60, T0, T0 + 60, 6, None).unwrap().iter().map(|b| b.down).collect::<Vec<_>>();
        assert_eq!(h, [10, 0, 0, 0, 5, 0]);
    }

    #[test]
    fn seen_apps_are_allowed_only_when_there_is_nothing_to_ask() {
        let mut r = Rig::new(Loaded::default());
        r.ask_mode();
        let hosts = [r"C:\Windows\System32\svchost.exe", r"C:\W\RUNDLL32.EXE", r"C:\p\python3.12.exe", r"C:\p\node.exe", r"C:\p\powershell.exe"];
        for h in hosts {
            r.seen(h, Some("Microsoft"));
        }
        r.seen(A, Some("Acme"));
        r.seen(A2, Some("Acme"));
        r.seen(r"C:\p\unsigned.exe", None);
        r.seen(r"C:\p\blocked.exe", Some("Acme"));
        r.set(r"C:\p\blocked.exe", Rule::Block, Lifetime::Minutes(5));
        r.seen(r"C:\p\nodepad.exe", Some("Acme"));
        r.input(Input::Traffic(vec![flow(r"C:\p\unchecked.exe", 1)]));
        r.drop_(B);
        r.is(B, Some("Acme"), "1");
        r.heard();
        r.say(ToService::AllowSeen);
        let h = r.heard();
        assert_eq!(h.last(), Some(&ToUi::SeenAllowed(3)));
        assert!(!h.iter().any(|m| matches!(m, ToUi::PromptClosed(_))));
        assert_eq!(r.policy().allow, [r"C:\Tool\app-1.0.0\tool.exe", r"C:\Tool\app-1.1.0\tool.exe", r"C:\p\nodepad.exe"]);
        assert!(r.saved().profiles[0].rules.values().filter(|r| r.rule == Rule::Allow).all(|r| r.expires.is_none() && r.boot.is_none()));
        r.say(ToService::AllowSeen);
        assert_eq!(r.heard(), [ToUi::SeenAllowed(0)]);
    }

    fn live(m: &[ToUi]) -> Vec<BlockedRow> {
        m.iter().filter_map(|m| if let ToUi::NewBlocked(b) = m { Some(b.clone()) } else { None }).collect()
    }

    #[test]
    fn blocks_are_announced_once_a_second_and_never_counted_twice() {
        let mut r = Rig::new(Loaded::default());
        r.say(ToService::SetMode(Mode::BlockAll));
        for _ in 0..7 {
            r.drop_(A);
        }
        assert_eq!(live(&r.heard()).iter().map(|b| b.count).collect::<Vec<_>>(), [1]);
        r.pass(1);
        assert_eq!(live(&r.heard()).iter().map(|b| b.count).collect::<Vec<_>>(), [6]);
        r.pass(3);
        assert!(live(&r.heard()).is_empty() && r.e.live.is_empty());

        // A client adding up what it hears, and starting over from each list, stays exact.
        let (mut total, mut mine) = (7, 0);
        for step in 0..40u32 {
            for _ in 0..step % 5 {
                r.drop_(A);
                total += 1;
            }
            if step % 3 == 0 {
                r.say(ToService::Blocked { request: 1 });
            }
            if step % 4 == 0 {
                r.pass(1);
            }
            r.saved();
            for m in r.heard() {
                match m {
                    ToUi::NewBlocked(b) => mine += b.count,
                    ToUi::Blocked { rows, .. } => mine = rows.iter().map(|b| b.count).sum(),
                    _ => {}
                }
            }
            let waiting: u32 = r.e.live.values().map(|l| l.row.count).sum();
            assert_eq!(mine + waiting, total, "step {step}");
        }
    }

    #[test]
    fn a_flood_of_destinations_is_summed() {
        let mut r = Rig::new(Loaded::default());
        r.say(ToService::SetMode(Mode::BlockAll));
        r.heard();
        for n in 0..5_000u32 {
            let remote = SocketAddr::new(Ipv4Addr::from(0x0b00_0000 + n).into(), 80);
            r.input(Input::Dropped(Dropped { path: A.into(), remote, host: None, inbound: false }));
        }
        r.pass(1);
        let l = live(&r.heard());
        assert!(l.len() <= MAX_LIVE + 2, "{}", l.len());
        assert_eq!(l.iter().map(|b| b.count).sum::<u32>(), 5_000);
        r.pass(2);
        assert!(r.e.live.is_empty());
    }

    #[test]
    fn a_trace_names_known_apps_and_goes_only_to_who_asked() {
        let mut r = Rig::new(Loaded::default());
        r.seen(A, Some("Acme"));
        r.seen(B, Some("Acme"));
        let other = Outbox::new(2);
        r.input(Input::Connected(other.clone()));
        r.input(Input::Command { client: 2, msg: ToService::Hello { protocol: PROTOCOL } });
        other.drain();
        r.heard();
        let app = r.id(A);
        r.say(ToService::Trace { request: 7, app });
        let job = r.traces.try_recv().unwrap();
        assert_eq!((job.client, job.request, job.path.as_str()), (1, 7, A));
        let parent = |path: Option<&str>| Parent { pid: 1, name: "p".into(), path: path.map(Into::into), app: None };
        let parents = vec![parent(Some(&B.to_uppercase())), parent(Some(r"C:\unknown.exe")), parent(None)];
        let trace = Trace {
            running: vec![Running { pid: 1, started: 0, user: None, services: vec![], listening: vec![], parents: parents.clone() }],
            launches: vec![Launch { at: 0, parents }],
            ..Trace::default()
        };
        r.input(Input::Traced { client: 1, request: 7, trace: Some(trace) });
        let h = r.heard();
        let [ToUi::Trace { request: 7, trace }] = &h[..] else { panic!("{h:?}") };
        for parents in [&trace.running[0].parents, &trace.launches[0].parents] {
            assert_eq!(parents.iter().map(|p| p.app).collect::<Vec<_>>(), [Some(r.id(B)), None, None]);
        }
        assert!(other.drain().is_empty());
        // The loop never waits for a slow trace: when the queue is full it says so.
        for _ in 0..3 {
            r.say(ToService::Trace { request: 8, app });
        }
        r.say(ToService::Trace { request: 9, app: 99 });
        assert!(matches!(r.heard()[..], [ToUi::Error(_), ToUi::Error(_)]));
    }

    #[test]
    fn a_prompt_learns_who_started_the_program() {
        let mut r = Rig::new(Loaded::default());
        r.ask_mode();
        r.drop_(A);
        r.is(A, Some("Acme"), "1");
        let p = prompts(&r.heard())[0].clone();
        assert_eq!(p.started_by, None);
        let asked = |r: &Rig| r.checks.try_iter().filter_map(|c| if let Check::StartedBy { prompt, .. } = c { Some(prompt) } else { None }).last();
        assert_eq!(asked(&r), Some(p.id));
        r.input(Input::StartedBy { prompt: p.id, name: Some("Explorer".into()) });
        assert_eq!(prompts(&r.heard()), [Prompt { started_by: Some("Explorer".into()), ..p.clone() }]);
        // Another program at that path: what was known about the first no longer counts.
        r.is(A, Some("Mallory"), "2");
        let fresh = prompts(&r.heard())[0].clone();
        assert_eq!((fresh.started_by, asked(&r)), (None, Some(fresh.id)));
        r.input(Input::StartedBy { prompt: p.id, name: Some("Late".into()) });
        assert!(r.heard().is_empty());
    }

    // ---- All threads together, with fakes ----

    struct FakeCapture(u32);
    impl Capture for FakeCapture {
        fn drain(&mut self) -> Result<Vec<Flow>, String> {
            self.0 += 1;
            Ok(if self.0 == 1 { vec![flow(r"C:\none\app.exe", 700)] } else { vec![] })
        }
    }
    struct FakeWall(Arc<Mutex<Vec<Option<Policy>>>>);
    impl Firewall for FakeWall {
        fn apply(&mut self, p: &Policy) -> Result<Vec<String>, String> {
            self.0.lock().unwrap().push(Some(p.clone()));
            Ok(vec![])
        }
        fn reset(&mut self) {
            self.0.lock().unwrap().push(None);
        }
    }
    #[test]
    fn filters_something_else_removed_are_put_back() {
        /// Counts what is applied; `gone` says the filters vanished, `broken` that they cannot return.
        struct Wall(Arc<(AtomicU64, AtomicBool, AtomicBool)>);
        impl Firewall for Wall {
            fn apply(&mut self, _: &Policy) -> Result<Vec<String>, String> {
                self.0 .0.fetch_add(1, Ordering::SeqCst);
                self.0 .1.store(false, Ordering::SeqCst);
                if self.0 .2.load(Ordering::SeqCst) { Err("no BFE".into()) } else { Ok(vec![]) }
            }
            fn reset(&mut self) {}
            fn intact(&mut self) -> bool {
                !self.0 .1.load(Ordering::SeqCst)
            }
        }
        let (sink, rx) = channel();
        let (wall, slot) = (Arc::new((AtomicU64::new(0), AtomicBool::new(false), AtomicBool::new(false))), Arc::new(PolicySlot::default()));
        let worker = { let (w, s) = (wall.clone(), slot.clone()); std::thread::spawn(move || run_firewall(Box::new(Wall(w)), &s, sink)) };
        slot.next.lock().unwrap().0 = Some((7, Policy { mode: Mode::Ask, allow: vec![], block: vec![], block_for_now: vec![] }));
        slot.wake.notify_one();
        let wait = Duration::from_secs(5);
        assert!(matches!(rx.recv_timeout(wait), Ok(Input::Applied { seq: 7, result: Ok(_) })));
        std::thread::sleep(CHECK_FILTERS * 4);
        assert_eq!(wall.0.load(Ordering::SeqCst), 1, "nothing was missing");
        wall.1.store(true, Ordering::SeqCst);
        std::thread::sleep(CHECK_FILTERS * 10);
        assert_eq!(wall.0.load(Ordering::SeqCst), 2);
        assert!(rx.try_recv().is_err(), "nothing to tell the engine");
        wall.2.store(true, Ordering::SeqCst);
        wall.1.store(true, Ordering::SeqCst);
        assert!(matches!(rx.recv_timeout(wait), Ok(Input::Applied { seq: 7, result: Err(_) })));
        std::thread::sleep(CHECK_FILTERS * 4);
        assert_eq!(wall.0.load(Ordering::SeqCst), 3, "the engine decides when to try again");
        slot.next.lock().unwrap().1 = true;
        slot.wake.notify_one();
        worker.join().unwrap();
    }

    struct FakeIds;
    impl Identify for FakeIds {
        fn identify(&self, _: &str) -> Result<Identity, String> {
            panic!("a hostile file")
        }
    }
    struct FakeProbe;
    impl Probe for FakeProbe {
        fn snapshot(&mut self, _: bool) -> Snapshot {
            Snapshot::default()
        }
    }

    fn usb(at: i64, name: &str) -> Seen {
        Seen::new(at * 1_000, Area::Usb, Action::Added, name, "")
    }

    /// Finds one thing at every look, and breaks down when it is started with `known`.
    #[derive(Default)]
    struct FakePc(i64, bool);
    impl Changes for FakePc {
        fn start(&mut self, known: HashMap<String, Vec<u8>>) {
            self.1 = known.contains_key("break");
        }
        fn stop(&mut self) {
            self.0 = 100;
        }
        fn look(&mut self) -> Look {
            assert!(!self.1, "a damaged file");
            self.0 += 1;
            Look { seen: vec![usb(T0, &format!("stick {}", self.0))], known: vec![("usb", vec![self.0 as u8])] }
        }
    }

    #[test]
    fn watching_starts_rests_and_survives_a_breakdown() {
        let ((sink, rx), (orders, order_rx)) = (channel(), mpsc::sync_channel(4));
        let worker = std::thread::spawn(move || run_changes(Box::new(FakePc::default()), order_rx, sink));
        let wait = Duration::from_secs(5);
        let next = || match rx.recv_timeout(wait) {
            Ok(Input::Changes(l)) => l.seen[0].what.clone(),
            Ok(Input::Problem(p)) => p,
            _ => "nothing".into(),
        };
        assert!(rx.recv_timeout(LOOK * 2).is_err(), "off until it is asked for");
        orders.send(Order::Watch(HashMap::new())).unwrap();
        assert_eq!([next(), next()], ["stick 1", "stick 2"]);
        orders.send(Order::Rest).unwrap();
        std::thread::sleep(LOOK);
        let _ = rx.try_iter().count();
        assert!(rx.recv_timeout(LOOK * 2).is_err());
        orders.send(Order::Watch([("break".to_string(), vec![])].into())).unwrap();
        assert!(next().contains("because of an error"));
        orders.send(Order::Watch(HashMap::new())).unwrap();
        assert!(next().starts_with("stick 10"));
        drop(orders);
        worker.join().unwrap();
    }

    /// Breaks down on a change called "break".
    struct FakeUndo;
    impl Undoer for FakeUndo {
        fn run(&mut self, row: &ChangeRow, how: How) -> Result<Undone, String> {
            assert!(row.change.what != "break");
            Ok(Undone { back: how == How::Undo, note: None })
        }
    }

    #[test]
    fn undoing_survives_a_breakdown() {
        let ((sink, rx), (jobs, job_rx)) = (channel(), mpsc::sync_channel(4));
        let worker = std::thread::spawn(move || run_undo(Box::new(FakeUndo), job_rx, sink));
        let mut l = Ledger::new(0);
        ["break", "a"].iter().for_each(|w| l.add(usb(T0, w)));
        for (row, well) in l.take(T0).into_iter().zip([false, true]) {
            jobs.send(UndoJob { client: 1, row, how: How::Undo }).unwrap();
            assert!(matches!(rx.recv_timeout(Duration::from_secs(5)), Ok(Input::Undone { result, .. }) if result.is_ok() == well));
        }
        drop(jobs);
        worker.join().unwrap();
    }

    #[test]
    fn undoing_goes_by_the_services_own_row_and_is_kept() {
        let mut r = Rig::new(Loaded::default());
        let bens = Seen { owner: Some("ben".into()), ..usb(T0, "ben's") };
        r.input(Input::Changes(Look { seen: vec![usb(T0, "a"), bens], known: vec![] }));
        r.pass(1);
        r.heard();
        let undo = |r: &mut Rig, change, how| r.say(ToService::Undo { change, how });
        let well = |r: &mut Rig, job: UndoJob, back| r.input(Input::Undone { client: 1, row: job.row, how: job.how, result: Ok(Undone { back, note: None }) });
        undo(&mut r, 1, How::Undo); // Not in the database yet.
        undo(&mut r, 1, How::Undo); // No room for a second one.
        assert!(matches!(&r.heard()[..], [ToUi::Undone { change: 1, result: Err(_), .. }]));
        let job = r.undos.try_recv().unwrap();
        well(&mut r, job, true);
        let h = r.heard();
        assert!(changed(&h)[0].undone && h.contains(&ToUi::Undone { change: 1, how: How::Undo, result: Ok(None), back: true }));
        r.input(Input::Changes(Look { seen: vec![usb(T0 + 2, "a")], known: vec![] }));
        r.pass(1);
        let again = changed(&r.heard()).remove(0);
        assert_eq!((again.id, again.count, again.undone), (1, 2, false), "it happened again, so it can be undone again");
        undo(&mut r, 2, How::Undo);
        assert!(r.undos.try_recv().is_err(), "ben's is not anna's to undo");
        let asked = r.db.try_iter().filter(|m| matches!(m, Db::Undo { change: 2, viewer: Some(v), .. } if v == "anna")).count();
        assert_eq!(asked, 1);
        undo(&mut r, 1, How::Done(true));
        let job = r.undos.try_recv().unwrap();
        r.say(ToService::ClearHistory);
        well(&mut r, job, false);
        r.pass(12);
        assert!(changed(&r.heard()).is_empty(), "nothing comes back after history is deleted");
    }

    fn changed(m: &[ToUi]) -> Vec<Change> {
        m.iter().filter_map(|m| if let ToUi::Changed(c) = m { Some(c.clone()) } else { None }).flatten().collect()
    }

    #[test]
    fn changes_are_told_to_their_user_kept_and_cleared() {
        let mut r = Rig::new(Loaded { known: [("usb".to_string(), vec![1])].into(), ..Loaded::default() });
        assert!(matches!(r.orders.try_recv(), Ok(Order::Watch(k)) if k["usb"] == [1]));
        let bens = Seen { owner: Some("ben".into()), ..usb(T0, "ben's") };
        let annas = Seen { owner: Some("anna".into()), ..usb(T0, "anna's") };
        r.input(Input::Changes(Look { seen: vec![usb(T0, "a"), bens, annas, usb(T0, "a")], known: vec![("usb", vec![2])] }));
        assert!(changed(&r.heard()).is_empty(), "once a second");
        r.pass(1);
        let all: Vec<_> = changed(&r.heard()).into_iter().map(|c| (c.id, c.what, c.count)).collect();
        assert_eq!(all, [(1, "a".into(), 2), (3, "anna's".into(), 1)]);
        r.pass(1);
        r.say(ToService::Changes { request: 1, area: Some(Area::Usb), by: None, before: None });
        r.say(ToService::Changers { request: 2 });
        let l = r.saved();
        assert_eq!((l.last_change, l.known["usb"].as_slice()), (3, &[2u8][..]), "saved before it is asked for");
        assert_eq!(r.disk.changes(Some("anna"), None, None, None).unwrap().len(), 2);
        let asked = |viewer: &str, area, before| {
            let unsaved = [(4, "ben"), (3, "anna"), (9, "anna")].map(|(id, owner)| ChangeRow { change: Change { id, what: "new".into(), ..r.disk.changes(Some("anna"), None, None, None).unwrap()[0].clone() }, owner: Some(owner.into()) });
            let q = Query::Changes { request: 1, viewer: Some(viewer.into()), area, by: None, before, unsaved: unsaved.into() };
            let ToUi::Changes { rows, .. } = answer(&r.disk, q, T0) else { panic!() };
            rows.into_iter().map(|c| (c.id, c.what)).collect::<Vec<_>>()
        };
        let (new, a) = (|id| (id, "new".to_string()), (1, "a".to_string()));
        assert_eq!(asked("anna", None, None), [new(9), new(3), a.clone()], "what is not saved yet is in the answer");
        assert_eq!(asked("anna", Some(Area::Usb), Some(9)), [new(3), a]);
        assert_eq!(asked("anna", Some(Area::Files), None), []);
        r.input(Input::Changes(Look { seen: vec![usb(T0 + 2, "a")], known: vec![] }));
        r.say(ToService::ClearHistory);
        r.pass(12);
        r.saved();
        assert!(changed(&r.heard()).is_empty(), "nothing comes back after history is deleted");
    }

    #[test]
    fn either_switch_ends_watching_and_forgets_how_things_were() {
        let mut r = Rig::new(Loaded::default());
        let orders = |r: &Rig| r.orders.try_iter().map(|o| matches!(o, Order::Watch(k) if k.is_empty())).collect::<Vec<_>>();
        assert_eq!(orders(&r), [true]);
        r.input(Input::Changes(Look { seen: vec![usb(T0, "before")], known: vec![("usb", vec![1])] }));
        r.say(ToService::SetTracking(false));
        assert_eq!(orders(&r), [false]);
        let h = r.heard();
        assert!(h.contains(&ToUi::TrackingChanged(false)) && changed(&h).len() == 1, "what came before is kept");
        r.input(Input::Changes(Look { seen: vec![usb(T0, "late")], known: vec![("usb", vec![2])] }));
        r.say(ToService::SetRecording(false));
        r.pass(12);
        assert!(changed(&r.heard()).is_empty() && orders(&r).is_empty());
        let l = r.saved();
        assert!(l.known.is_empty() && !l.tracking && l.last_change == 1);
        let mut r = r.restart();
        assert!(matches!(r.heard()[0], ToUi::Welcome { recording: false, tracking: false, .. }) && orders(&r).is_empty());
        r.say(ToService::SetTracking(true));
        assert!(orders(&r).is_empty(), "not without recording");
        r.say(ToService::SetRecording(true));
        assert_eq!(orders(&r), [true]);
    }

    #[test]
    fn the_threads_run_answer_queries_and_stop_cleanly() {
        let dir = TempDir::new("engine");
        let db = dir.0.join("orcawire.db");
        let exe = dir.0.join("broken.exe");
        std::fs::write(&exe, "x").unwrap();
        let wall = Arc::new(Mutex::new(vec![]));
        let (sink, rx) = channel();
        let parts = Parts {
            capture: Box::new(FakeCapture(0)),
            firewall: Box::new(FakeWall(wall.clone())),
            identify: Arc::new(FakeIds),
            geo: Box::new(NoGeo),
            probe: Box::new(FakeProbe),
            changes: Box::new(FakePc::default()),
            viewer: Box::new(|| None),
            undo: Box::new(FakeUndo),
        };
        let cfg = Config { db: db.clone(), start_in_monitor: false, env: Env { boot: 1, utc_offset: || 0 }, on_stall: || panic!("stalled") };
        let h = start(cfg, sink.clone(), rx, parts);
        let ui = Outbox::new(1);
        let say = |msg| assert!(sink.send(Input::Command { client: 1, msg }));
        sink.send(Input::Connected(ui.clone()));
        say(ToService::Hello { protocol: PROTOCOL });
        say(ToService::SetMode(Mode::Ask));
        sink.dropped(Dropped { path: exe.to_str().unwrap().into(), remote: "1.1.1.1:443".parse().unwrap(), host: None, inbound: false });
        std::thread::sleep(Duration::from_millis(2_300));
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        say(ToService::Usage { request: 4, by: Dimension::Country, from: now - 60, to: now + 60 });
        std::thread::sleep(Duration::from_millis(500));
        let heard = ui.drain();
        assert_eq!(prompts(&heard).len(), 1, "{heard:?}");
        let us = heard.iter().find_map(|m| if let ToUi::Usage { request: 4, rows } = m { rows.first() } else { None }).expect("usage");
        assert_eq!((us.key.as_str(), us.bytes.down, us.apps.len()), ("US", 700, 1), "{heard:?}");
        sink.stop();
        h.join().unwrap();
        let wall = wall.lock().unwrap();
        assert!(wall.iter().flatten().any(|p| p.mode == Mode::Ask));
        assert!(wall.last().unwrap().is_none(), "filters are removed at shutdown");
        let l = Store::open(&db).unwrap().load().unwrap();
        assert_eq!((l.profiles[0].mode, l.prompts.len(), l.apps.len()), (Mode::Ask, 1, 2));
    }

    struct FakeTrace;
    impl Identify for FakeTrace {
        fn identify(&self, path: &str) -> Result<Identity, String> {
            Ok(unverified(path))
        }
        fn trace(&self, path: &str) -> Trace {
            assert!(!path.contains("hostile"));
            // Longer than the loop may ever be kept waiting.
            std::thread::sleep(Duration::from_millis(1_500));
            Trace { file: FileFacts { size: 5, ..FileFacts::default() }, ..Trace::default() }
        }
        fn started_by(&self, _: &str) -> Option<String> {
            Some("Explorer".into())
        }
    }

    /// The database says off, with Ask saved. An install starts in Don't ask with the firewall on.
    #[test]
    fn an_install_starts_monitoring_and_slow_traces_hold_nothing_up() {
        let dir = TempDir::new("mark");
        let db = dir.0.join("orcawire.db");
        let saved = [Write::Profile(Profile { id: 1, name: "Default".into() }, Mode::Ask), Write::Setting("firewall", "off".into())];
        Store::open(&db).unwrap().apply(&saved).unwrap();
        for (start_in_monitor, want) in [(false, (false, Mode::Ask)), (true, (true, Mode::Monitor)), (false, (true, Mode::Monitor))] {
            let (sink, rx) = channel();
            let wall = Arc::new(Mutex::new(vec![]));
            let parts = Parts {
                capture: Box::new(FakeCapture(0)),
                firewall: Box::new(FakeWall(wall.clone())),
                identify: Arc::new(FakeTrace),
                geo: Box::new(NoGeo),
                probe: Box::new(FakeProbe),
                changes: Box::new(FakePc::default()),
                viewer: Box::new(|| None),
                undo: Box::new(FakeUndo),
            };
            let cfg = Config { db: db.clone(), start_in_monitor, env: Env { boot: 1, utc_offset: || 0 }, on_stall: || panic!("stalled") };
            let h = start(cfg, sink.clone(), rx, parts);
            let ui = Outbox::new(1);
            sink.send(Input::Connected(ui.clone()));
            let say = |msg| assert!(sink.send(Input::Command { client: 1, msg }));
            say(ToService::Hello { protocol: PROTOCOL });
            std::thread::sleep(Duration::from_millis(400));
            let mut heard = ui.drain();
            for _ in 0..50 {
                if heard.is_empty() {
                    std::thread::sleep(Duration::from_millis(100)); // A busy PC.
                    heard = ui.drain();
                }
            }
            assert!(matches!(heard[0], ToUi::Welcome { firewall, mode, .. } if (firewall, mode) == want), "{:?}", heard[0]);
            assert!(wall.lock().unwrap().iter().flatten().all(|p| p.mode == Mode::Monitor));
            if want == (true, Mode::Monitor) && !start_in_monitor {
                let app = heard.iter().find_map(|m| if let ToUi::Welcome { apps, .. } = m { apps.first().map(|a| a.id) } else { None }).unwrap();
                sink.dropped(Dropped { path: r"C:\hostile.exe".into(), remote: "1.1.1.1:443".parse().unwrap(), host: None, inbound: false });
                say(ToService::Trace { request: 3, app });
                say(ToService::SetFirewall(false));
                std::thread::sleep(Duration::from_millis(500));
                let heard = ui.drain();
                assert!(heard.contains(&ToUi::FirewallChanged(false)) && !heard.iter().any(|m| matches!(m, ToUi::Trace { .. })));
                std::thread::sleep(Duration::from_millis(1_500));
                assert!(ui.drain().iter().any(|m| matches!(m, ToUi::Trace { request: 3, trace } if trace.file.size == 5)));
            }
            sink.stop();
            h.join().unwrap();
        }
    }
}
