//! Messages between the OrcaWire service and its interface: length-prefixed postcard frames.
pub mod setup;

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::net::IpAddr;

pub const PIPE_NAME: &str = r"\\.\pipe\orcawire.v1";
pub const PROTOCOL: u16 = 6;
/// Upper bound for one frame, checked before allocating: the peer's length is not trusted.
pub const MAX_FRAME: usize = 4 << 20;

/// Stable for one database; an app is identified by its path, not its process id.
pub type AppId = u32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mode {
    /// Count traffic and block nothing except apps the user blocked.
    Monitor,
    /// Hold back apps without a rule and ask.
    Ask,
    /// Block everything except loopback.
    BlockAll,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Rule {
    Unset,
    Allow,
    Block,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Lifetime {
    Always,
    UntilRestart,
    Minutes(u32),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AppInfo {
    pub id: AppId,
    pub path: String,
    pub name: String,
    /// Authenticode signer, only when the signature verified.
    pub publisher: Option<String>,
    pub rule: Rule,
    /// When a temporary rule ends: a Unix time, or 0 for the next restart.
    pub until: Option<i64>,
    /// False until the file's signature has been looked at.
    pub checked: bool,
    pub first_seen: i64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bytes {
    pub down: u64,
    pub up: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Tick {
    pub unix_ms: i64,
    pub total: Bytes,
    /// Only apps that moved data during this tick.
    pub apps: Vec<(AppId, Bytes)>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Remote {
    pub addr: IpAddr,
    pub port: u16,
    pub host: Option<String>,
    /// ISO 3166-1 alpha-2, uppercase.
    pub country: Option<[u8; 2]>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Prompt {
    pub id: u64,
    pub app: AppInfo,
    pub remote: Remote,
    pub inbound: bool,
    pub attempts: u32,
    /// Name of the program that started it, when it was still running to be asked.
    pub started_by: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Dimension {
    App,
    Host,
    Country,
    /// Remote port, shown as a traffic type.
    Port,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UsageRow {
    /// App id, host name or address, two-letter country code, or port number.
    pub key: String,
    pub bytes: Bytes,
    /// Who the traffic belongs to, most first. Empty when the row is an app itself.
    pub apps: Vec<(AppId, Bytes)>,
    /// Apps left out of `apps`.
    pub more: u32,
}

pub type ProfileId = u32;

/// A named set of rules with its own mode. The firewall switch is shared by all of them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub id: ProfileId,
    pub name: String,
}

/// Where an app comes from: facts for the user to judge, never a verdict.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Trace {
    pub file: FileFacts,
    /// Its processes running now, newest first.
    pub running: Vec<Running>,
    /// Remembered starts, newest first, for programs that have already ended.
    pub launches: Vec<Launch>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FileFacts {
    pub description: Option<String>,
    pub company: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub created: Option<i64>,
    pub modified: Option<i64>,
    pub size: u64,
    pub sha256: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Running {
    pub pid: u32,
    pub started: i64,
    pub user: Option<String>,
    /// Windows services inside the process: short name and display name.
    pub services: Vec<(String, String)>,
    /// Ports it accepts connections on; true for UDP.
    pub listening: Vec<(u16, bool)>,
    /// The program that started it, then the one that started that, and so on.
    pub parents: Vec<Parent>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Parent {
    pub pid: u32,
    pub name: String,
    pub path: Option<String>,
    /// Set when this program has a page of its own.
    pub app: Option<AppId>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Launch {
    pub at: i64,
    pub parents: Vec<Parent>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlertKind {
    FirstActivity,
    /// The file at a known path changed its contents or signer.
    AppChanged,
    DnsChanged,
    ProxyChanged,
    NewDevice,
    PlanThreshold,
    Blocked,
    ServiceProblem,
    /// Another program tried to stop or change OrcaWire.
    Tampering,
    /// The user changed the switch, the mode or the profile. Kept so that a change nobody remembers can be looked up.
    Switched,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub id: i64,
    pub at: i64,
    pub kind: AlertKind,
    pub app: Option<AppId>,
    pub detail: String,
    pub read: bool,
}

/// A connection OrcaWire dropped, with the reason, so no block is silent.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BlockedRow {
    pub at: i64,
    pub app: AppId,
    pub remote: Remote,
    pub reason: BlockReason,
    pub count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockReason {
    UserRule,
    AwaitingAnswer,
    BlockAll,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Device {
    pub addr: IpAddr,
    pub mac: [u8; 6],
    pub name: Option<String>,
    pub first_seen: i64,
    pub last_seen: i64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    /// 0 turns the plan off.
    pub limit: u64,
    /// Day of the month the period starts, 1 to 28.
    pub reset_day: u8,
}

/// What kind of thing on the PC changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Area {
    Files,
    Registry,
    Services,
    /// What starts by itself: registry entries, startup folders and scheduled tasks.
    Startup,
    /// Sign-ins, and changes to the accounts of this PC.
    Accounts,
    Usb,
    Programs,
}

impl Area {
    pub const ALL: [Area; 7] = [Area::Files, Area::Registry, Area::Services, Area::Startup, Area::Accounts, Area::Usb, Area::Programs];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Action {
    /// A file, value, service, startup entry, account or program that is new, or a device plugged in.
    Added,
    Changed,
    Removed,
    Renamed,
    /// Moved to the Recycle Bin.
    Recycled,
    Started,
    Stopped,
    SignedIn,
    Unlocked,
    SignInFailed,
    /// Something happened here that OrcaWire could not keep up with.
    Missed,
}

impl Action {
    pub const ALL: [Action; 11] = [
        Action::Added, Action::Changed, Action::Removed, Action::Renamed, Action::Recycled, Action::Started, Action::Stopped,
        Action::SignedIn, Action::Unlocked, Action::SignInFailed, Action::Missed,
    ];
}

/// Who made a change. Never a guess: when more than one program fits, it is `Unknown`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Actor {
    Program { name: String, path: String },
    /// Windows named a process that had ended before OrcaWire could ask what it was.
    Ended,
    /// Windows can tell for changes of this kind, but did not for this one.
    Unknown,
    /// Windows does not report it for changes of this kind.
    NotReported,
}

/// Something that changed on the PC. Repeats within a few minutes are one row with a higher `count`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Change {
    /// Higher is newer. A row sent again with the same id replaces the earlier one.
    pub id: i64,
    /// Unix seconds.
    pub first: i64,
    pub last: i64,
    pub count: u32,
    pub area: Area,
    pub action: Action,
    /// The name of what changed.
    pub what: String,
    /// Where it is: a path, a registry key, an id.
    pub place: String,
    pub before: Option<String>,
    pub after: Option<String>,
    pub actor: Actor,
    /// It happened while OrcaWire was not watching. `first` is then when it was found.
    pub earlier: bool,
    /// `place` is a folder, and the row stands for `count` changes to files in it.
    pub many: bool,
    /// The user had OrcaWire undo it, and it did not happen again since.
    pub undone: bool,
}

/// What undoes a change. It follows from the row alone, so the window offers only what the service would do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fix {
    /// Delete the registry value that was added.
    Value,
    /// Write the number that was there before.
    Number,
    Certificate,
    /// Turned off, not deleted: what a task holds can't always be written again.
    Task,
    /// A file in the startup folder of all users.
    StartupFile,
    ServiceOff,
    /// Write the start type that was there before.
    ServiceStart,
    StartService,
    StopService,
    /// From here on the window does it, with no more rights than the user has.
    Recycle,
    MoveBack,
    Restore,
}

impl Fix {
    pub fn by_window(self) -> bool {
        matches!(self, Self::Recycle | Self::MoveBack | Self::Restore)
    }
}

/// How a service starts, in the words of its row, with the number Windows has for it.
pub const SERVICE_STARTS: [(&str, u32); 3] = [("starts automatically", 2), ("starts when needed", 3), ("turned off", 4)];

/// How a service started before and after, if that is all that changed and both can be set.
pub fn service_starts(c: &Change) -> Option<(u32, u32)> {
    let (before, after) = (c.before.as_deref()?, c.after.as_deref()?);
    if before.starts_with("Driver") {
        return None;
    }
    let all = || SERVICE_STARTS.iter();
    all().flat_map(|b| all().map(move |a| (b, a))).find(|(b, a)| b.1 != a.1 && before.contains(b.0) && before.replacen(b.0, a.0, 1) == after).map(|(b, a)| (b.1, a.1))
}

impl Change {
    /// `None` when it can't be undone, or not without guessing.
    pub fn fix(&self) -> Option<Fix> {
        if self.many || self.undone {
            return None;
        }
        let (after, place) = (self.after.as_deref().unwrap_or_default(), self.place.to_lowercase());
        let registry = place.starts_with(r"hklm\") || place.starts_with(r"hkcu\");
        let number = |s: &Option<String>| s.as_ref().is_some_and(|s| s.parse::<u32>().is_ok());
        Some(match (self.area, self.action) {
            (Area::Registry, Action::Added) if place.contains(r"\systemcertificates\root\certificates\") => Fix::Certificate,
            (Area::Registry | Area::Startup, Action::Added) if registry => Fix::Value,
            (Area::Registry, Action::Changed) if registry && number(&self.before) && number(&self.after) => Fix::Number,
            (Area::Startup, Action::Added) if place.starts_with(r"task scheduler\") => Fix::Task,
            (Area::Startup, Action::Added) if place.contains(r"\appdata\roaming\") => Fix::Recycle,
            (Area::Startup, Action::Added) => Fix::StartupFile,
            (Area::Services, Action::Added) if !after.starts_with("Driver") && !after.contains("turned off") => Fix::ServiceOff,
            (Area::Services, Action::Changed) if service_starts(self).is_some() => Fix::ServiceStart,
            (Area::Services, Action::Stopped) => Fix::StartService,
            (Area::Services, Action::Started) => Fix::StopService,
            (Area::Files, Action::Added) => Fix::Recycle,
            (Area::Files, Action::Renamed) if self.before.is_some() => Fix::MoveBack,
            (Area::Files, Action::Recycled) => Fix::Restore,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum How {
    Undo,
    /// Takes the undoing back. Possible until the service stops.
    Back,
    /// The window did it itself (or took it back, if false). The service only keeps that in the row.
    Done(bool),
}

/// What one program changed, over everything that is kept.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Changer {
    pub name: String,
    pub path: String,
    /// Unix seconds.
    pub last: i64,
    /// Only areas it changed something in.
    pub counts: Vec<(Area, u64)>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ToService {
    /// The only message the public pipe answers: start the window, or show the one that runs. `quiet` leaves it hidden.
    Open { quiet: bool },
    /// The user is closing the window, so it must not be opened again.
    Leaving,
    Hello { protocol: u16 },
    SetMode(Mode),
    SetRule { app: AppId, rule: Rule, lifetime: Lifetime },
    /// Answers the prompt the user saw. Ignored if the app has changed since.
    Answer { prompt: u64, rule: Rule, lifetime: Lifetime },
    History { request: u32, from: i64, to: i64, buckets: u16, app: Option<AppId> },
    Remotes { request: u32, app: AppId, from: i64, to: i64 },
    Usage { request: u32, by: Dimension, from: i64, to: i64 },
    Alerts { request: u32, before: Option<i64> },
    MarkAlertsRead,
    Blocked { request: u32 },
    Devices { request: u32, scan: bool },
    SetPlan(Plan),
    /// Off removes every filter, blocks included. Rules and mode are kept for when it is on again.
    SetFirewall(bool),
    /// Off stops writing traffic history, blocked connections and first connections. Rules, requests and live figures go on.
    SetRecording(bool),
    /// Allows every app already seen that has a verified publisher and no rule.
    AllowSeen,
    /// Brings in its rules and its mode.
    UseProfile(ProfileId),
    /// Starts as a copy of the one in use, and is switched to. Names: 1 to 40 characters, no two alike.
    AddProfile { name: String },
    RenameProfile { id: ProfileId, name: String },
    /// Refused for the one in use.
    RemoveProfile(ProfileId),
    Trace { request: u32, app: AppId },
    ClearHistory,
    /// Off stops watching for changes to the PC. What was kept stays.
    SetTracking(bool),
    /// Newest first. `by` is the path of a program, and `before` the id of a change, for paging.
    Changes { request: u32, area: Option<Area>, by: Option<String>, before: Option<i64> },
    Changers { request: u32 },
    /// Only the id: what to do comes from the service's own row.
    Undo { change: i64, how: How },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ToUi {
    /// The answer to `Open`: the process that has the window now.
    Opened { pid: u32 },
    /// Bring the window to the front.
    Show,
    Welcome { protocol: u16, firewall: bool, mode: Mode, recording: bool, tracking: bool, apps: Vec<AppInfo> },
    Tick(Tick),
    App(AppInfo),
    ModeChanged(Mode),
    Prompt(Prompt),
    PromptClosed(u64),
    History { request: u32, buckets: Vec<Bytes> },
    Remotes { request: u32, rows: Vec<(Remote, Bytes)> },
    FirewallChanged(bool),
    RecordingChanged(bool),
    Profiles { list: Vec<Profile>, current: ProfileId },
    /// How many apps `AllowSeen` allowed.
    SeenAllowed(u32),
    Trace { request: u32, trace: Trace },
    /// Sent as it happens, at most once a second for one app, address and port. `count` is what came
    /// since the last one, so counts add up. A `Blocked` list already contains every `NewBlocked`
    /// that came before it: replace what was added up with the list, then go on adding. While
    /// recording is off these are still sent, but no list contains them. With very many addresses at
    /// once, the rest are summed per app under one of them.
    NewBlocked(BlockedRow),
    Usage { request: u32, rows: Vec<UsageRow> },
    Alerts { request: u32, rows: Vec<Alert> },
    NewAlert(Alert),
    Blocked { request: u32, rows: Vec<BlockedRow> },
    Devices { request: u32, rows: Vec<Device> },
    Plan { plan: Plan, used: u64 },
    HistoryCleared,
    Error(String),
    TrackingChanged(bool),
    /// As they happen, at most once a second. Each replaces the row with its id.
    Changed(Vec<Change>),
    Changes { request: u32, rows: Vec<Change> },
    Changers { request: u32, rows: Vec<Changer> },
    /// The answer to `Undo`. `back` says that it can be taken back. The row itself comes with `Changed`.
    Undone { change: i64, how: How, result: Result<Option<String>, String>, back: bool },
}

pub fn write_frame<T: Serialize>(w: &mut impl Write, msg: &T) -> io::Result<()> {
    let body = postcard::to_stdvec(msg).map_err(invalid)?;
    if body.len() > MAX_FRAME {
        return Err(invalid("frame too large"));
    }
    w.write_all(&(body.len() as u32).to_le_bytes())?;
    w.write_all(&body)
}

pub fn read_frame<T: DeserializeOwned>(r: &mut impl Read) -> io::Result<T> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(invalid("frame too large"));
    }
    let mut body = vec![0; len];
    r.read_exact(&mut body)?;
    postcard::from_bytes(&body).map_err(invalid)
}

fn invalid(e: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip() {
        let msg = ToUi::Tick(Tick {
            unix_ms: 1_700_000_000_000,
            total: Bytes { down: 5_000_000_000, up: 12 },
            apps: vec![(7, Bytes { down: 1, up: 2 })],
        });
        let mut buf = Vec::new();
        write_frame(&mut buf, &msg).unwrap();
        write_frame(&mut buf, &ToUi::PromptClosed(9)).unwrap();
        let mut r = &buf[..];
        assert_eq!(read_frame::<ToUi>(&mut r).unwrap(), msg);
        assert_eq!(read_frame::<ToUi>(&mut r).unwrap(), ToUi::PromptClosed(9));
    }

    #[test]
    fn numbers_of_areas_and_actions_match_their_order() {
        assert!(Area::ALL.iter().enumerate().all(|(i, a)| *a as usize == i));
        assert!(Action::ALL.iter().enumerate().all(|(i, a)| *a as usize == i));
    }

    #[test]
    fn only_what_can_be_undone_safely_is_offered() {
        use {Action::*, Area::*};
        const RUN: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
        const START: &str = r"Microsoft\Windows\Start Menu\Programs\Startup\x.lnk";
        let fix = |area, action, place: &str, before: Option<&str>, after: Option<&str>| Change {
            id: 1, first: 0, last: 0, count: 1, area, action, what: "x".into(), place: place.into(), before: before.map(Into::into), after: after.map(Into::into),
            actor: Actor::Unknown, earlier: false, many: false, undone: false,
        };
        let c = fix(Startup, Added, RUN, None, Some("x.exe"));
        assert_eq!(c.fix(), Some(Fix::Value));
        assert_eq!([Change { many: true, ..c.clone() }.fix(), Change { undone: true, ..c }.fix()], [None, None]);
        let service = r"HKLM\SYSTEM\CurrentControlSet\Services\x";
        for (area, action, place, before, after, want) in [
            (Startup, Added, r"Task Scheduler\A\x", None, None, Some(Fix::Task)),
            (Startup, Added, &*format!(r"C:\ProgramData\{START}"), None, None, Some(Fix::StartupFile)),
            (Startup, Added, &*format!(r"C:\Users\a\AppData\Roaming\{START}"), None, None, Some(Fix::Recycle)),
            (Startup, Removed, RUN, Some("x.exe"), None, None),
            (Registry, Added, r"HKLM\SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates\AB", None, None, Some(Fix::Certificate)),
            (Registry, Changed, r"HKLM\x", Some("1"), Some("0"), Some(Fix::Number)),
            (Registry, Changed, r"HKLM\x", Some("a.exe"), Some("b.exe"), None),
            (Registry, Changed, r"HKLM\x", None, Some("Its new value isn't shown"), None),
            (Services, Added, service, None, Some("x.exe, starts automatically"), Some(Fix::ServiceOff)),
            (Services, Added, service, None, Some("Driver, x.sys, starts when needed"), None),
            (Services, Changed, service, Some("x.exe, starts automatically, runs as a"), Some("x.exe, turned off, runs as a"), Some(Fix::ServiceStart)),
            (Services, Changed, service, Some("x.exe, starts automatically"), Some("y.exe, turned off"), None),
            (Services, Changed, service, Some("Driver, x.sys, starts automatically"), Some("Driver, x.sys, turned off"), None),
            (Services, Stopped, service, None, None, Some(Fix::StartService)),
            (Files, Renamed, r"C:\b", None, None, None),
            (Files, Renamed, r"C:\b", Some(r"C:\a"), None, Some(Fix::MoveBack)),
            (Files, Removed, r"C:\b", None, None, None),
            (Files, Changed, r"C:\b", None, None, None),
            (Usb, Added, "x", None, None, None),
            (Programs, Added, r"HKLM\x", None, None, None),
        ] {
            assert_eq!(fix(area, action, place, before, after).fix(), want, "{area:?} {action:?} {place} {after:?}");
        }
        assert_eq!(service_starts(&fix(Services, Changed, service, Some("x, starts automatically"), Some("x, turned off"))), Some((2, 4)));
    }

    #[test]
    fn hostile_length_is_refused() {
        let bytes = u32::MAX.to_le_bytes();
        assert_eq!(read_frame::<ToUi>(&mut &bytes[..]).unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn truncated_frame_is_an_error() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &ToService::SetMode(Mode::Ask)).unwrap();
        buf.pop();
        assert!(read_frame::<ToService>(&mut &buf[..]).is_err());
    }
}
