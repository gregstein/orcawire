//! What changed on the PC, apart from how Windows is asked: comparing two readings, waiting until a
//! file has settled, finding the program behind a change, and folding repeats into few rows.
//! Nothing here touches Windows, so all of it can be tested anywhere.
use orcawire_proto::{Action, Actor, Area, Change};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

/// Longest text of a value that is kept, in characters. With `MAX_PATH` it keeps a page of rows within one message.
const MAX_TEXT: usize = 300;
const MAX_PATH: usize = 600;
/// A file counts as changed once this has passed without it being put back or taken away again.
/// The names of programs arrive late too, by up to two seconds.
const SETTLE_MS: i64 = 3_000;
/// Files waiting to settle. More at once are only reported as missed.
const MAX_PENDING: usize = 5_000;
/// How far apart a change and the program's own trace of it may be.
const APART_MS: i64 = 6_000;
const MAX_TOUCHES: usize = 50_000;
/// Repeats within this many seconds are one row.
const FOLD: i64 = 600;
/// A burst ends after this many quiet seconds.
const BURST: i64 = 60;
/// Files of one folder shown one by one in a burst; further ones share a row.
const PER_FOLDER: u32 = 10;
/// The same for everything under one watched folder.
const PER_ROOT: u32 = 60;
/// New rows an area may start in a minute.
const PER_MINUTE: u32 = 200;

// ---- What is reported ----

/// One change, as it was noticed.
#[derive(Clone, Debug, PartialEq)]
pub struct Seen {
    pub at_ms: i64,
    pub area: Area,
    pub action: Action,
    pub what: String,
    pub place: String,
    pub before: Option<String>,
    pub after: Option<String>,
    pub actor: Actor,
    pub earlier: bool,
    /// The SID of the only user who may see it. `None` is for everyone who uses the PC.
    pub owner: Option<String>,
    /// For files: the watched folder they are in.
    pub root: String,
}

impl Seen {
    pub fn new(at_ms: i64, area: Area, action: Action, what: &str, place: &str) -> Self {
        Self {
            at_ms,
            area,
            action,
            what: what.into(),
            place: place.into(),
            before: None,
            after: None,
            actor: Actor::NotReported,
            earlier: false,
            owner: None,
            root: String::new(),
        }
    }
}

/// A change as it is kept.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub change: Change,
    pub owner: Option<String>,
}

impl Row {
    /// Whether the user with this SID may see it.
    pub fn shown_to(&self, viewer: Option<&str>) -> bool {
        self.owner.is_none() || self.owner.as_deref() == viewer
    }
}

// ---- Comparing two readings ----

/// How a registry value was last written, to find the program that did.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Written {
    pub name: String,
    pub kind: u32,
    pub size: u32,
}

/// How to find the program behind a change to an item.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Hint {
    /// Windows does not say.
    None,
    Value(Written),
    /// The item is the file at its place.
    File,
}

/// Something that is there now: a value, a service, a program, a device.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Item {
    pub area: Area,
    pub what: String,
    pub place: String,
    /// As shown. It may leave things out, so `mark` decides whether something changed.
    pub value: Option<String>,
    pub mark: u64,
    /// Items of a scope that could not be read this time are not taken for removed.
    pub scope: String,
    pub owner: Option<String>,
    pub hint: Hint,
}

/// All items of one kind, by something that stays the same for each.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Reading {
    /// The scopes that could be read.
    pub scopes: BTreeSet<String>,
    pub items: BTreeMap<String, Item>,
    /// Keys, folders and files Windows refused to open, by the start of the keys of their items. `mark` counts how
    /// often in a row.
    pub refused: BTreeMap<String, Item>,
}

/// Refused this often in a row, it is worth a row: a file that is being written is free again by then.
const REFUSED: u64 = 3;

impl Reading {
    pub fn refuse(&mut self, key: String, area: Area, place: &str, scope: &str, owner: Option<&str>) {
        let (what, place) = ("OrcaWire can't read a place it watches, so changes there are not listed".into(), place.into());
        self.refused.insert(key, Item { area, what, place, value: None, mark: 1, scope: scope.into(), owner: owner.map(Into::into), hint: Hint::None });
    }

    fn hides(&self, key: &str) -> bool {
        self.refused.keys().any(|r| key.strip_prefix(r.as_str()).is_some_and(|rest| rest.is_empty() || rest.starts_with(['|', '\\'])))
    }
}

/// What differs between `known` and `new`, which `known` then becomes. The first reading of a scope
/// is where watching starts, not a change. The second part says whether anything has to be saved.
pub fn compare(known: &mut Reading, mut new: Reading) -> (Vec<(Action, Item, Option<String>)>, bool) {
    let (mut out, mut differs) = (vec![], !known.refused.keys().eq(new.refused.keys()));
    for (key, r) in &mut new.refused {
        r.mark += known.refused.get(key).map_or(0, |k| k.mark).min(REFUSED);
        if r.mark == REFUSED {
            out.push((Action::Missed, r.clone(), None));
        }
    }
    for (key, item) in &new.items {
        match known.items.get(key) {
            Some(old) if old.mark != item.mark => out.push((Action::Changed, item.clone(), old.value.clone())),
            Some(old) => differs |= old != item,
            None if known.scopes.contains(&item.scope) && !known.hides(key) => out.push((Action::Added, item.clone(), None)),
            None => differs = true,
        }
    }
    let mut kept = BTreeMap::new();
    for (key, old) in std::mem::take(&mut known.items) {
        if new.items.contains_key(&key) {
            continue;
        }
        if new.scopes.contains(&old.scope) && !new.hides(&key) {
            let value = old.value.clone();
            out.push((Action::Removed, old, value));
        } else {
            kept.insert(key, old);
        }
    }
    differs |= !out.is_empty() || !new.scopes.is_subset(&known.scopes);
    known.items = new.items;
    known.items.extend(kept);
    known.refused = new.refused;
    known.scopes.extend(new.scopes);
    (out, differs)
}

/// Stands for contents too long or too private to keep.
pub fn mark(bytes: &[u8]) -> u64 {
    let d = Sha256::digest(bytes);
    u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
}

/// Cuts text to what is kept and shown, and drops what could disguise it.
pub fn short(text: &str) -> String {
    let hidden = |c: char| c.is_control() || matches!(c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}');
    let mut out: String = text.chars().filter(|c| !hidden(*c)).take(MAX_TEXT).collect();
    if text.chars().nth(MAX_TEXT).is_some() {
        out.push('…');
    }
    out
}

/// A registry value as text. What its name says is a secret is not read out.
pub fn value_text(name: &str, kind: u32, data: &[u8]) -> String {
    const SECRETS: [&str; 6] = ["password", "passwd", "pwd", "secret", "token", "credential"];
    let lower = name.to_lowercase();
    // "Parameters" is what a script of a policy is given.
    if (lower == "parameters" || SECRETS.iter().any(|s| lower.contains(s))) && !matches!(kind, 4 | 11) {
        return "(hidden)".into();
    }
    let text = || {
        let units: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&units)
    };
    match (kind, data.len()) {
        (1 | 2, _) => short(text().split('\0').next().unwrap_or_default()),
        (7, _) => short(&text().split('\0').filter(|s| !s.is_empty()).collect::<Vec<_>>().join("; ")),
        (4, 4..) => u32::from_le_bytes([data[0], data[1], data[2], data[3]]).to_string(),
        (11, 8..) => u64::from_le_bytes(std::array::from_fn(|i| data[i])).to_string(),
        (_, n) => {
            let start: Vec<String> = data.iter().take(8).map(|b| format!("{b:02x}")).collect();
            format!("{n} bytes: {}{}", start.join(" "), if n > 8 { " …" } else { "" })
        }
    }
}

/// The program in a command line. What it is given may hold passwords, so only that there is something is kept.
pub fn program_of(command: &str) -> String {
    let c = command.trim();
    let (program, rest) = if let Some(c) = c.strip_prefix('"') {
        c.split_once('"').unwrap_or((c, ""))
    } else if let Some((word, rest)) = c.split_once(' ').filter(|(w, _)| !w.contains(['\\', '/', ':', '%'])) {
        // Just a name. A path further on is something it is given.
        (word, rest)
    } else {
        // Without quotes a path may still have spaces in it. ASCII only, so positions stay the same.
        let lower = c.to_ascii_lowercase();
        let end = [".exe", ".com", ".bat", ".cmd", ".sys", ".dll", ".vbs", ".ps1"]
            .iter()
            .filter_map(|e| lower.match_indices(e).map(|(i, _)| i + e.len()).find(|&i| c[i..].is_empty() || c[i..].starts_with([' ', ','])))
            .min();
        c.split_at(end.or_else(|| c.find(' ')).unwrap_or(c.len()))
    };
    let program = short(program);
    if rest.trim().is_empty() { program } else { format!("{program} (with arguments)") }
}

// ---- Who did it ----

/// What a program was seen doing. Paths and names are lowercase.
#[derive(Clone, Debug, PartialEq)]
pub enum Deed {
    Made(String),
    Deleted(String),
    /// Windows may name the old path or the new one.
    Moved(String),
    /// Windows often leaves the key out.
    Set { key: Option<String>, name: String, kind: u32, size: u32 },
    Unset { key: Option<String>, name: String },
}

#[derive(Clone, Debug)]
pub struct Touch {
    pub at_ms: i64,
    pub deed: Deed,
    pub actor: Actor,
}

/// The last seconds of what programs did.
#[derive(Default)]
pub struct Traces {
    all: VecDeque<Touch>,
    /// When traces were lost. Around then, that only one program fits says nothing.
    lost: Vec<i64>,
}

impl Traces {
    pub fn add(&mut self, t: Touch) {
        if self.all.len() >= MAX_TOUCHES {
            let oldest = self.all.pop_front().map_or(0, |t| t.at_ms);
            if self.lost.last() != Some(&oldest) {
                self.lost.push(oldest);
            }
        }
        self.all.push_back(t);
    }

    pub fn lose(&mut self, at_ms: i64) {
        self.lost.push(at_ms);
    }

    pub fn forget(&mut self, now_ms: i64) {
        // Not quite in order, as each processor hands over its own.
        while self.all.front().is_some_and(|t| t.at_ms < now_ms - 4 * APART_MS) {
            self.all.pop_front();
        }
        self.lost.retain(|t| *t >= now_ms - 4 * APART_MS);
    }

    fn who(&self, at_ms: i64, fits: impl Fn(&Deed) -> bool) -> Actor {
        if self.lost.iter().any(|t| (t - at_ms).abs() <= APART_MS + 2_000) {
            return Actor::Unknown;
        }
        let mut found: Option<&Actor> = None;
        for t in self.all.iter().filter(|t| (t.at_ms - at_ms).abs() <= APART_MS && fits(&t.deed)) {
            match found {
                Some(a) if *a != t.actor => return Actor::Unknown,
                _ => found = Some(&t.actor),
            }
        }
        found.cloned().unwrap_or(Actor::Unknown)
    }

    /// `paths` are all names the file had.
    pub fn file(&self, at_ms: i64, paths: &[String]) -> Actor {
        self.who(at_ms, |d| matches!(d, Deed::Made(p) | Deed::Deleted(p) | Deed::Moved(p) if paths.contains(p)))
    }

    /// What was moved to the Recycle Bin and when, by the path it has there.
    pub fn recycled(&self) -> impl Iterator<Item = (i64, &str)> {
        self.all.iter().filter_map(|t| match &t.deed {
            Deed::Moved(p) if p.contains(r"\$recycle.bin\") => Some((t.at_ms, p.as_str())),
            _ => None,
        })
    }

    /// `place` is the key. When Windows left the key out, the name, type and size have to be the
    /// same, and only one program may have written such a value.
    pub fn value(&self, at_ms: i64, place: &str, w: &Written, gone: bool) -> Actor {
        let (name, place) = (w.name.to_lowercase(), place.to_lowercase());
        let under = place.split_once('\\').map_or("", |p| p.1);
        let same = |key: &Option<String>| key.as_ref().is_none_or(|k| !under.is_empty() && (k.ends_with(under) || under.ends_with(k.as_str())));
        self.who(at_ms, |d| match d {
            Deed::Set { key, name: n, kind, size } => !gone && *n == name && (*kind, *size) == (w.kind, w.size) && same(key),
            // Without the key it may be any value of that name: a key that is deleted whole leaves no trace.
            Deed::Unset { key, name: n } => gone && key.is_some() && *n == name && same(key),
            _ => false,
        })
    }
}

// ---- Files ----

/// What is left out of personal folders: what programs write for themselves while they work.
pub fn is_noise(path: &str) -> bool {
    let lower = path.to_lowercase();
    let name = lower.rsplit('\\').next().unwrap_or_default();
    const ENDS: [&str; 10] = [".tmp", ".temp", ".crdownload", ".part", ".partial", ".download", ".lock", ".lck", "-journal", "-wal"];
    const INSIDE: [&str; 7] = [r"\.git\", r"\node_modules\", r"\target\debug\", r"\target\release\", r"\__pycache__\", r"\.vs\", r"\$recycle.bin\"];
    name.is_empty()
        || name.starts_with("~$")
        || name.starts_with(".~")
        || matches!(name, "desktop.ini" | "thumbs.db")
        || ENDS.iter().any(|e| name.ends_with(e))
        // Files that Office and others write before they give them their name.
        || office_name(path.rsplit('\\').next().unwrap_or_default())
        || INSIDE.iter().any(|d| lower.contains(d))
}

/// Such as `4A0F31C0`. Only digits are more likely a date.
fn office_name(name: &str) -> bool {
    name.len() == 8 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F')) && name.bytes().any(|b| b.is_ascii_uppercase())
}

/// Files that run. Libraries are left out: an update brings them by the hundred.
pub fn is_program(path: &str) -> bool {
    let ext = path.rsplit('\\').next().and_then(|n| n.rsplit_once('.')).map_or(String::new(), |e| e.1.to_lowercase());
    matches!(ext.as_str(), "exe" | "com" | "scr" | "msi" | "bat" | "cmd" | "ps1" | "vbs" | "sys")
}

/// Folders where Windows and installers unpack, keep copies and clean up.
pub fn is_workshop(path: &str) -> bool {
    const INSIDE: [&str; 15] = [
        r"\temp\", r"\tmp\", r"\windows\winsxs\", r"\windows\servicing\", r"\windows\softwaredistribution\", r"\windows\cbstemp\",
        r"\windows\assembly\", r"\windows\uus\", r"\windows\installer\", r"\$windows.~bt\", r"\$recycle.bin\", r"\package cache\",
        r"\inetcache\", r"\system volume information\", r"\node_modules\",
    ];
    let lower = path.to_lowercase();
    INSIDE.iter().any(|d| lower.contains(d))
}

/// The records `ReadDirectoryChangesW` writes: how far to the next, what happened, the length of the name, the name.
pub fn notifications(mut b: &[u8]) -> Vec<(u32, String)> {
    let mut out = vec![];
    loop {
        let n = |at: usize| Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?) as usize);
        let (Some(next), Some(action), Some(len)) = (n(0), n(4), n(8)) else { return out };
        let Some(name) = len.checked_add(12).and_then(|end| b.get(12..end)) else { return out };
        let units: Vec<u16> = name.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        out.push((action as u32, String::from_utf16_lossy(&units)));
        match b.get(next..) {
            Some(rest) if next > 0 => b = rest,
            _ => return out,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum FileEvent {
    Added,
    Changed,
    Removed,
    /// From this path.
    Renamed(String),
    /// Put there by a move. Whether it replaced a file is not known.
    Moved,
}

#[derive(Clone, Debug)]
pub struct Pending {
    pub at_ms: i64,
    pub event: FileEvent,
    pub path: String,
    pub root: String,
    pub owner: Option<String>,
    /// Lowercase names the file had since it was first seen here.
    pub names: Vec<String>,
}

/// Holds file events back until they have settled. Saving a document is often a new file, a
/// deletion and a rename; what is left of that is one change.
#[derive(Default)]
pub struct Settler {
    files: HashMap<String, Pending>,
    pub missed: u32,
}

impl Settler {
    pub fn add(&mut self, at_ms: i64, path: &str, event: FileEvent, root: &str, owner: Option<&str>) {
        use FileEvent::*;
        if let Renamed(from) = &event {
            // Out of the way, to a name that is not shown: here the file is gone.
            if is_noise(path) && !is_noise(from) {
                return self.add(at_ms, from, Removed, root, owner);
            }
        }
        let key = path.to_lowercase();
        let mut names = vec![key.clone()];
        let (mut event, mut since) = (event, at_ms);
        if let Renamed(from) = &event {
            let old = from.to_lowercase();
            let before = self.files.remove(&old);
            names.push(old);
            let hidden = is_noise(from);
            match before {
                Some(b) => {
                    names.extend(b.names);
                    event = match b.event {
                        Added => Added,
                        Renamed(first) => Renamed(first),
                        _ if hidden => Added,
                        _ => event,
                    };
                }
                None if hidden => event = Added,
                None => {}
            }
        }
        if let Some(b) = self.files.remove(&key) {
            since = b.at_ms;
            event = match (b.event, event) {
                // Never there as far as anyone could tell.
                (Added, Removed) => return,
                (Added, _) => Added,
                (Removed, Removed) => Removed,
                (Removed, _) => Changed,
                (Renamed(from), Removed) => {
                    // What is gone is the file under its old name.
                    let key = from.to_lowercase();
                    names.extend(b.names);
                    if let Some(new) = self.files.get_mut(&key).filter(|p| p.event != Removed) {
                        // It was a copy of the old contents, and the new ones are there already.
                        new.event = Changed;
                        new.names.extend(names);
                        return;
                    }
                    self.files.insert(key, Pending { at_ms: since, event: Removed, path: from, root: root.into(), owner: owner.map(Into::into), names });
                    return;
                }
                (Renamed(from), _) => Renamed(from),
                (_, Removed) => Removed,
                (Changed | Moved, _) => Changed,
            };
            names.extend(b.names);
        }
        if self.files.len() >= MAX_PENDING {
            self.missed += 1;
            return;
        }
        names.sort();
        names.dedup();
        self.files.insert(key, Pending { at_ms: since, event, path: path.into(), root: root.into(), owner: owner.map(Into::into), names });
    }

    /// What has settled by now, oldest first. Hidden files had to be followed, as they may get a name.
    pub fn settled(&mut self, now_ms: i64) -> Vec<Pending> {
        // A clock that was set back must not hold them forever.
        let done = |p: &Pending| now_ms - p.at_ms >= SETTLE_MS || p.at_ms > now_ms + SETTLE_MS;
        let keys: Vec<String> = self.files.iter().filter(|(_, p)| done(p)).map(|(k, _)| k.clone()).collect();
        let mut out: Vec<Pending> = keys.iter().filter_map(|k| self.files.remove(k)).filter(|p| !is_noise(&p.path)).collect();
        out.sort_by(|a, b| a.at_ms.cmp(&b.at_ms).then_with(|| a.path.cmp(&b.path)));
        out
    }
}

/// The path a file in the Recycle Bin had, from the `$I` file next to it.
pub fn recycled_from(b: &[u8]) -> Option<String> {
    let version = i64::from_le_bytes(b.get(..8)?.try_into().ok()?);
    let text = match version {
        1 => b.get(24..)?,
        2 => {
            let n = u32::from_le_bytes(b.get(24..28)?.try_into().ok()?) as usize;
            b.get(28..28usize.checked_add(n.checked_mul(2)?)?)?
        }
        _ => return None,
    };
    let units: Vec<u16> = text.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0).collect();
    (!units.is_empty()).then(|| String::from_utf16_lossy(&units))
}

// ---- Sign-ins ----

fn field<'a>(xml: &'a str, from: &str, to: &str) -> Option<&'a str> {
    let rest = &xml[xml.find(from)? + from.len()..];
    Some(&rest[..rest.find(to)?])
}

fn plain(s: &str) -> String {
    short(&s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&"))
}

/// An event of the Security log, as XML, if it is about a person.
pub fn sign_in(xml: &str, at_ms: i64) -> Option<Seen> {
    let id: u32 = field(xml, "<EventID", "</EventID>")?.rsplit('>').next()?.trim().parse().ok()?;
    let data = |name: &str| {
        let v = field(xml, &format!("<Data Name='{name}'>"), "</Data>").or_else(|| field(xml, &format!("<Data Name=\"{name}\">"), "</Data>"))?;
        (!v.is_empty() && v != "-").then(|| plain(v))
    };
    let person = |sid: &Option<String>| sid.as_ref().is_some_and(|s| s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-1-"));
    let account = || data("TargetUserName").unwrap_or_else(|| "An account".into());
    let by = || data("SubjectUserName").filter(|n| !n.ends_with('$')).map(|n| format!("By {n}"));
    let seen = |action, what: &str, after: Option<String>| Some(Seen { after, ..Seen::new(at_ms, Area::Accounts, action, what, "") });
    let way = || {
        let from = data("IpAddress").filter(|a| a != "127.0.0.1" && a != "::1").map(|a| format!(" from {a}")).unwrap_or_default();
        match data("LogonType").as_deref() {
            Some("2" | "7" | "11" | "13") => Some("At this PC".to_string()),
            Some("10" | "12") => Some(format!("Remote Desktop{from}")),
            Some("3") => Some(format!("Over the network{from}")),
            _ => None,
        }
    };
    match id {
        4624 if person(&data("TargetUserSid")) => {
            let kind = data("LogonType")?;
            match kind.as_str() {
                "7" | "13" => seen(Action::Unlocked, &account(), way()),
                "2" | "10" | "11" | "12" => seen(Action::SignedIn, &account(), way()),
                _ => None,
            }
        }
        4625 => {
            // People type passwords into the name field by mistake, so a name nobody has is not kept.
            let known = data("SubStatus").is_none_or(|s| !s.eq_ignore_ascii_case("0xc0000064")) && data("Status").is_none_or(|s| !s.eq_ignore_ascii_case("0xc0000064"));
            let name = if known { account() } else { "A name that is not an account on this PC".into() };
            seen(Action::SignInFailed, &name, Some(way()?))
        }
        4720 => seen(Action::Added, &account(), by()),
        4726 => seen(Action::Removed, &account(), by()),
        4722 => seen(Action::Changed, &account(), Some(joined("Turned on", by()))),
        4725 => seen(Action::Changed, &account(), Some(joined("Turned off", by()))),
        4723 => seen(Action::Changed, &account(), Some("The user changed the password".into())),
        4724 => seen(Action::Changed, &account(), Some(joined("The password was reset", by()))),
        // Here the target is the group. The member comes as a SID, which the caller can name.
        4732 | 4733 => {
            let member = data("MemberSid")?;
            let text = if id == 4732 { "Added to the group" } else { "Removed from the group" };
            seen(Action::Changed, &member, Some(joined(&format!("{text} {}", account()), by())))
        }
        1102 => {
            let who = field(xml, "<SubjectUserName>", "</SubjectUserName>").map(|n| format!("By {}", plain(n)));
            seen(Action::Changed, "Windows security log", Some(joined("All its entries were deleted", who)))
        }
        _ => None,
    }
}

fn joined(text: &str, by: Option<String>) -> String {
    by.map_or(text.into(), |b| format!("{text}. {b}"))
}

// ---- Devices and tasks ----

/// Whether a device is worth a row of its own, by its id and the driver service it uses.
pub fn is_device(id: &str, service: &str) -> bool {
    let id = id.to_uppercase();
    let hub = id.contains("ROOT_HUB") || service.to_lowercase().starts_with("usbhub");
    // The parts of one device, and the cable end of a disk that is listed itself.
    let part = id.contains("&MI_") || matches!(service.to_lowercase().as_str(), "usbstor" | "uaspstor");
    !hub && !part && ["USB\\", "USBSTOR\\", "SCSI\\", "SD\\"].iter().any(|p| id.starts_with(p))
}

/// What a scheduled task runs, from its XML.
pub fn task_command(xml: &str) -> Option<String> {
    let actions = field(xml, "<Actions", "</Actions>")?;
    if let Some(c) = field(actions, "<Command>", "</Command>") {
        let args = field(actions, "<Arguments>", "</Arguments>").is_some_and(|a| !a.trim().is_empty());
        let c = plain(c);
        return Some(if args { format!("{} (with arguments)", c.trim_matches('"')) } else { c.trim_matches('"').into() });
    }
    field(actions, "<ClassId>", "</ClassId>").map(|c| format!("A part of Windows or a program, {}", plain(c)))
}

// ---- Folding into rows ----

#[derive(Default)]
struct Burst {
    last: i64,
    rows: u32,
    /// The row that the rest shares.
    shared: Option<i64>,
}

/// How many rows it may have, the folder, and what has to be the same for all.
type BurstKey = (u32, String, Action, Actor, Option<String>);

/// Turns what was seen into rows, few enough to read and to keep.
pub struct Ledger {
    next: i64,
    /// Rows that may still grow.
    open: HashMap<i64, Row>,
    by_key: HashMap<String, i64>,
    /// The newest row of each file, whoever changed it.
    by_file: HashMap<String, i64>,
    bursts: HashMap<BurstKey, Burst>,
    minute: (i64, HashMap<Area, u32>),
    dirty: BTreeSet<i64>,
}

impl Ledger {
    pub fn new(last_id: i64) -> Self {
        Self { next: last_id + 1, open: HashMap::new(), by_key: HashMap::new(), by_file: HashMap::new(), bursts: HashMap::new(), minute: (0, HashMap::new()), dirty: BTreeSet::new() }
    }

    /// History was deleted: nothing may come back by growing. Ids go on, so a window can't mix them up.
    pub fn clear(&mut self) {
        *self = Self::new(self.next - 1);
    }

    pub fn add(&mut self, mut s: Seen) {
        let at = s.at_ms.div_euclid(1_000);
        let path = |p: &str| p.chars().take(MAX_PATH).collect::<String>();
        (s.what, s.place) = (short(&s.what), path(&s.place));
        (s.before, s.after) = (s.before.as_deref().map(short), s.after.as_deref().map(short));
        if let Actor::Program { name, path: p } = &mut s.actor {
            (*name, *p) = (short(name), path(p));
        }
        if !s.root.is_empty() && s.action == Action::Changed && s.actor == Actor::Unknown {
            // A program goes on writing to a file it made. Who does is then only known for the first time.
            let known = self.by_file.get(&file_key(&s)).and_then(|id| self.open.get(id)).map(|r| (r.change.id, r.change.action));
            if let Some((id, action)) = known.filter(|k| !matches!(k.1, Action::Removed | Action::Recycled)) {
                if self.grow(id, at, None, action == Action::Changed) {
                    return;
                }
            }
        }
        if s.area == Area::Files && s.action != Action::Missed && !s.root.is_empty() {
            let folder = s.place.rsplit_once('\\').map_or("", |p| p.0).to_string();
            for (place, limit) in [(s.root.clone(), PER_ROOT), (folder, PER_FOLDER)] {
                let burst = (limit, place.to_lowercase(), s.action, s.actor.clone(), s.owner.clone());
                let b = self.bursts.entry(burst.clone()).or_default();
                if b.last + BURST < at {
                    *b = Burst::default();
                }
                b.last = b.last.max(at);
                if b.rows < limit {
                    continue;
                }
                if let Some(id) = b.shared {
                    if self.grow(id, at, None, true) {
                        return;
                    }
                }
                let what = place.rsplit('\\').next().unwrap_or_default().to_string();
                let id = self.open_row(Seen { what, place: place.clone(), before: None, after: None, ..s.clone() }, at, true);
                if let Some(b) = self.bursts.get_mut(&burst) {
                    b.shared = id;
                }
                return;
            }
        }
        let key = format!("{:?}|{:?}|{}|{:?}|{:?}|{}|{}", s.area, s.action, s.earlier, s.actor, s.owner, s.what.to_lowercase(), s.place.to_lowercase());
        if let Some(&id) = self.by_key.get(&key) {
            if self.grow(id, at, s.after.clone(), true) {
                return;
            }
        }
        let (file, area) = (file_key(&s), s.area);
        let counted = s.area == Area::Files && !s.root.is_empty();
        let bursts = counted.then(|| {
            let folder = s.place.rsplit_once('\\').map_or("", |p| p.0);
            [(PER_ROOT, s.root.as_str()), (PER_FOLDER, folder)].map(|(limit, p)| (limit, p.to_lowercase(), s.action, s.actor.clone(), s.owner.clone()))
        });
        let Some(id) = self.open_row(s, at, false) else { return };
        for b in bursts.into_iter().flatten() {
            if let Some(b) = self.bursts.get_mut(&b) {
                b.rows += 1;
            }
        }
        self.by_key.insert(key, id);
        if area == Area::Files {
            self.by_file.insert(file, id);
        }
    }

    fn grow(&mut self, id: i64, at: i64, after: Option<String>, count: bool) -> bool {
        let Some(r) = self.open.get_mut(&id).filter(|r| at - r.change.last <= FOLD && at - r.change.last >= -FOLD) else { return false };
        r.change.last = r.change.last.max(at);
        r.change.count = r.change.count.saturating_add(count as u32);
        r.change.undone &= !count; // It happened again.
        if after.is_some() {
            r.change.after = after;
        }
        self.dirty.insert(id);
        true
    }

    /// `None` when the area had its share for this minute. That is then a row itself.
    fn open_row(&mut self, mut s: Seen, at: i64, many: bool) -> Option<i64> {
        let minute = at.div_euclid(60);
        if self.minute.0 != minute {
            self.minute = (minute, HashMap::new());
        }
        let n = self.minute.1.entry(s.area).or_default();
        *n += 1;
        let over = *n > PER_MINUTE && s.action != Action::Missed;
        if over {
            s = Seen { owner: None, ..Seen::new(s.at_ms, s.area, Action::Missed, "More changes at once than OrcaWire keeps", "") };
            let key = format!("{:?}|over", s.area);
            if let Some(&id) = self.by_key.get(&key) {
                if self.grow(id, at, None, true) {
                    return None;
                }
            }
            self.by_key.insert(key, self.next);
        }
        let id = self.next;
        self.next += 1;
        let change = Change {
            id,
            first: at,
            last: at,
            count: 1,
            area: s.area,
            action: s.action,
            what: s.what,
            place: s.place,
            before: s.before,
            after: s.after,
            actor: s.actor,
            earlier: s.earlier,
            many,
            undone: false,
        };
        self.open.insert(id, Row { change, owner: s.owner });
        self.dirty.insert(id);
        (!over).then_some(id)
    }

    /// The row as it is now, if it may still grow.
    pub fn mark(&mut self, id: i64, undone: bool) -> Option<Row> {
        let r = self.open.get_mut(&id)?;
        r.change.undone = undone;
        Some(r.clone())
    }

    /// The newest id that was given.
    pub fn last(&self) -> i64 {
        self.next - 1
    }

    /// Rows that are new or grew since the last call, oldest first.
    pub fn take(&mut self, now: i64) -> Vec<Row> {
        let out = std::mem::take(&mut self.dirty).iter().filter_map(|id| self.open.get(id).cloned()).collect();
        let before = self.open.len();
        self.open.retain(|_, r| (now - r.change.last).abs() <= FOLD);
        if self.open.len() != before {
            let open: HashSet<i64> = self.open.keys().copied().collect();
            self.by_key.retain(|_, id| open.contains(id));
            self.by_file.retain(|_, id| open.contains(id));
            self.bursts.retain(|_, b| (now - b.last).abs() <= FOLD);
        }
        out
    }
}

fn file_key(s: &Seen) -> String {
    format!("{:?}|{}", s.owner, s.place.to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: i64 = 1_700_000_000_000;

    fn program(name: &str) -> Actor {
        Actor::Program { name: name.into(), path: format!(r"C:\{name}.exe") }
    }

    fn item(scope: &str, value: &str) -> Item {
        Item { area: Area::Startup, what: "x".into(), place: "p".into(), value: Some(value.into()), mark: mark(value.as_bytes()), scope: scope.into(), owner: None, hint: Hint::None }
    }

    fn reading(scopes: &[&str], items: &[(&str, Item)]) -> Reading {
        Reading { scopes: scopes.iter().map(|s| s.to_string()).collect(), items: items.iter().map(|(k, i)| (k.to_string(), i.clone())).collect(), refused: BTreeMap::new() }
    }

    #[test]
    fn the_first_reading_is_no_change_and_later_ones_are_compared() {
        let mut known = Reading::default();
        let (out, save) = compare(&mut known, reading(&["pc"], &[("a", item("pc", "1")), ("b", item("pc", "1"))]));
        assert!(out.is_empty() && save);
        let same = known.clone();
        assert_eq!(compare(&mut known, same), (vec![], false));
        let (out, save) = compare(&mut known, reading(&["pc"], &[("a", item("pc", "2")), ("c", item("pc", "3"))]));
        let out: Vec<_> = out.into_iter().map(|(a, i, before)| (a, i.value.unwrap(), before)).collect();
        assert!(save);
        assert_eq!(out, [(Action::Changed, "2".into(), Some("1".into())), (Action::Added, "3".into(), None), (Action::Removed, "1".into(), Some("1".into()))]);
    }

    #[test]
    fn a_user_who_signs_out_or_in_changes_nothing() {
        let mut known = Reading::default();
        compare(&mut known, reading(&["pc", "anna"], &[("a", item("pc", "1")), ("b", item("anna", "1"))]));
        let (out, _) = compare(&mut known, reading(&["pc"], &[("a", item("pc", "1"))]));
        assert!(out.is_empty(), "her settings are not loaded, which does not make them gone");
        let (out, save) = compare(&mut known, reading(&["pc", "ben"], &[("a", item("pc", "1")), ("c", item("ben", "1"))]));
        assert!(out.is_empty() && save, "the first look at his");
        let (out, _) = compare(&mut known, reading(&["pc", "anna", "ben"], &[("a", item("pc", "1")), ("c", item("ben", "1"))]));
        assert_eq!(out.iter().map(|o| (o.0, o.1.scope.as_str())).collect::<Vec<_>>(), [(Action::Removed, "anna")], "gone while she was away");
    }

    #[test]
    fn what_windows_refuses_costs_only_itself_and_is_said_once() {
        let with = |items: &[(&str, Item)], refused: &[&str]| {
            let mut r = reading(&["pc"], items);
            refused.iter().for_each(|k| r.refuse(k.to_string(), Area::Startup, "p", "pc", None));
            r
        };
        let (a, b, ab) = (("a", item("pc", "1")), ("b|x", item("pc", "1")), ("bb|x", item("pc", "1")));
        let mut known = Reading::default();
        compare(&mut known, with(&[a.clone(), b.clone(), ab], &["c"]));
        let (out, _) = compare(&mut known, with(&[("a", item("pc", "2"))], &["b", "c"]));
        assert_eq!(out.iter().map(|o| o.0).collect::<Vec<_>>(), [Action::Changed, Action::Removed], "b is only out of sight, unlike bb");
        let told = |known: &mut Reading| compare(known, with(&[("a", item("pc", "2"))], &["b", "c"])).0.len();
        assert_eq!([told(&mut known), told(&mut known), told(&mut known), told(&mut known)], [1, 1, 0, 0], "c, then b");
        let (out, _) = compare(&mut known, with(&[("a", item("pc", "2")), b, ("c|y", item("pc", "1"))], &[]));
        assert!(out.is_empty(), "back in sight, and what was never seen is not new: {out:?}");
    }

    #[test]
    fn values_are_readable_short_and_never_secrets() {
        let wide = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        assert_eq!(value_text("Shell", 1, &wide("explorer.exe\0")), "explorer.exe");
        assert_eq!(value_text("BootExecute", 7, &wide("a b\0c\0\0")), "a b; c");
        assert_eq!(value_text("EnableLUA", 4, &[1, 0, 0, 0]), "1");
        assert_eq!(value_text("x", 4, &[1]), "1 bytes: 01");
        assert_eq!(value_text("x", 11, &[1, 0, 0, 0, 0, 0, 0, 0]), "1");
        assert_eq!(value_text("x", 3, &[0xab; 9]), "9 bytes: ab ab ab ab ab ab ab ab …");
        assert_eq!(value_text("DefaultPassword", 1, &wide("hunter2\0")), "(hidden)");
        assert_eq!(value_text("LimitBlankPasswordUse", 4, &[1, 0, 0, 0]), "1", "a switch is no secret");
        let long = value_text("x", 1, &wide(&"ab".repeat(1_000)));
        assert_eq!(long.chars().count(), MAX_TEXT + 1);
        assert_eq!(short("a\u{202e}b\nc"), "abc");
        assert_ne!(mark(b"a"), mark(b"b"));
    }

    #[test]
    fn a_command_is_kept_without_what_it_is_given() {
        for (command, want) in [
            (r#""C:\Program Files\A\a.exe" --token=x"#, r"C:\Program Files\A\a.exe (with arguments)"),
            (r#""C:\a.exe""#, r"C:\a.exe"),
            (r"C:\Program Files\A B\a.exe /silent", r"C:\Program Files\A B\a.exe (with arguments)"),
            (r"C:\x.exe.d\a.exe", r"C:\x.exe.d\a.exe"),
            (r"%windir%\system32\SecurityHealthSystray.exe", r"%windir%\system32\SecurityHealthSystray.exe"),
            ("rundll32 a,b", "rundll32 (with arguments)"),
            (r"C:\É É\a.EXE -p", r"C:\É É\a.EXE (with arguments)"),
            ("", ""),
        ] {
            assert_eq!(program_of(command), want);
        }
    }

    #[test]
    fn a_program_is_named_only_when_no_other_fits() {
        let mut t = Traces::default();
        let mut add = |at, deed, who: &str| t.add(Touch { at_ms: at, deed, actor: program(who) });
        add(T, Deed::Made(r"c:\d\a.txt".into()), "word");
        add(T, Deed::Made(r"c:\d\b.txt".into()), "word");
        add(T + 10, Deed::Deleted(r"c:\d\b.txt".into()), "other");
        add(T, Deed::Set { key: None, name: "spotify".into(), kind: 1, size: 20 }, "spotify");
        add(T, Deed::Set { key: Some(r"\registry\machine\software\x".into()), name: "other".into(), kind: 1, size: 4 }, "x");
        add(T, Deed::Unset { key: Some(r"\registry\user\s-1\software\microsoft\windows\currentversion\run".into()), name: "old".into() }, "cleaner");
        add(T, Deed::Unset { key: None, name: "older".into() }, "cleaner");
        add(T, Deed::Moved(r"c:\$recycle.bin\s-1\$rabc.txt".into()), "explorer");
        let file = |p: &str, at| t.file(at, &[p.into()]);
        assert_eq!(file(r"c:\d\a.txt", T + 1_000), program("word"));
        assert_eq!(file(r"c:\d\a.txt", T + 60_000), Actor::Unknown, "too long ago");
        assert_eq!(file(r"c:\d\b.txt", T), Actor::Unknown, "two programs had a hand in it");
        assert_eq!(file(r"c:\d\c.txt", T), Actor::Unknown);
        let run = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
        let w = |name: &str, kind, size| Written { name: name.into(), kind, size };
        assert_eq!(t.value(T, run, &w("Spotify", 1, 20), false), program("spotify"));
        assert_eq!(t.value(T, run, &w("Spotify", 1, 22), false), Actor::Unknown, "another value of that name");
        assert_eq!(t.value(T, run, &w("Other", 1, 4), false), Actor::Unknown, "another key");
        assert_eq!(t.value(T, r"HKLM\Software\X", &w("Other", 1, 4), false), program("x"));
        assert_eq!(t.value(T, run, &w("Old", 1, 4), true), program("cleaner"));
        assert_eq!(t.value(T, run, &w("Older", 1, 4), true), Actor::Unknown, "it may have been in any key");
        assert_eq!(t.recycled().collect::<Vec<_>>(), [(T, r"c:\$recycle.bin\s-1\$rabc.txt")]);
        t.lose(T + 5_000);
        assert_eq!(t.file(T, &[r"c:\d\a.txt".into()]), Actor::Unknown, "another one may have been lost");
        t.forget(T + 60_000);
        assert!(t.all.is_empty());
    }

    fn settle(steps: &[(&str, FileEvent)]) -> Vec<(FileEvent, String)> {
        let mut s = Settler::default();
        for (i, (path, e)) in steps.iter().enumerate() {
            s.add(T + i as i64, &format!(r"C:\d\{path}"), e.clone(), r"C:\d", None);
        }
        assert!(s.settled(T + 100).is_empty(), "nothing has settled yet");
        let out = s.settled(T + 10_000);
        assert!(s.files.is_empty());
        out.into_iter().map(|p| (p.event, p.path[5..].to_string())).collect()
    }

    #[test]
    fn what_programs_do_to_save_a_file_is_one_change() {
        use FileEvent::*;
        let from = |p: &str| Renamed(format!(r"C:\d\{p}"));
        let is = |e: FileEvent, p: &str| vec![(e, p.to_string())];
        assert_eq!(settle(&[("a.txt", Added), ("a.txt", Changed)]), is(Added, "a.txt"));
        assert_eq!(settle(&[("a.txt", Added), ("a.txt", Removed)]), vec![], "gone again");
        assert_eq!(settle(&[("a.txt", Removed), ("a.txt", Added)]), is(Changed, "a.txt"));
        assert_eq!(settle(&[("a.zip", from("a.zip.crdownload"))]), is(Added, "a.zip"), "a finished download");
        assert_eq!(settle(&[("a.crdownload", Added), ("a.zip", from("a.crdownload"))]), is(Added, "a.zip"));
        // Word: the new text goes to another file, the old file steps aside, and is deleted.
        assert_eq!(settle(&[("x.tmp", Added), ("y.tmp", from("a.docx")), ("a.docx", from("x.tmp")), ("y.tmp", Removed)]), is(Changed, "a.docx"));
        assert_eq!(settle(&[("x.tmp", Added), ("a.docx", Removed), ("a.docx", from("x.tmp"))]), is(Changed, "a.docx"));
        assert_eq!(settle(&[("b.txt", from("a.txt")), ("c.txt", from("b.txt"))]), is(from("a.txt"), "c.txt"));
        assert_eq!(settle(&[("b.txt", from("a.txt")), ("b.txt", Removed)]), is(Removed, "a.txt"));
        // Vim: the old file becomes the copy, and the copy goes last.
        assert_eq!(settle(&[("a.txt~", from("a.txt")), ("a.txt", Added), ("a.txt", Changed), ("a.txt~", Removed)]), is(Changed, "a.txt"));
        assert_eq!(settle(&[("20240115", from("Trip"))]), is(from("Trip"), "20240115"), "a date is no hidden file");
        assert_eq!(settle(&[("~$a.docx", Added), ("A1B2C3D4", Added)]), vec![]);
    }

    #[test]
    fn noise_and_programs_are_told_apart() {
        for p in [r"C:\d\.git\index", r"C:\d\~$a.docx", r"C:\d\desktop.ini", r"C:\d\node_modules\x\y.js", r"C:\d\x.TMP", r"C:\d\0A1B2C3D"] {
            assert!(is_noise(p), "{p}");
        }
        assert!(!is_noise(r"C:\d\Report.docx") && !is_noise(r"C:\d\budget.part2.xlsx"));
        assert!(is_program(r"C:\a\B.EXE") && is_program("x.ps1") && !is_program(r"C:\a.exe\readme") && !is_program("x.dll"));
        assert!(is_workshop(r"C:\Users\a\AppData\Local\Temp\x.exe") && !is_workshop(r"C:\Program Files\x\x.exe"));
    }

    #[test]
    fn folder_records_are_read_and_cut_ones_do_no_harm() {
        let record = |next: u32, action: u32, name: &str| {
            let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            [&next.to_le_bytes()[..], &action.to_le_bytes(), &(name.len() as u32).to_le_bytes(), &name].concat()
        };
        let all = [record(20, 1, "a.é2"), record(0, 3, r"b\c")].concat();
        assert_eq!(notifications(&all), [(1, "a.é2".to_string()), (3, r"b\c".to_string())]);
        for cut in 0..all.len() {
            notifications(&all[..cut]);
        }
        assert_eq!(notifications(&[0xff; 64]), []);
    }

    #[test]
    fn a_flood_of_files_settles_within_bounds() {
        let mut s = Settler::default();
        for i in 0..MAX_PENDING + 7 {
            s.add(T, &format!(r"C:\d\{i}.txt"), FileEvent::Added, r"C:\d", None);
        }
        assert_eq!((s.files.len(), s.missed), (MAX_PENDING, 7));
    }

    #[test]
    fn the_recycle_bin_says_where_a_file_was() {
        let path: Vec<u8> = "C:\\d\\a.txt\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let head = |v: i64| [v.to_le_bytes(), [0; 8], [0; 8]].concat();
        let new = [head(2), 11u32.to_le_bytes().to_vec(), path.clone()].concat();
        assert_eq!(recycled_from(&new).as_deref(), Some(r"C:\d\a.txt"));
        assert_eq!(recycled_from(&[head(1), path].concat()).as_deref(), Some(r"C:\d\a.txt"));
        for cut in 0..new.len() {
            recycled_from(&new[..cut]);
        }
        let liar = [head(2), u32::MAX.to_le_bytes().to_vec()].concat();
        assert_eq!(recycled_from(&liar), None);
        assert_eq!(recycled_from(&head(3)), None);
    }

    fn event(id: u32, data: &[(&str, &str)]) -> Option<(Action, String, Option<String>)> {
        let d: String = data.iter().map(|(k, v)| format!("<Data Name='{k}'>{v}</Data>")).collect();
        let xml = format!("<Event><System><EventID>{id}</EventID></System><EventData>{d}</EventData></Event>");
        sign_in(&xml, T).map(|s| (s.action, s.what, s.after))
    }

    #[test]
    fn sign_ins_of_people_are_read_and_those_of_windows_are_not() {
        let sid = ("TargetUserSid", "S-1-5-21-1-2-3-1001");
        let name = ("TargetUserName", "Tom &amp; Ann");
        let at = |t| ("LogonType", t);
        assert_eq!(event(4624, &[sid, name, at("2")]), Some((Action::SignedIn, "Tom & Ann".into(), Some("At this PC".into()))));
        assert_eq!(event(4624, &[sid, name, at("7")]).unwrap().0, Action::Unlocked);
        assert_eq!(event(4624, &[sid, name, at("10"), ("IpAddress", "10.0.0.5")]).unwrap().2.as_deref(), Some("Remote Desktop from 10.0.0.5"));
        assert_eq!(event(4624, &[sid, name, at("3")]), None);
        assert_eq!(event(4624, &[("TargetUserSid", "S-1-5-18"), name, at("2")]), None);
        let failed = |status| event(4625, &[("TargetUserName", "hunter2"), at("2"), ("SubStatus", status)]).unwrap().1;
        assert_eq!(failed("0xc000006a"), "hunter2", "the account exists");
        assert!(!failed("0xC0000064").contains("hunter2"), "it may be a password");
        assert_eq!(event(4625, &[name, at("5")]), None);
        assert_eq!(event(4720, &[name, ("SubjectUserName", "Sam")]), Some((Action::Added, "Tom & Ann".into(), Some("By Sam".into()))));
        assert_eq!(event(4732, &[("TargetUserName", "Administrators"), ("MemberSid", "S-1-5-21-9"), ("SubjectUserName", "PC$")]), Some((Action::Changed, "S-1-5-21-9".into(), Some("Added to the group Administrators".into()))));
        assert_eq!(event(4688, &[name]), None);
        let cleared = sign_in("<Event><System><EventID Qualifiers='1'>1102</EventID></System><UserData><SubjectUserName>Sam</SubjectUserName></UserData></Event>", T).unwrap();
        assert_eq!(cleared.after.as_deref(), Some("All its entries were deleted. By Sam"));
        assert_eq!(sign_in("<Event><EventID>x", T), None);
    }

    #[test]
    fn devices_and_tasks() {
        assert!(is_device(r"USBSTOR\DISK&VEN_X\1", "disk") && is_device(r"USB\VID_1&PID_2\3", "HidUsb"));
        assert!(!is_device(r"USB\ROOT_HUB30\4", "USBHUB3") && !is_device(r"USB\VID_1&PID_2&MI_00\3", "HidUsb"));
        assert!(!is_device(r"USB\VID_1&PID_2\3", "USBSTOR") && !is_device(r"HID\X\1", "x"));
        let task = |a: &str| task_command(&format!("<Task><Actions Context=\"A\">{a}</Actions></Task>"));
        assert_eq!(task("<Exec><Command>\"C:\\a.exe\"</Command></Exec>").as_deref(), Some(r"C:\a.exe"));
        assert_eq!(task("<Exec><Command>C:\\a.exe</Command><Arguments>/s</Arguments></Exec>").as_deref(), Some(r"C:\a.exe (with arguments)"));
        assert!(task("<ComHandler><ClassId>{1}</ClassId></ComHandler>").unwrap().ends_with("{1}"));
        assert_eq!(task(""), None);
    }

    fn file(at: i64, path: &str, action: Action, actor: Actor) -> Seen {
        Seen { actor, root: r"C:\d".into(), ..Seen::new(T + at * 1_000, Area::Files, action, path.rsplit('\\').next().unwrap(), path) }
    }

    #[test]
    fn repeats_grow_one_row_and_later_ones_start_another() {
        let mut l = Ledger::new(4);
        let now = T / 1_000;
        let set = |at: i64, v: &str| Seen { before: Some("0".into()), after: Some(v.into()), ..Seen::new(T + at * 1_000, Area::Registry, Action::Changed, "EnableLUA", r"HKLM\x") };
        l.add(set(0, "1"));
        l.add(set(5, "2"));
        let rows = l.take(now + 5);
        let c = &rows[0].change;
        assert_eq!((rows.len(), c.id, c.count, c.first, c.last), (1, 5, 2, now, now + 5));
        assert_eq!((c.before.as_deref(), c.after.as_deref()), (Some("0"), Some("2")));
        assert!(l.take(now + 6).is_empty());
        l.add(set(FOLD + 6, "3"));
        let rows = l.take(now + FOLD + 6);
        assert_eq!((rows.len(), rows[0].change.id, rows[0].change.count), (1, 6, 1));
        assert_eq!(l.open.len(), 1, "rows that can't grow are let go");
        l.clear();
        l.add(set(FOLD + 7, "4"));
        assert_eq!(l.take(now + FOLD + 7)[0].change.id, 7, "deleted history does not come back");
    }

    #[test]
    fn writing_on_to_a_new_file_is_part_of_making_it() {
        let mut l = Ledger::new(0);
        l.add(file(0, r"C:\d\a.iso", Action::Added, program("edge")));
        l.add(file(20, r"C:\d\a.iso", Action::Changed, Actor::Unknown));
        let rows = l.take(T / 1_000 + 20);
        assert_eq!((rows.len(), rows[0].change.action, rows[0].change.count), (1, Action::Added, 1));
        l.add(file(30, r"C:\d\a.iso", Action::Removed, program("edge")));
        assert_eq!(l.take(T / 1_000 + 30).len(), 1);
        l.add(file(31, r"C:\d\b.xlsx", Action::Changed, program("excel")));
        l.add(file(32, r"C:\d\b.xlsx", Action::Changed, Actor::Unknown));
        let rows = l.take(T / 1_000 + 32);
        assert_eq!((rows.len(), rows[0].change.count), (1, 2), "saved twice");
    }

    #[test]
    fn no_text_from_outside_grows_without_end() {
        let long = "é".repeat(40_000);
        let mut l = Ledger::new(0);
        let actor = Actor::Program { name: long.clone(), path: long.clone() };
        l.add(Seen { before: Some(long.clone()), after: Some(long.clone()), actor, ..Seen::new(T, Area::Files, Action::Renamed, &long, &long) });
        let row = l.take(T / 1_000).remove(0).change;
        let page = orcawire_proto::ToUi::Changes { request: 1, rows: vec![row; crate::store::PAGE as usize] };
        // Three bytes is the most a character of a path takes, and é takes two.
        assert!(postcard::to_stdvec(&page).unwrap().len() * 3 / 2 < orcawire_proto::MAX_FRAME);
    }

    #[test]
    fn many_files_of_a_folder_share_a_row() {
        let mut l = Ledger::new(0);
        for i in 0..500 {
            l.add(file(i / 50, &format!(r"C:\d\photos\{i}.jpg"), Action::Added, program("camera")));
        }
        l.add(file(10, r"C:\d\photos\x.jpg", Action::Added, program("word")));
        let rows = l.take(T / 1_000 + 10);
        assert_eq!(rows.len(), PER_FOLDER as usize + 2);
        let shared = &rows[PER_FOLDER as usize].change;
        assert_eq!((shared.what.as_str(), shared.place.as_str(), shared.many), ("photos", r"C:\d\photos", true));
        assert_eq!(shared.count, 500 - PER_FOLDER);
        assert!(!rows.last().unwrap().change.many, "another program is on its own");
    }

    #[test]
    fn many_folders_share_a_row_and_no_flood_gets_past_the_limit() {
        let mut l = Ledger::new(0);
        for i in 0..5_000 {
            l.add(file(0, &format!(r"C:\d\{}\{i}.txt", i % 900), Action::Added, program("git")));
        }
        let rows = l.take(T / 1_000);
        assert_eq!(rows.len(), PER_ROOT as usize + 1);
        assert_eq!((rows.last().unwrap().change.place.as_str(), rows.last().unwrap().change.count), (r"C:\d", 5_000 - PER_ROOT));
        let mut l = Ledger::new(0);
        for i in 0..5_000 {
            l.add(Seen::new(T, Area::Registry, Action::Added, &format!("v{i}"), "k"));
        }
        let rows = l.take(T / 1_000);
        assert_eq!(rows.len(), PER_MINUTE as usize + 1);
        let last = &rows.last().unwrap().change;
        assert_eq!((last.action, last.count), (Action::Missed, 5_000 - PER_MINUTE));
    }

    #[test]
    fn what_is_in_a_users_folder_is_for_that_user() {
        let row = |owner: Option<&str>| Row { change: { let mut l = Ledger::new(0); l.add(file(0, "x", Action::Added, Actor::Unknown)); l.take(0).remove(0).change }, owner: owner.map(Into::into) };
        assert!(row(None).shown_to(None) && row(Some("a")).shown_to(Some("a")));
        assert!(!row(Some("a")).shown_to(Some("b")) && !row(Some("a")).shown_to(None));
    }
}
