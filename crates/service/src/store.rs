//! What OrcaWire remembers besides the waterline: apps, profiles and their rules, prompts, alerts, blocked connections,
//! hourly usage per remote, devices and settings. One connection, shared with `history`, owned by
//! the database thread.
use crate::changes::Row as ChangeRow;
use crate::history::History;
use rusqlite::{params, Connection, OptionalExtension, Result, Row};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use orcawire_proto::*;

/// 2 gave every rule a profile and moved the mode from `setting` into `profile`.
const SCHEMA: i32 = 2;
const HOUR: i64 = 3_600;
const USAGE_KEEP: i64 = 90 * 86_400;
/// Distinct remotes stored per hour; the rest are summed per app and country.
const REMOTES_PER_HOUR: i64 = 2_000;
const MAX_REMOTE_ROWS: i64 = 500_000;
const MAX_ALERTS: i64 = 5_000;
const MAX_BLOCKED: i64 = 5_000;
const CHANGES_KEEP: i64 = 90 * 86_400;
/// Files change more than everything else together.
const MAX_FILE_CHANGES: i64 = 20_000;
const MAX_OTHER_CHANGES: i64 = 5_000;
pub const PAGE: i64 = 500;
/// Apps named in one usage row.
const APPS_PER_ROW: usize = 8;
/// Profile that rules from before there were profiles belong to.
pub const FIRST_PROFILE: ProfileId = 1;
pub const OTHER: &str = "Other";
/// ISO 3166 "unknown", used for local and unlisted addresses.
pub const NO_COUNTRY: &str = "ZZ";

/// What a file is, as far as it could be verified.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Identity {
    /// Display name; the file name when the version resource has none.
    pub name: String,
    pub product: String,
    /// Authenticode signer, only when the signature verified.
    pub signer: Option<String>,
    /// Lowercase hex; `None` when the file could not be read.
    pub sha256: Option<String>,
}

/// Cheap change check: the file is only hashed again when this differs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stamp {
    pub size: u64,
    pub mtime: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AppRow {
    pub id: AppId,
    pub path: String,
    pub first_seen: i64,
    /// `None` until the file has been identified once.
    pub identity: Option<Identity>,
    pub stamp: Stamp,
    /// The signer changed under a Block rule: keep blocking, and ask at the next attempt.
    pub reask: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleRow {
    pub rule: Rule,
    /// Unix seconds.
    pub expires: Option<i64>,
    /// Valid only during this boot.
    pub boot: Option<i64>,
    /// The permanent rule a temporary one covers, restored when it ends.
    pub base: Rule,
}

/// The identity a rule belongs to. Signed files match on signer, product, install folder without
/// its version numbers, and file name (so one system tool's rule never covers its neighbours).
/// Unsigned files match on path and contents.
pub fn rule_key(path: &str, id: &Identity) -> String {
    let path = path.to_lowercase();
    match &id.signer {
        Some(signer) => {
            let (dir, file) = path.rsplit_once('\\').unwrap_or(("", &path));
            let dir: Vec<String> = dir.split('\\').map(without_version).collect();
            format!("s\u{1f}{signer}\u{1f}{}\u{1f}{}\u{1f}{file}", id.product, dir.join("\\"))
        }
        None => format!("u\u{1f}{path}\u{1f}{}", id.sha256.as_deref().unwrap_or("?")),
    }
}

/// Replaces dotted numbers such as `app-1.2.3` with `*`. A number without a dot stays.
fn without_version(part: &str) -> String {
    let c: Vec<char> = part.chars().collect();
    let (mut out, mut i) = (String::new(), 0);
    while i < c.len() {
        let (mut j, mut dots) = (i, 0);
        while j < c.len() && (c[j].is_ascii_digit() || (c[j] == '.' && j > i && c.get(j + 1).is_some_and(char::is_ascii_digit))) {
            dots += (c[j] == '.') as u32;
            j += 1;
        }
        if j == i {
            out.push(c[i]);
            i += 1;
        } else {
            if dots > 0 { out.push('*') } else { out.extend(&c[i..j]) }
            i = j;
        }
    }
    out
}

pub enum Write {
    App(AppRow),
    Rule(ProfileId, String, RuleRow),
    DeleteRule(ProfileId, String),
    /// With its confirmed mode. Never one that is only being tried.
    Profile(Profile, Mode),
    /// With its rules.
    DeleteProfile(ProfileId),
    Prompt(Prompt),
    PromptClosed(u64),
    Alert(Alert),
    AlertsRead,
    Setting(&'static str, String),
    Device(Device),
    Change(ChangeRow),
    /// The last reading of one kind, to compare with after a restart.
    Known(&'static str, Vec<u8>),
    /// Watching ended, so what changes from now on is not to be found out later.
    ForgetKnown,
}

pub struct RemoteUse {
    pub hour: i64,
    pub app: AppId,
    pub remote: Remote,
    pub bytes: Bytes,
}

/// Everything collected since the last flush.
#[derive(Default)]
pub struct Batch {
    pub seconds: Vec<(i64, AppId, Bytes)>,
    pub remotes: Vec<RemoteUse>,
    pub blocked: Vec<BlockedRow>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProfileRow {
    pub profile: Profile,
    pub mode: Mode,
    /// By `rule_key`.
    pub rules: HashMap<String, RuleRow>,
}

#[derive(Debug)]
pub struct Loaded {
    pub firewall: bool,
    pub recording: bool,
    pub tracking: bool,
    /// Never empty, and `current` is one of them.
    pub profiles: Vec<ProfileRow>,
    pub current: ProfileId,
    pub plan: Plan,
    pub settings: HashMap<String, String>,
    pub apps: Vec<AppRow>,
    /// `app.rule` is left `Unset`; the engine owns rules.
    pub prompts: Vec<Prompt>,
    pub devices: Vec<Device>,
    pub last_alert: i64,
    pub last_change: i64,
    /// By kind, as written with `Write::Known`.
    pub known: HashMap<String, Vec<u8>>,
    /// Set when the settings could not be used. The mode is then Monitor.
    pub problem: Option<String>,
}

impl Default for Loaded {
    fn default() -> Self {
        Self {
            firewall: true,
            recording: true,
            tracking: true,
            profiles: vec![ProfileRow { profile: Profile { id: FIRST_PROFILE, name: "Default".into() }, mode: Mode::Monitor, rules: HashMap::new() }],
            current: FIRST_PROFILE,
            plan: Plan { limit: 0, reset_day: 1 },
            settings: HashMap::new(),
            apps: vec![],
            prompts: vec![],
            devices: vec![],
            last_alert: 0,
            last_change: 0,
            known: HashMap::new(),
            problem: None,
        }
    }
}

pub struct Store {
    pub history: History,
    /// (hour, distinct remotes already stored for it)
    hour_rows: (i64, i64),
    /// When old changes were last removed.
    trimmed: i64,
}

impl Store {
    /// Never fails: an unreadable database is set aside, or replaced by one in memory, and the
    /// result says so and starts in Monitor.
    pub fn open_or_recover(path: &Path, now: i64) -> (Self, Loaded) {
        let why = match Self::open(path).and_then(|s| s.load().map(|l| (s, l))) {
            Ok(ok) => return ok,
            Err(e) => e,
        };
        let mut problem = format!("Settings could not be read ({why}).");
        // Damaged, or holding values this version cannot read. Anything else (a locked or full
        // disk, a newer version's file) may work next time, so the file stays where it is.
        let damaged = match why.sqlite_error_code() {
            Some(code) => matches!(code, rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase),
            None => !matches!(why, rusqlite::Error::InvalidParameterName(_)),
        };
        if damaged {
            let aside = path.with_extension(format!("damaged-{now}"));
            if std::fs::rename(path, &aside).is_ok() {
                // A leftover journal must not be replayed into the new file.
                for ext in ["db-wal", "db-shm"] {
                    let _ = std::fs::remove_file(path.with_extension(ext));
                }
                if let Ok(s) = Self::open(path) {
                    problem += " OrcaWire started with new settings, so your rules and history are gone. The damaged file is still in OrcaWire's folder in ProgramData. Set your rules again.";
                    return (s, Loaded { problem: Some(problem), ..Loaded::default() });
                }
            }
        }
        problem += " Your rules are not loaded, and changes will be lost when the service restarts. Check that the system drive isn't full, then restart your PC.";
        let s = Self::init(Connection::open_in_memory().expect("in-memory database")).expect("in-memory schema");
        (s, Loaded { problem: Some(problem), ..Loaded::default() })
    }

    pub fn open(path: &Path) -> Result<Self> {
        Self::init(Connection::open(path)?)
    }

    fn init(db: Connection) -> Result<Self> {
        db.busy_timeout(std::time::Duration::from_secs(2))?;
        let version: i32 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version > SCHEMA {
            return Err(rusqlite::Error::InvalidParameterName("it was written by a newer version".into()));
        }
        let mut history = History::init(db)?;
        let tx = history.db.transaction()?;
        // Asked of the table, not of `user_version`: a first start that was cut short left tables
        // without a version.
        let columns = |what: &str| tx.query_row(&format!("SELECT COUNT(*) FROM pragma_table_info('rule') WHERE {what}"), [], |r| r.get::<_, i64>(0));
        let old_rules = columns("1")? > 0 && columns("name='profile'")? == 0;
        if old_rules {
            tx.execute_batch("ALTER TABLE rule RENAME TO rule_1;")?;
        }
        tx.execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS setting(k TEXT PRIMARY KEY, v TEXT NOT NULL) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS app(id INTEGER PRIMARY KEY, path TEXT NOT NULL, first_seen INTEGER NOT NULL,
                name TEXT, product TEXT, signer TEXT, sha256 TEXT, size INTEGER NOT NULL, mtime INTEGER NOT NULL, reask INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS profile(id INTEGER PRIMARY KEY, name TEXT NOT NULL, mode TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS rule(profile INTEGER, k TEXT, rule INTEGER NOT NULL, expires INTEGER, boot INTEGER, base INTEGER NOT NULL,
                PRIMARY KEY(profile, k)) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS prompt(app INTEGER PRIMARY KEY, id INTEGER NOT NULL, addr TEXT NOT NULL, port INTEGER NOT NULL,
                host TEXT, country TEXT, inbound INTEGER NOT NULL, attempts INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS alert(id INTEGER PRIMARY KEY, at INTEGER NOT NULL, kind INTEGER NOT NULL, app INTEGER, detail TEXT NOT NULL, read INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS blocked(id INTEGER PRIMARY KEY, at INTEGER NOT NULL, app INTEGER NOT NULL, addr TEXT NOT NULL, port INTEGER NOT NULL,
                host TEXT, country TEXT, reason INTEGER NOT NULL, count INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS remote(at INTEGER, app INTEGER, addr TEXT, port INTEGER, country TEXT, host TEXT,
                down INTEGER NOT NULL, up INTEGER NOT NULL, PRIMARY KEY(at, app, addr, port, country)) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS device(mac BLOB PRIMARY KEY, addr TEXT NOT NULL, name TEXT, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS change(id INTEGER PRIMARY KEY, first INTEGER NOT NULL, last INTEGER NOT NULL, count INTEGER NOT NULL,
                area INTEGER NOT NULL, action INTEGER NOT NULL, what TEXT NOT NULL, place TEXT NOT NULL, old TEXT, new TEXT,
                actor INTEGER NOT NULL, name TEXT, path TEXT, earlier INTEGER NOT NULL, many INTEGER NOT NULL, owner TEXT, undone INTEGER NOT NULL);
             CREATE INDEX IF NOT EXISTS change_area ON change(area, id);
             CREATE TABLE IF NOT EXISTS known(k TEXT PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID;
             INSERT INTO profile SELECT {FIRST_PROFILE}, 'Default', COALESCE((SELECT v FROM setting WHERE k='mode'), 'monitor') WHERE NOT EXISTS(SELECT 1 FROM profile);
             DELETE FROM setting WHERE k='mode';
             PRAGMA user_version={SCHEMA};"
        ))?;
        if old_rules {
            tx.execute_batch(&format!("INSERT INTO rule SELECT {FIRST_PROFILE}, k, rule, expires, boot, base FROM rule_1; DROP TABLE rule_1;"))?;
        }
        tx.commit()?;
        Ok(Self { history, hour_rows: (0, 0), trimmed: 0 })
    }

    pub fn load(&self) -> Result<Loaded> {
        let db = &self.history.db;
        let mut l = Loaded::default();
        for r in db.prepare("SELECT k, v FROM setting")?.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))? {
            let (k, v) = r?;
            l.settings.insert(k, v);
        }
        l.apps = db
            .prepare("SELECT id, path, first_seen, name, product, signer, sha256, size, mtime, reask FROM app ORDER BY id")?
            .query_map([], |r| {
                let name: Option<String> = r.get(3)?;
                let identity = match name {
                    Some(name) => Some(Identity { name, product: r.get(4)?, signer: r.get(5)?, sha256: r.get(6)? }),
                    None => None,
                };
                let stamp = Stamp { size: r.get::<_, i64>(7)? as u64, mtime: r.get(8)? };
                Ok(AppRow { id: r.get(0)?, path: r.get(1)?, first_seen: r.get(2)?, identity, stamp, reask: r.get(9)? })
            })?
            .collect::<Result<_>>()?;
        l.profiles.clear();
        for r in db.prepare("SELECT id, name, mode FROM profile ORDER BY id")?.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, String>(2)?)))? {
            let (id, name, mode) = r?;
            let mode = mode_from(&mode).unwrap_or_else(|| {
                l.problem = Some(format!("OrcaWire could not read the saved mode of the profile {name} (\"{mode}\"), so it switched to Don't ask."));
                Mode::Monitor
            });
            l.profiles.push(ProfileRow { profile: Profile { id, name }, mode, rules: HashMap::new() });
        }
        for r in db.prepare("SELECT profile, k, rule, expires, boot, base FROM rule")?.query_map([], |r| {
            Ok((r.get::<_, ProfileId>(0)?, r.get(1)?, RuleRow { rule: rule_from(r.get(2)?)?, expires: r.get(3)?, boot: r.get(4)?, base: rule_from(r.get(5)?)? }))
        })? {
            let (id, k, v) = r?;
            if let Some(p) = l.profiles.iter_mut().find(|p| p.profile.id == id) {
                p.rules.insert(k, v);
            }
        }
        let on = |k: &str| l.settings.get(k).map(String::as_str) != Some("off");
        (l.firewall, l.recording, l.tracking) = (on("firewall"), on("recording"), on("tracking"));
        match l.settings.get("profile").and_then(|p| p.parse().ok()) {
            Some(id) if l.profiles.iter().any(|p| p.profile.id == id) => l.current = id,
            None if l.profiles.iter().any(|p| p.profile.id == l.current) => {}
            _ => {
                let first = l.profiles.first_mut().ok_or(rusqlite::Error::QueryReturnedNoRows)?;
                (l.current, first.mode) = (first.profile.id, Mode::Monitor);
                l.problem = Some(format!("OrcaWire could not tell which profile was in use, so it started with {} and Don't ask.", first.profile.name));
            }
        }
        l.prompts = db
            .prepare("SELECT id, app, inbound, attempts, addr, port, host, country FROM prompt")?
            .query_map([], |r| {
                let app = AppInfo { id: r.get(1)?, path: String::new(), name: String::new(), publisher: None, rule: Rule::Unset, until: None, checked: false, first_seen: 0 };
                Ok(Prompt { id: r.get::<_, i64>(0)? as u64, app, remote: remote_from(r, 4)?, inbound: r.get(2)?, attempts: r.get(3)?, started_by: None })
            })?
            .collect::<Result<_>>()?;
        l.devices = db
            .prepare("SELECT addr, mac, name, first_seen, last_seen FROM device")?
            .query_map([], |r| Ok(Device { addr: addr(r.get(0)?), mac: r.get(1)?, name: r.get(2)?, first_seen: r.get(3)?, last_seen: r.get(4)? }))?
            .collect::<Result<_>>()?;
        l.last_alert = db.query_row("SELECT COALESCE(MAX(id),0) FROM alert", [], |r| r.get(0))?;
        l.last_change = db.query_row("SELECT COALESCE(MAX(id),0) FROM change", [], |r| r.get(0))?;
        l.known = db.prepare("SELECT k, v FROM known")?.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_>>()?;
        if let Some((limit, day)) = l.settings.get("plan").and_then(|p| p.split_once(' ')) {
            if let (Ok(limit), Ok(day)) = (limit.parse(), day.parse::<u8>()) {
                l.plan = Plan { limit, reset_day: day.clamp(1, 28) };
            }
        }
        Ok(l)
    }

    /// All or nothing, so a failed set can be retried whole.
    pub fn apply(&mut self, writes: &[Write]) -> Result<()> {
        let newest = writes.iter().filter_map(|w| if let Write::Change(r) = w { Some(r.change.last) } else { None }).max();
        if let Some(at) = newest {
            self.tidy(at)?;
        }
        let tx = self.history.db.transaction()?;
        for w in writes {
            match w {
                Write::App(a) => {
                    let i = a.identity.as_ref();
                    tx.prepare_cached("INSERT OR REPLACE INTO app VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)")?.execute(params![
                        a.id, a.path, a.first_seen, i.map(|i| &i.name), i.map(|i| &i.product), i.and_then(|i| i.signer.as_ref()),
                        i.and_then(|i| i.sha256.as_ref()), a.stamp.size as i64, a.stamp.mtime, a.reask
                    ])?
                }
                Write::Rule(p, k, r) => tx
                    .prepare_cached("INSERT OR REPLACE INTO rule VALUES(?1,?2,?3,?4,?5,?6)")?
                    .execute(params![p, k, r.rule as i64, r.expires, r.boot, r.base as i64])?,
                Write::DeleteRule(p, k) => tx.execute("DELETE FROM rule WHERE profile=?1 AND k=?2", params![p, k])?,
                Write::Profile(p, mode) => tx.execute("INSERT OR REPLACE INTO profile VALUES(?1,?2,?3)", params![p.id, p.name, mode_name(*mode)])?,
                Write::DeleteProfile(p) => {
                    tx.execute("DELETE FROM rule WHERE profile=?1", [p])?;
                    tx.execute("DELETE FROM profile WHERE id=?1", [p])?
                }
                Write::Prompt(p) => tx.prepare_cached("INSERT OR REPLACE INTO prompt VALUES(?1,?2,?3,?4,?5,?6,?7,?8)")?.execute(params![
                    p.app.id, p.id as i64, p.remote.addr.to_string(), p.remote.port, p.remote.host, country(&p.remote), p.inbound, p.attempts
                ])?,
                Write::PromptClosed(id) => tx.execute("DELETE FROM prompt WHERE id=?1", [*id as i64])?,
                Write::Alert(a) => {
                    tx.prepare_cached("INSERT OR REPLACE INTO alert VALUES(?1,?2,?3,?4,?5,?6)")?
                        .execute(params![a.id, a.at, a.kind as i64, a.app, a.detail, a.read])?;
                    tx.execute("DELETE FROM alert WHERE id <= ?1", [a.id - MAX_ALERTS])?
                }
                Write::AlertsRead => tx.execute("UPDATE alert SET read=1 WHERE read=0", [])?,
                Write::Setting(k, v) => tx.prepare_cached("INSERT OR REPLACE INTO setting VALUES(?1,?2)")?.execute(params![k, v])?,
                Write::Device(d) => tx
                    .prepare_cached("INSERT OR REPLACE INTO device VALUES(?1,?2,?3,?4,?5)")?
                    .execute(params![d.mac, d.addr.to_string(), d.name, d.first_seen, d.last_seen])?,
                Write::Change(ChangeRow { change: c, owner }) => {
                    let (actor, name, path) = match &c.actor {
                        Actor::Program { name, path } => (0, Some(name), Some(path)),
                        Actor::Ended => (1, None, None),
                        Actor::Unknown => (2, None, None),
                        Actor::NotReported => (3, None, None),
                    };
                    tx.prepare_cached("INSERT OR REPLACE INTO change VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)")?.execute(params![
                        c.id, c.first, c.last, c.count, c.area as i64, c.action as i64, c.what, c.place, c.before, c.after, actor, name, path, c.earlier, c.many, owner, c.undone
                    ])?
                }
                Write::Known(k, v) => tx.execute("INSERT OR REPLACE INTO known VALUES(?1,?2)", params![k, v])?,
                Write::ForgetKnown => tx.execute("DELETE FROM known", [])?,
            };
        }
        tx.commit()
    }

    /// Removes old changes, at most once an hour. Not at the start, which the firewall rules wait for.
    pub fn tidy(&mut self, now: i64) -> Result<()> {
        if (now - self.trimmed).abs() < HOUR { Ok(()) } else { self.trim_changes(now) }
    }

    fn trim_changes(&mut self, now: i64) -> Result<()> {
        let tx = self.history.db.transaction()?;
        tx.execute("DELETE FROM change WHERE last < ?1", [now - CHANGES_KEEP])?;
        for area in Area::ALL {
            let most = if area == Area::Files { MAX_FILE_CHANGES } else { MAX_OTHER_CHANGES };
            tx.execute(
                "DELETE FROM change WHERE area=?1 AND id <= (SELECT id FROM change WHERE area=?1 ORDER BY id DESC LIMIT 1 OFFSET ?2)",
                params![area as i64, most],
            )?;
        }
        tx.commit()?;
        self.trimmed = now;
        Ok(())
    }

    pub fn flush(&mut self, batch: &Batch, now: i64) -> Result<()> {
        for &(at, app, b) in &batch.seconds {
            self.history.add(at, app, b);
        }
        self.history.flush(now)?;
        if batch.remotes.is_empty() && batch.blocked.is_empty() {
            return Ok(());
        }
        let mut hour_rows = self.hour_rows;
        let tx = self.history.db.transaction()?;
        for u in &batch.remotes {
            if u.hour != hour_rows.0 {
                hour_rows = (u.hour, tx.query_row("SELECT COUNT(*) FROM remote WHERE at=?1", [u.hour], |r| r.get(0))?);
                tx.execute("DELETE FROM remote WHERE at < ?1", [now - USAGE_KEEP])?;
                let total: i64 = tx.query_row("SELECT COUNT(*) FROM remote", [], |r| r.get(0))?;
                if total > MAX_REMOTE_ROWS {
                    // Whole hours go, oldest first.
                    tx.execute(
                        "DELETE FROM remote WHERE at <= (SELECT at FROM remote ORDER BY at LIMIT 1 OFFSET ?1)",
                        [total - MAX_REMOTE_ROWS],
                    )?;
                }
            }
            let cc = country(&u.remote).unwrap_or_default();
            let add = params![u.bytes.down as i64, u.bytes.up as i64, u.remote.host, u.hour, u.app, u.remote.addr.to_string(), u.remote.port, cc];
            let known = tx
                .prepare_cached("UPDATE remote SET down=down+?1, up=up+?2, host=COALESCE(?3,host) WHERE at=?4 AND app=?5 AND addr=?6 AND port=?7 AND country=?8")?
                .execute(add)?;
            if known > 0 {
                continue;
            }
            let room = hour_rows.1 < REMOTES_PER_HOUR && !u.remote.addr.is_unspecified();
            hour_rows.1 += room as i64;
            tx.prepare_cached(
                "INSERT INTO remote VALUES(?1,?2,?3,?4,?5,?6,?7,?8)
                 ON CONFLICT DO UPDATE SET down=down+excluded.down, up=up+excluded.up",
            )?
            .execute(params![
                u.hour, u.app,
                if room { u.remote.addr.to_string() } else { String::new() },
                if room { u.remote.port } else { 0 },
                cc,
                if room { u.remote.host.as_ref() } else { None },
                u.bytes.down as i64, u.bytes.up as i64
            ])?;
        }
        for b in &batch.blocked {
            tx.prepare_cached("INSERT INTO blocked(at,app,addr,port,host,country,reason,count) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)")?.execute(params![
                b.at, b.app, b.remote.addr.to_string(), b.remote.port, b.remote.host, country(&b.remote), b.reason as i64, b.count
            ])?;
        }
        if !batch.blocked.is_empty() {
            tx.execute("DELETE FROM blocked WHERE id <= (SELECT MAX(id) FROM blocked) - ?1", [MAX_BLOCKED])?;
        }
        tx.commit()?;
        self.hour_rows = hour_rows;
        Ok(())
    }

    pub fn usage(&self, by: Dimension, now: i64, from: i64, to: i64) -> Result<Vec<UsageRow>> {
        if by == Dimension::App {
            let rows = self.history.by_app(now, from, to)?;
            return Ok(rows.into_iter().take(PAGE as usize).map(|(a, bytes)| UsageRow { key: a.to_string(), bytes, apps: vec![], more: 0 }).collect());
        }
        let key = match by {
            Dimension::Host => format!("COALESCE(host, NULLIF(addr,''), '{OTHER}')"),
            Dimension::Country => format!("COALESCE(NULLIF(country,''), '{NO_COUNTRY}')"),
            _ => "CAST(port AS TEXT)".into(),
        };
        // One pass over the hours, summed here: grouping by two keys in SQL sorts every row and took twice as long.
        let mut q = self.history.db.prepare_cached(&format!("SELECT {key}, app, down, up FROM remote WHERE at >= ?1 AND at < ?2"))?;
        let mut rows = q.query([from - from.rem_euclid(HOUR), to])?;
        let (mut index, mut totals) = (HashMap::<String, usize>::new(), Vec::<Bytes>::new());
        let mut shares = HashMap::<(usize, AppId), Bytes>::new();
        let add = |a: &mut Bytes, b: Bytes| (a.down, a.up) = (a.down.saturating_add(b.down), a.up.saturating_add(b.up));
        while let Some(r) = rows.next()? {
            let (key, b) = (r.get_ref(0)?.as_str()?, bytes(r, 2)?);
            let i = match index.get(key) {
                Some(&i) => i,
                None => {
                    index.insert(key.into(), totals.len());
                    totals.push(Bytes::default());
                    totals.len() - 1
                }
            };
            add(&mut totals[i], b);
            add(shares.entry((i, r.get(1)?)).or_default(), b);
        }
        let size = |b: &Bytes| std::cmp::Reverse(b.down.saturating_add(b.up));
        let mut out: Vec<(usize, UsageRow)> = index.into_iter().map(|(key, i)| (i, UsageRow { key, bytes: totals[i], apps: vec![], more: 0 })).collect();
        out.sort_unstable_by(|(_, a), (_, b)| size(&a.bytes).cmp(&size(&b.bytes)).then_with(|| a.key.cmp(&b.key)));
        out.truncate(PAGE as usize);
        let place: HashMap<usize, usize> = out.iter().enumerate().map(|(at, (i, _))| (*i, at)).collect();
        for ((i, app), b) in shares {
            if let Some(&at) = place.get(&i) {
                out[at].1.apps.push((app, b));
            }
        }
        for (_, row) in &mut out {
            row.apps.sort_unstable_by_key(|(app, b)| (size(b), *app));
            row.more = row.apps.len().saturating_sub(APPS_PER_ROW) as u32;
            row.apps.truncate(APPS_PER_ROW);
        }
        Ok(out.into_iter().map(|(_, row)| row).collect())
    }

    /// Overflow rows have no address and are left out.
    pub fn remotes(&self, app: AppId, from: i64, to: i64) -> Result<Vec<(Remote, Bytes)>> {
        let mut q = self.history.db.prepare_cached(&format!(
            "SELECT addr, port, MAX(host), NULLIF(MAX(country),''), SUM(down), SUM(up) FROM remote
             WHERE at >= ?1 AND at < ?2 AND app=?3 AND addr<>'' GROUP BY addr, port ORDER BY SUM(down+up) DESC LIMIT {PAGE}"
        ))?;
        let rows = q.query_map(params![from - from.rem_euclid(HOUR), to, app], |r| Ok((remote_from(r, 0)?, bytes(r, 4)?)))?;
        rows.collect()
    }

    /// Newest first; `before` is an alert id, for paging.
    pub fn alerts(&self, before: Option<i64>) -> Result<Vec<Alert>> {
        let mut q = self.history.db.prepare_cached(&format!(
            "SELECT id, at, kind, app, detail, read FROM alert WHERE ?1 IS NULL OR id < ?1 ORDER BY id DESC LIMIT {PAGE}"
        ))?;
        let rows = q.query_map([before], |r| {
            Ok(Alert { id: r.get(0)?, at: r.get(1)?, kind: kind_from(r.get(2)?)?, app: r.get(3)?, detail: r.get(4)?, read: r.get(5)? })
        })?;
        rows.collect()
    }

    pub fn blocked(&self) -> Result<Vec<BlockedRow>> {
        let mut q = self.history.db.prepare_cached(&format!(
            "SELECT at, app, reason, count, addr, port, host, country FROM blocked ORDER BY id DESC LIMIT {PAGE}"
        ))?;
        let rows = q.query_map([], |r| {
            let reason = match r.get(2)? {
                0i64 => BlockReason::UserRule,
                1 => BlockReason::AwaitingAnswer,
                2 => BlockReason::BlockAll,
                n => return Err(rusqlite::Error::IntegralValueOutOfRange(2, n)),
            };
            Ok(BlockedRow { at: r.get(0)?, app: r.get(1)?, remote: remote_from(r, 4)?, reason, count: r.get(3)? })
        })?;
        rows.collect()
    }

    /// Newest first, without what belongs to users other than `viewer`. `before` is an id, for paging.
    pub fn changes(&self, viewer: Option<&str>, area: Option<Area>, by: Option<&str>, before: Option<i64>) -> Result<Vec<Change>> {
        let area = match area {
            // A startup entry in the registry is both.
            Some(Area::Registry) => format!("(area={} OR (area={} AND place LIKE 'HK%'))", Area::Registry as i64, Area::Startup as i64),
            Some(a) => format!("area={}", a as i64),
            None => "1".into(),
        };
        let mut q = self.history.db.prepare_cached(&format!(
            "SELECT {CHANGE} FROM change
             WHERE {area} AND (owner IS NULL OR owner=?1) AND (?2 IS NULL OR path=?2) AND (?3 IS NULL OR id < ?3) ORDER BY id DESC LIMIT {PAGE}"
        ))?;
        let rows = q.query_map(params![viewer, by, before], change_from)?;
        rows.collect()
    }

    /// One change, with whose it is.
    pub fn change(&self, id: i64) -> Result<Option<ChangeRow>> {
        let mut q = self.history.db.prepare_cached(&format!("SELECT {CHANGE}, owner FROM change WHERE id=?1"))?;
        q.query_row([id], |r| Ok(ChangeRow { change: change_from(r)?, owner: r.get(16)? })).optional()
    }

    /// Programs that changed something, by when they last did.
    pub fn changers(&self, viewer: Option<&str>) -> Result<Vec<Changer>> {
        let mut q = self.history.db.prepare_cached(
            "SELECT path, MAX(name), area, SUM(count), MAX(last) FROM change WHERE path IS NOT NULL AND (owner IS NULL OR owner=?1) GROUP BY path, area ORDER BY path, area",
        )?;
        let mut rows = q.query([viewer])?;
        let mut out: Vec<Changer> = vec![];
        while let Some(r) = rows.next()? {
            let (path, name, area, n, last): (String, String, i64, i64, i64) = (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?);
            if out.last().is_none_or(|c| c.path != path) {
                out.push(Changer { name, path, last, counts: vec![] });
            }
            if let Some(c) = out.last_mut() {
                c.last = c.last.max(last);
                c.counts.push((numbered(&Area::ALL, 2, area)?, n as u64));
            }
        }
        out.sort_by(|a, b| b.last.cmp(&a.last).then_with(|| a.path.cmp(&b.path)));
        out.truncate(PAGE as usize);
        Ok(out)
    }

    /// Removes traffic, remotes, blocked connections, alerts and changes, and gives the space back.
    /// Apps, rules, devices and settings stay.
    pub fn clear(&mut self) -> Result<()> {
        self.history.clear()?;
        self.hour_rows = (0, 0);
        let db = &self.history.db;
        db.execute_batch("BEGIN; DELETE FROM remote; DELETE FROM blocked; DELETE FROM alert; DELETE FROM change; COMMIT;")?;
        db.execute_batch("VACUUM;")?;
        // The write-ahead log holds a copy of what was deleted until it is truncated.
        db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(())).optional()?;
        Ok(())
    }
}

fn country(r: &Remote) -> Option<String> {
    r.country.map(|c| String::from_utf8_lossy(&c).into_owned())
}

/// An unparsable address is shown as unspecified rather than hiding the row.
fn addr(s: String) -> IpAddr {
    s.parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))
}

/// Reads addr, port, host, country starting at column `i`.
fn remote_from(r: &Row, i: usize) -> Result<Remote> {
    let cc: Option<String> = r.get(i + 3)?;
    Ok(Remote { addr: addr(r.get(i)?), port: r.get(i + 1)?, host: r.get(i + 2)?, country: cc.and_then(|c| c.as_bytes().try_into().ok()) })
}

fn bytes(r: &Row, i: usize) -> Result<Bytes> {
    Ok(Bytes { down: r.get::<_, i64>(i)? as u64, up: r.get::<_, i64>(i + 1)? as u64 })
}

fn mode_name(m: Mode) -> &'static str {
    match m {
        Mode::Monitor => "monitor",
        Mode::Ask => "ask",
        Mode::BlockAll => "block_all",
    }
}

fn mode_from(name: &str) -> Option<Mode> {
    [Mode::Monitor, Mode::Ask, Mode::BlockAll].into_iter().find(|m| mode_name(*m) == name)
}

fn rule_from(n: i64) -> Result<Rule> {
    [Rule::Unset, Rule::Allow, Rule::Block].into_iter().find(|r| *r as i64 == n).ok_or(rusqlite::Error::IntegralValueOutOfRange(0, n))
}

const CHANGE: &str = "id, first, last, count, area, action, what, place, old, new, actor, name, path, earlier, many, undone";

fn change_from(r: &Row) -> Result<Change> {
    let actor = match r.get(10)? {
        0i64 => Actor::Program { name: r.get(11)?, path: r.get(12)? },
        1 => Actor::Ended,
        2 => Actor::Unknown,
        3 => Actor::NotReported,
        n => return Err(rusqlite::Error::IntegralValueOutOfRange(10, n)),
    };
    Ok(Change {
        id: r.get(0)?,
        first: r.get(1)?,
        last: r.get(2)?,
        count: r.get(3)?,
        area: numbered(&Area::ALL, 4, r.get(4)?)?,
        action: numbered(&Action::ALL, 5, r.get(5)?)?,
        what: r.get(6)?,
        place: r.get(7)?,
        before: r.get(8)?,
        after: r.get(9)?,
        actor,
        earlier: r.get(13)?,
        many: r.get(14)?,
        undone: r.get(15)?,
    })
}

fn numbered<T: Copy>(all: &[T], column: usize, n: i64) -> Result<T> {
    usize::try_from(n).ok().and_then(|i| all.get(i).copied()).ok_or(rusqlite::Error::IntegralValueOutOfRange(column, n))
}

fn kind_from(n: i64) -> Result<AlertKind> {
    use AlertKind::*;
    [FirstActivity, AppChanged, DnsChanged, ProxyChanged, NewDevice, PlanThreshold, Blocked, ServiceProblem, Tampering, Switched]
        .into_iter()
        .find(|k| *k as i64 == n)
        .ok_or(rusqlite::Error::IntegralValueOutOfRange(0, n))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    const NOW: i64 = 1_700_006_400;

    pub(crate) struct TempDir(pub std::path::PathBuf);
    impl TempDir {
        pub fn new(tag: &str) -> Self {
            static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!("orcawire-test-{}-{tag}-{n}", std::process::id()));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn id(signer: Option<&str>, hash: &str) -> Identity {
        Identity { name: "Tool".into(), product: "Tool Suite".into(), signer: signer.map(Into::into), sha256: Some(hash.into()) }
    }
    fn remote(a: [u8; 4], port: u16, host: Option<&str>, cc: &[u8; 2]) -> Remote {
        Remote { addr: a.into(), port, host: host.map(Into::into), country: Some(*cc) }
    }

    #[test]
    fn versioned_folders_share_a_rule_but_neighbours_do_not() {
        let k = |p: &str, i: &Identity| rule_key(p, i);
        let a = id(Some("Acme"), "1");
        let b = id(Some("Acme"), "2");
        let base = k(r"C:\Users\x\Tool\app-1.2.3\tool.exe", &a);
        assert_eq!(base, k(r"c:\users\x\Tool\app-1.10.0\Tool.exe", &b));
        assert_ne!(base, k(r"C:\Users\x\Tool\app-1.2.3\other.exe", &a));
        assert_ne!(base, k(r"C:\Users\y\Tool\app-1.2.3\tool.exe", &a));
        assert_ne!(base, k(r"C:\Users\x\Tool\app-1.2.3\tool.exe", &id(Some("Evil"), "1")));
        assert_ne!(base, k(r"C:\Users\x\Tool\app-1.2.3\tool.exe", &id(None, "1")));
        let store = |v: &str| k(&format!(r"C:\Program Files\WindowsApps\Acme.Tool_{v}_x64__8wek\tool.exe"), &a);
        assert_eq!(store("1.0.0.0"), store("12.4.1.0"));
        assert_ne!(k(r"C:\p\7-Zip\t.exe", &a), k(r"C:\p\8-Zip\t.exe", &a));
    }

    #[test]
    fn unsigned_files_match_path_and_contents() {
        let p = r"C:\dev\app-1.0\t.exe";
        assert_eq!(rule_key(p, &id(None, "aa")), rule_key(&p.to_uppercase(), &id(None, "aa")));
        assert_ne!(rule_key(p, &id(None, "aa")), rule_key(p, &id(None, "bb")));
        assert_ne!(rule_key(p, &id(None, "aa")), rule_key(r"C:\dev\app-1.1\t.exe", &id(None, "aa")));
    }

    #[test]
    fn state_survives_reopening() {
        let dir = TempDir::new("reopen");
        let file = dir.0.join("orcawire.db");
        let app = AppRow { id: 3, path: r"C:\a.exe".into(), first_seen: 5, identity: Some(id(None, "ff")), stamp: Stamp { size: 9, mtime: 8 }, reask: true };
        let rule = RuleRow { rule: Rule::Allow, expires: Some(NOW), boot: None, base: Rule::Block };
        let info = AppInfo { id: 3, path: String::new(), name: String::new(), publisher: None, rule: Rule::Unset, until: None, checked: false, first_seen: 0 };
        let prompt = Prompt { id: 77, app: info, remote: remote([1, 1, 1, 1], 443, None, b"AU"), inbound: false, attempts: 4, started_by: None };
        let dev = Device { addr: [192, 168, 0, 2].into(), mac: [1, 2, 3, 4, 5, 6], name: None, first_seen: 1, last_seen: 2 };
        let alert = Alert { id: 1, at: NOW, kind: AlertKind::ServiceProblem, app: None, detail: "x".into(), read: false };
        {
            let mut s = Store::open(&file).unwrap();
            s.apply(&[
                Write::App(app.clone()),
                Write::Rule(1, "k".into(), rule),
                Write::Prompt(prompt.clone()),
                Write::Device(dev.clone()),
                Write::Alert(alert.clone()),
                Write::Profile(Profile { id: 1, name: "Home".into() }, Mode::Ask),
                Write::Setting("plan", "1000 31".into()),
            ])
            .unwrap();
        }
        let s = Store::open(&file).unwrap();
        let l = s.load().unwrap();
        assert_eq!((l.apps, l.profiles[0].rules["k"], l.prompts, l.devices), (vec![app], rule, vec![prompt], vec![dev]));
        assert_eq!((l.profiles[0].mode, l.plan, l.last_alert), (Mode::Ask, Plan { limit: 1000, reset_day: 28 }, 1));
        assert_eq!(s.alerts(None).unwrap(), [alert]);
        assert!(s.alerts(Some(1)).unwrap().is_empty());
    }

    fn change(id: i64, area: Area, path: Option<&str>, owner: Option<&str>) -> ChangeRow {
        let actor = path.map_or(Actor::Unknown, |p| Actor::Program { name: p.to_uppercase(), path: p.into() });
        let change = Change {
            id, first: NOW, last: NOW + id, count: 2, area, action: Action::Renamed, what: format!("w{id}"), place: "p".into(),
            before: Some("b".into()), after: None, actor, earlier: id == 1, many: id == 2, undone: id == 3,
        };
        ChangeRow { change, owner: owner.map(Into::into) }
    }

    #[test]
    fn changes_are_kept_shown_to_their_user_and_cleared() {
        let mut s = Store::open(Path::new(":memory:")).unwrap();
        let rows = [
            change(1, Area::Files, Some("a"), Some("anna")),
            change(2, Area::Files, None, None),
            change(3, Area::Registry, Some("a"), None),
            change(4, Area::Usb, Some("b"), Some("ben")),
        ];
        s.apply(&rows.clone().map(Write::Change)).unwrap();
        s.apply(&[Write::Known("usb", vec![1, 2]), Write::Setting("tracking", "off".into())]).unwrap();
        let ids = |v: Vec<Change>| v.iter().map(|c| c.id).collect::<Vec<_>>();
        assert_eq!(s.changes(Some("anna"), None, None, None).unwrap(), [2, 1, 0].map(|i| rows[i].change.clone()));
        assert_eq!(ids(s.changes(None, None, None, None).unwrap()), [3, 2], "nobody is signed in");
        assert_eq!(ids(s.changes(Some("anna"), Some(Area::Files), None, None).unwrap()), [2, 1]);
        assert_eq!(ids(s.changes(Some("anna"), None, Some("a"), Some(3)).unwrap()), [1]);
        assert_eq!((s.change(4).unwrap(), s.change(5).unwrap()), (Some(rows[3].clone()), None));
        let by = s.changers(Some("anna")).unwrap();
        assert_eq!(by, [Changer { name: "A".into(), path: "a".into(), last: NOW + 3, counts: vec![(Area::Files, 2), (Area::Registry, 2)] }]);
        // The same id again is the same row, grown.
        let mut grown = rows[0].clone();
        grown.change.count = 9;
        s.apply(&[Write::Change(grown)]).unwrap();
        assert_eq!(s.changes(Some("anna"), None, None, Some(2)).unwrap()[0].count, 9);
        let l = s.load().unwrap();
        assert_eq!((l.tracking, l.last_change, l.known["usb"].as_slice()), (false, 4, &[1u8, 2][..]));
        s.clear().unwrap();
        assert!(s.changes(Some("anna"), None, None, None).unwrap().is_empty());
        s.apply(&[Write::ForgetKnown]).unwrap();
        assert!(s.load().unwrap().known.is_empty());
    }

    #[test]
    fn changes_are_limited_by_number_and_age() {
        let mut s = Store::open(Path::new(":memory:")).unwrap();
        let many: Vec<_> = (1..=MAX_OTHER_CHANGES + 50).map(|i| Write::Change(change(i, Area::Usb, None, None))).collect();
        s.apply(&many).unwrap();
        s.apply(&[Write::Change(change(9_999, Area::Files, None, None))]).unwrap();
        let count = |s: &Store| s.history.db.query_row("SELECT COUNT(*), MIN(id) FROM change", [], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))).unwrap();
        s.trim_changes(NOW).unwrap();
        assert_eq!(count(&s), (MAX_OTHER_CHANGES + 1, 51));
        s.trim_changes(NOW + CHANGES_KEEP + 9_000).unwrap();
        assert_eq!(count(&s), (1, 9_999));
    }

    #[test]
    fn usage_groups_by_every_dimension() {
        let mut s = Store::init(Connection::open_in_memory().unwrap()).unwrap();
        let use_ = |app, r, down| RemoteUse { hour: NOW, app, remote: r, bytes: Bytes { down, up: 1 } };
        let batch = || Batch {
            seconds: vec![(NOW, 1, Bytes { down: 30, up: 2 }), (NOW, 2, Bytes { down: 5, up: 1 })],
            remotes: vec![
                use_(1, remote([1, 1, 1, 1], 443, None, b"AU"), 10),
                use_(1, remote([8, 8, 8, 8], 53, Some("dns.example"), b"US"), 20),
                use_(2, remote([8, 8, 8, 8], 443, Some("dns.example"), b"US"), 5),
            ],
            blocked: vec![BlockedRow { at: NOW, app: 2, remote: remote([9, 9, 9, 9], 80, None, b"CH"), reason: BlockReason::BlockAll, count: 3 }],
        };
        s.flush(&batch(), NOW).unwrap();
        s.flush(&batch(), NOW).unwrap();
        let get = |by| s.usage(by, NOW + 5, NOW + 1, NOW + 60).unwrap().into_iter().map(|r| (r.key, r.bytes.down)).collect::<Vec<_>>();
        let want = |v: &[(&str, u64)]| v.iter().map(|(k, d)| (k.to_string(), *d)).collect::<Vec<_>>();
        assert_eq!(get(Dimension::Host), want(&[("dns.example", 50), ("1.1.1.1", 20)]));
        assert_eq!(get(Dimension::Country), want(&[("US", 50), ("AU", 20)]));
        assert_eq!(get(Dimension::Port), want(&[("53", 40), ("443", 30)]));
        assert_eq!(s.usage(Dimension::App, NOW + 5, NOW, NOW + 60).unwrap()[0], UsageRow { key: "1".into(), bytes: Bytes { down: 60, up: 4 }, apps: vec![], more: 0 });
        let r = s.remotes(1, NOW, NOW + 60).unwrap();
        assert_eq!(r[0], (remote([8, 8, 8, 8], 53, Some("dns.example"), b"US"), Bytes { down: 40, up: 2 }));
        assert_eq!(s.blocked().unwrap()[0], batch().blocked[0]);
    }

    #[test]
    fn busy_hours_are_bounded_and_totals_kept_and_clearing_shrinks_the_file() {
        let dir = TempDir::new("clear");
        let file = dir.0.join("orcawire.db");
        let mut s = Store::open(&file).unwrap();
        s.apply(&[Write::Rule(1, "k".into(), RuleRow { rule: Rule::Block, expires: None, boot: None, base: Rule::Unset })]).unwrap();
        for part in 0..2u32 {
            let remotes = (0..4_000u32)
                .map(|i| RemoteUse {
                    hour: NOW,
                    app: 1,
                    remote: Remote { addr: std::net::Ipv4Addr::from(0x0b000000 + part * 4_000 + i).into(), port: i as u16, host: Some(format!("host-{part}-{i}.example.com")), country: Some(*b"US") },
                    bytes: Bytes { down: 1, up: 1 },
                })
                .collect();
            s.flush(&Batch { remotes, ..Default::default() }, NOW).unwrap();
        }
        let rows: i64 = s.history.db.query_row("SELECT COUNT(*) FROM remote", [], |r| r.get(0)).unwrap();
        assert!(rows <= REMOTES_PER_HOUR + 1, "{rows}");
        assert_eq!(s.usage(Dimension::Country, NOW, NOW, NOW + 1).unwrap()[0].bytes, Bytes { down: 8_000, up: 8_000 });
        let size = |f: &Path| std::fs::metadata(f).map_or(0, |m| m.len()) + std::fs::metadata(f.with_extension("db-wal")).map_or(0, |m| m.len());
        let before = size(&file);
        s.clear().unwrap();
        assert!(size(&file) < before / 2, "{} of {before}", size(&file));
        assert!(!std::fs::read(&file).unwrap().windows(8).any(|w| w == b"host-0-1"));
        assert_eq!(s.load().unwrap().profiles[0].rules.len(), 1);
    }

    #[test]
    fn a_damaged_or_unknown_configuration_means_monitor() {
        let dir = TempDir::new("damaged");
        let file = dir.0.join("orcawire.db");
        std::fs::write(&file, vec![0x5a; 9_000]).unwrap();
        let (s, l) = Store::open_or_recover(&file, NOW);
        assert_eq!(l.profiles[0].mode, Mode::Monitor);
        assert!(l.problem.is_some() && file.exists());
        assert_eq!(std::fs::read_dir(&dir.0).unwrap().filter(|f| f.as_ref().unwrap().file_name().to_string_lossy().contains("damaged")).count(), 1);
        s.history.db.execute("UPDATE profile SET mode='lockdown'", []).unwrap();
        let l = s.load().unwrap();
        assert!(l.problem.is_some() && l.profiles[0].mode == Mode::Monitor);
        // One bad rule makes the whole set untrustworthy, even with a valid saved mode.
        s.history.db.execute_batch("UPDATE profile SET mode='ask'; INSERT INTO rule VALUES(1,'k',9,NULL,NULL,0);").unwrap();
        drop(s);
        let (_, l) = Store::open_or_recover(&file, NOW + 1);
        assert!(l.profiles[0].mode == Mode::Monitor && l.problem.is_some() && l.profiles[0].rules.is_empty());
        s_newer(&dir.0.join("newer.db"));
    }

    fn s_newer(file: &Path) {
        Connection::open(file).unwrap().execute_batch("PRAGMA user_version=99").unwrap();
        assert!(Store::open_or_recover(file, NOW).1.problem.is_some());
        assert!(file.exists());
    }

    /// Exactly what version 1 created, so the user's own database is what gets tested.
    pub(crate) const SCHEMA_1: &str = "
        CREATE TABLE IF NOT EXISTS t_sec(at INTEGER, app INTEGER, down INTEGER NOT NULL, up INTEGER NOT NULL, PRIMARY KEY(at, app)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS t_min(at INTEGER, app INTEGER, down INTEGER NOT NULL, up INTEGER NOT NULL, PRIMARY KEY(at, app)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS t_hour(at INTEGER, app INTEGER, down INTEGER NOT NULL, up INTEGER NOT NULL, PRIMARY KEY(at, app)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS setting(k TEXT PRIMARY KEY, v TEXT NOT NULL) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS app(id INTEGER PRIMARY KEY, path TEXT NOT NULL, first_seen INTEGER NOT NULL,
           name TEXT, product TEXT, signer TEXT, sha256 TEXT, size INTEGER NOT NULL, mtime INTEGER NOT NULL, reask INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS rule(k TEXT PRIMARY KEY, rule INTEGER NOT NULL, expires INTEGER, boot INTEGER, base INTEGER NOT NULL) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS prompt(app INTEGER PRIMARY KEY, id INTEGER NOT NULL, addr TEXT NOT NULL, port INTEGER NOT NULL,
           host TEXT, country TEXT, inbound INTEGER NOT NULL, attempts INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS alert(id INTEGER PRIMARY KEY, at INTEGER NOT NULL, kind INTEGER NOT NULL, app INTEGER, detail TEXT NOT NULL, read INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS blocked(id INTEGER PRIMARY KEY, at INTEGER NOT NULL, app INTEGER NOT NULL, addr TEXT NOT NULL, port INTEGER NOT NULL,
           host TEXT, country TEXT, reason INTEGER NOT NULL, count INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS remote(at INTEGER, app INTEGER, addr TEXT, port INTEGER, country TEXT, host TEXT,
           down INTEGER NOT NULL, up INTEGER NOT NULL, PRIMARY KEY(at, app, addr, port, country)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS device(mac BLOB PRIMARY KEY, addr TEXT NOT NULL, name TEXT, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL) WITHOUT ROWID;";

    #[test]
    fn a_version_1_database_keeps_everything() {
        let dir = TempDir::new("migrate");
        // Also one whose first start was cut short before the version was set.
        for (name, version) in [("weir.db", 1), ("short.db", 0)] {
            let file = dir.0.join(name);
            let old = Connection::open(&file).unwrap();
            old.execute_batch(&format!("PRAGMA journal_mode=WAL; {SCHEMA_1} PRAGMA user_version={version};
                INSERT INTO setting VALUES('mode','ask'),('plan','5000 3'),('plan_used','1 2 0'),('dns','a\tb');
                INSERT INTO app VALUES(4,'C:\\a.exe',5,'A','P','Acme',NULL,9,8,1);
                INSERT INTO rule VALUES('allow',1,NULL,NULL,0),('block',2,{NOW},NULL,1),('boot',1,NULL,77,2);
                INSERT INTO prompt VALUES(4,99,'1.1.1.1',443,NULL,'AU',0,3);
                INSERT INTO alert VALUES(7,{NOW},0,4,'first',0);
                INSERT INTO blocked VALUES(1,{NOW},4,'9.9.9.9',80,NULL,'CH',2,3);
                INSERT INTO remote VALUES({NOW},4,'8.8.8.8',53,'US','dns.example',20,1);
                INSERT INTO device VALUES(x'010203040506','192.168.0.2','Phone',1,2);
                INSERT INTO t_sec VALUES({NOW},4,30,2); INSERT INTO t_min VALUES({NOW},4,30,2); INSERT INTO t_hour VALUES({NOW},4,30,2);"))
                .unwrap();
            drop(old);
            // Opening twice: the second start must find nothing left to do.
            for _ in 0..2 {
                let (s, l) = Store::open_or_recover(&file, NOW);
                assert_eq!(l.problem, None);
                assert_eq!((l.firewall, l.recording, l.current, l.profiles.len()), (true, true, 1, 1));
                let p = &l.profiles[0];
                assert_eq!((p.profile.name.as_str(), p.mode, p.rules.len()), ("Default", Mode::Ask, 3));
                assert_eq!(p.rules["allow"], RuleRow { rule: Rule::Allow, expires: None, boot: None, base: Rule::Unset });
                assert_eq!(p.rules["block"], RuleRow { rule: Rule::Block, expires: Some(NOW), boot: None, base: Rule::Allow });
                assert_eq!(p.rules["boot"], RuleRow { rule: Rule::Allow, expires: None, boot: Some(77), base: Rule::Block });
                assert_eq!((l.apps[0].id, l.apps[0].reask, l.apps[0].identity.as_ref().unwrap().signer.as_deref()), (4, true, Some("Acme")));
                assert_eq!((l.plan, l.settings["plan_used"].as_str(), l.settings["dns"].as_str()), (Plan { limit: 5000, reset_day: 3 }, "1 2 0", "a\tb"));
                assert_eq!((l.prompts[0].id, l.prompts[0].attempts, l.last_alert), (99, 3, 7));
                assert_eq!((l.devices[0].name.as_deref(), l.devices[0].mac), (Some("Phone"), [1, 2, 3, 4, 5, 6]));
                assert_eq!((s.alerts(None).unwrap()[0].detail.as_str(), s.blocked().unwrap()[0].count), ("first", 3));
                assert_eq!(s.history.range(NOW + 5, NOW, NOW + 60, 1, None).unwrap(), [Bytes { down: 30, up: 2 }]);
                assert_eq!(s.usage(Dimension::Host, NOW + 5, NOW, NOW + 60).unwrap()[0].key, "dns.example");
            }
        }
    }

    #[test]
    fn an_unknown_profile_in_use_means_the_first_one_and_monitor() {
        let mut s = Store::open(Path::new(":memory:")).unwrap();
        let two = Profile { id: 2, name: "Two".into() };
        s.apply(&[Write::Profile(Profile { id: 1, name: "One".into() }, Mode::BlockAll), Write::Profile(two, Mode::Ask), Write::Setting("profile", "2".into())]).unwrap();
        assert_eq!((s.load().unwrap().current, s.load().unwrap().problem), (2, None));
        s.apply(&[Write::DeleteProfile(2)]).unwrap();
        let l = s.load().unwrap();
        assert!(l.current == 1 && l.profiles[0].mode == Mode::Monitor && l.problem.is_some());
    }

    #[test]
    fn usage_rows_name_their_apps() {
        let mut s = Store::open(Path::new(":memory:")).unwrap();
        // Made to collide: few hosts, ports and countries, many apps, equal totals.
        let mut x = 88_172_645_463_325_252u64;
        let mut roll = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 20) % n
        };
        let remotes: Vec<RemoteUse> = (0..1_500)
            .map(|_| {
                let a = [10, 0, roll(3) as u8, roll(4) as u8];
                let host = (a[2] == 1).then_some(["a.example", "b.example"][roll(2) as usize]);
                RemoteUse { hour: NOW - 3_600 * roll(4) as i64, app: 1 + roll(12) as AppId, remote: remote(a, [443, 80, 53][roll(3) as usize], host, [b"US", b"AU"][roll(2) as usize]), bytes: Bytes { down: 1 + roll(3), up: roll(2) } }
            })
            .collect();
        s.flush(&Batch { remotes, ..Default::default() }, NOW).unwrap();
        let (from, to) = (NOW - 2 * 3_600, NOW + 1);
        for (by, key) in [(Dimension::Host, "COALESCE(host, addr)"), (Dimension::Country, "country"), (Dimension::Port, "CAST(port AS TEXT)")] {
            let rows = s.usage(by, NOW, from, to).unwrap();
            let ask = |what: &str, end: &str| -> Vec<(String, AppId, Bytes)> {
                let mut q = s.history.db.prepare(&format!("SELECT {key}, {what}, SUM(down), SUM(up) FROM remote WHERE at >= {from} AND at < {to} {end}")).unwrap();
                q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, bytes(r, 2)?))).unwrap().collect::<Result<_>>().unwrap()
            };
            let totals = ask("0", "GROUP BY 1 ORDER BY SUM(down+up) DESC, 1");
            assert_eq!(rows.iter().map(|r| (r.key.clone(), 0, r.bytes)).collect::<Vec<_>>(), totals);
            let apps = ask("app", "GROUP BY 1, app ORDER BY SUM(down+up) DESC, app");
            for r in &rows {
                let all: Vec<_> = apps.iter().filter(|a| a.0 == r.key).map(|a| (a.1, a.2)).collect();
                assert_eq!((&r.apps[..], r.more as usize), (&all[..all.len().min(8)], all.len().saturating_sub(8)), "{}", r.key);
            }
            assert!(rows.iter().any(|r| r.more > 0));
        }
    }

    /// 90 days and as many rows as are ever kept: `cargo test --release large -- --ignored --nocapture`.
    #[test]
    #[ignore = "a measurement, takes a while"]
    fn a_large_database_answers_quickly() {
        let dir = TempDir::new("large");
        let s = Store::open(&dir.0.join("orcawire.db")).unwrap();
        s.history.db.execute_batch(&format!(
            "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i < {MAX_REMOTE_ROWS}-1)
             INSERT INTO remote SELECT {NOW} - 3600*(i*2160/{MAX_REMOTE_ROWS}), i*7919%150, (i*31%223)||'.'||(i/7%256)||'.'||(i/3%256)||'.'||(i%256), CASE i%5 WHEN 0 THEN 80 WHEN 1 THEN i%60000 ELSE 443 END,
                substr('USDEFRNLGBJP', 1+2*(i%6), 2), CASE WHEN i%3 THEN 'edge-'||(i*17%40000)||'.cdn.example.com' END, i%100000, i%5000 FROM n;"
        )).unwrap();
        for by in [Dimension::Host, Dimension::Country, Dimension::Port] {
            for days in [90, 7, 1] {
                let t = std::time::Instant::now();
                let rows = s.usage(by, NOW, NOW - days * 86_400, NOW + 1).unwrap();
                println!("{by:?} over {days} days: {} ms for {} rows", t.elapsed().as_millis(), rows.len());
            }
        }
    }
}
