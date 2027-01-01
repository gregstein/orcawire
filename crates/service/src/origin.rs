//! Which program started which, for people wondering what an unfamiliar one is.
//!
//! One snapshot of all processes is compared with the one before it. Each process keeps its line of
//! parents from the moment it is first seen, so they can be named after they have ended.
//!
//! Windows lets any user ask for the ids, paths, parents, services and ports of all processes, so
//! none of that is news to whoever reads a trace. Account names and programs that have ended are
//! not open to all: see [`may_name`] and [`Start::shown_to`]. Command lines stay out, as they can
//! hold other people's secrets.
use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::File;
use std::io::Read;
use std::mem::size_of;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use orcawire_proto::{FileFacts, Launch, Parent, Running, Trace};
use sha2::{Digest, Sha256};
use windows::core::PWSTR;
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, FILETIME, HANDLE};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_LISTENER, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::Security::{GetLengthSid, GetTokenInformation, LookupAccountSidW, TokenUser, PSID, SID_NAME_USE, TOKEN_QUERY, TOKEN_USER};
use windows::Win32::Storage::FileSystem::{GetFinalPathNameByHandleW, FILE_NAME_NORMALIZED};
use windows::Win32::System::Threading::{GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};

use crate::identity::{claims, file_stem, path_key, ticks_ms, Claims, Identity, Process, SYSTEM};
use crate::pipe::console_session;

const MAX_PARENTS: usize = 8;
const MAX_RUNNING: usize = 32;
const MAX_PORTS: usize = 32;
const LAUNCHES_PER_PATH: usize = 5;
const MAX_LAUNCHES: usize = 2000;
const MAX_HASHED: u64 = 512 << 20;
const MAX_FILES: usize = 1024;
/// Longer paths are left out, so that no trace outgrows a frame.
const MAX_PATH: usize = 1024;

/// Without news from the network, processes are still looked at this often: a parent can only be
/// named later if it was running during one of these looks.
const LOOK_EVERY: Duration = Duration::from_secs(15);
/// Shortest time between two looks caused by traffic, whatever arrives.
const LOOK_AGAIN: Duration = Duration::from_millis(500);
const STILL_CURRENT: Duration = Duration::from_secs(2);

pub struct Origin {
    ids: Arc<Identity>,
    seen: Mutex<Seen>,
    files: Mutex<HashMap<String, (Stamp, Claims)>>,
    hashes: Mutex<HashMap<String, (Stamp, String)>>,
}

/// Size and last change.
type Stamp = (u64, u64);

#[derive(Default)]
struct Seen {
    /// What ran at the last look, by process id.
    live: HashMap<u32, Arc<Entry>>,
    looked: Option<Instant>,
    /// Starts of programs that used the network, newest first, by path key.
    launches: HashMap<String, Vec<Start>>,
}

#[derive(Debug, PartialEq)]
struct Proc {
    pid: u32,
    /// In Windows' own 100 ns steps. With the id it names one process for good.
    created: i64,
    /// File name, which even processes without a path have.
    image: String,
    path: Option<String>,
    key: Option<String>,
}

struct Entry {
    me: Arc<Proc>,
    session: u32,
    /// Nearest first. Flat and capped, so programs that keep restarting themselves cost nothing.
    parents: Vec<Arc<Proc>>,
    noted: AtomicBool,
}

struct Start {
    who: Arc<Proc>,
    session: u32,
    parents: Vec<Arc<Proc>>,
}

impl Start {
    /// What someone else ran earlier is theirs to know. Session 0 holds only Windows and services, and
    /// the number of any other is not used again before a restart.
    fn shown_to(&self, viewer: u32) -> bool {
        self.session == 0 || self.session == viewer
    }
}

/// One process in a snapshot.
#[derive(Clone, Debug)]
struct Row {
    pid: u32,
    /// The id its parent had. By now it may belong to another process.
    parent: u32,
    created: i64,
    session: u32,
    image: String,
}

impl Entry {
    /// The first process of its program, and who started that. Browsers and the like start dozens of
    /// copies of themselves, which says nothing about where they come from.
    fn origin(&self) -> (&Arc<Proc>, &[Arc<Proc>]) {
        let own = self.parents.iter().take_while(|p| self.me.key.is_some() && p.key == self.me.key).count();
        (own.checked_sub(1).map_or(&self.me, |last| &self.parents[last]), &self.parents[own..])
    }
}

impl Seen {
    /// `rows` with the path of each process that was not in `live` before.
    fn merge(&mut self, mut rows: Vec<(Row, Option<String>)>, looked: Instant) {
        // Two threads looked at once and the later one was quicker.
        if self.looked.is_some_and(|t| t >= looked) {
            return;
        }
        self.looked = Some(looked);
        let before = std::mem::take(&mut self.live);
        // Parents come before their children.
        rows.sort_by_key(|(r, _)| r.created);
        for (row, path) in rows {
            if let Some(known) = before.get(&row.pid).filter(|e| e.me.created == row.created) {
                self.live.insert(row.pid, known.clone());
                continue;
            }
            // Windows gives ids out again. A process created after this one did not start it, but the
            // one that had the id at the last look may have.
            let holders = [self.live.get(&row.parent), before.get(&row.parent)].into_iter().flatten();
            let parent = holders.filter(|p| p.me.created < row.created).max_by_key(|p| p.me.created);
            let parents = parent.map_or(vec![], |p| {
                [&p.me].into_iter().chain(&p.parents).take(MAX_PARENTS).cloned().collect()
            });
            let path = path.filter(|p| p.len() <= MAX_PATH);
            let me = Proc { pid: row.pid, created: row.created, image: row.image, key: path.as_deref().map(path_key), path };
            let entry = Arc::new(Entry { me: Arc::new(me), session: row.session, parents, noted: AtomicBool::new(false) });
            self.live.insert(row.pid, entry.clone());
            // Later starts of a program that used the network matter too.
            if entry.me.key.as_ref().is_some_and(|k| self.launches.contains_key(k)) {
                self.note(&entry);
            }
        }
    }

    fn note(&mut self, entry: &Entry) {
        let (who, parents) = entry.origin();
        let Some(key) = &who.key else { return };
        if entry.noted.swap(true, Ordering::Relaxed) {
            return;
        }
        let list = self.launches.entry(key.clone()).or_default();
        if list.iter().any(|s| s.who == *who) {
            return;
        }
        list.push(Start { who: who.clone(), session: entry.session, parents: parents.to_vec() });
        list.sort_by_key(|s| -s.who.created);
        list.truncate(LAUNCHES_PER_PATH);
        if self.launches.values().map(Vec::len).sum::<usize>() > MAX_LAUNCHES {
            // A quarter of the paths at once, so this stays rare.
            let mut ages: Vec<i64> = self.launches.values().map(|l| l[0].who.created).collect();
            let middle = ages.len() / 4;
            let cutoff = *ages.select_nth_unstable(middle).1;
            self.launches.retain(|_, l| l[0].who.created > cutoff);
        }
    }

    fn note_running(&mut self, key: &str) -> bool {
        let found: Vec<_> = self.live.values().filter(|e| e.me.key.as_deref() == Some(key)).cloned().collect();
        found.iter().for_each(|e| self.note(e));
        !found.is_empty()
    }

    fn is_running(&self, p: &Proc) -> bool {
        self.live.get(&p.pid).is_some_and(|e| e.me.created == p.created)
    }
}

impl Origin {
    pub fn new(ids: Arc<Identity>) -> Origin {
        Origin { ids, seen: Mutex::default(), files: Mutex::default(), hashes: Mutex::default() }
    }

    /// Call once a second with the processes that had traffic, or with none.
    pub fn watch<'a>(&self, active: impl Iterator<Item = &'a Arc<Process>>) {
        self.look(LOOK_EVERY);
        for p in active.filter(|p| p.path != SYSTEM) {
            let find = || lock(&self.seen).live.get(&p.pid).filter(|e| ticks_ms(e.me.created) == p.created_ms).cloned();
            let found = find().or_else(|| {
                self.look(LOOK_AGAIN);
                find()
            });
            if let Some(entry) = found.filter(|e| !e.noted.load(Ordering::Relaxed)) {
                lock(&self.seen).note(&entry);
            }
        }
    }

    /// Drops name only the file, so every process running from it is noted.
    pub fn dropped(&self, path: &str) {
        if path == SYSTEM {
            return;
        }
        let key = path_key(path);
        {
            let mut seen = lock(&self.seen);
            if seen.looked.is_some_and(|t| t.elapsed() < STILL_CURRENT) && seen.note_running(&key) {
                return;
            }
        }
        self.look(LOOK_AGAIN);
        lock(&self.seen).note_running(&key);
    }

    /// Never holds the lock while asking Windows.
    fn look(&self, max_age: Duration) {
        if lock(&self.seen).looked.is_some_and(|t| t.elapsed() < max_age) {
            return;
        }
        let looked = Instant::now();
        let Some(rows) = snapshot() else { return };
        let known: Vec<bool> = {
            let seen = lock(&self.seen);
            rows.iter().map(|r| seen.live.get(&r.pid).is_some_and(|e| e.me.created == r.created)).collect()
        };
        let rows = rows.into_iter().zip(known).map(|(row, known)| {
            let path = if known { None } else { self.path_of(&row) };
            (row, path)
        });
        let rows = rows.collect();
        lock(&self.seen).merge(rows, looked);
    }

    fn path_of(&self, row: &Row) -> Option<String> {
        if row.pid == 4 {
            return Some(SYSTEM.into());
        }
        let nt = image_path(row.pid)?;
        // The process may have ended since the snapshot and its id may be in use again.
        let same = nt.rsplit('\\').next().is_some_and(|name| path_key(name) == path_key(&row.image));
        same.then(|| self.ids.from_nt(&nt))
    }

    pub fn trace(&self, path: &str) -> Trace {
        if path == SYSTEM {
            let description = Some("The Windows kernel and its drivers. It is part of Windows, not a program file.".into());
            return Trace { file: FileFacts { description, ..Default::default() }, ..Default::default() };
        }
        let key = path_key(path);
        self.look(Duration::ZERO);
        let viewer = console_session();
        let (mut running, ended) = {
            let seen = lock(&self.seen);
            let running: Vec<_> = seen.live.values().filter(|e| e.me.key.as_deref() == Some(&key)).cloned().collect();
            let ended = seen.launches.get(&key).into_iter().flatten().filter(|s| s.shown_to(viewer) && !seen.is_running(&s.who));
            let ended: Vec<_> = ended.map(|s| (s.who.created, s.parents.clone())).collect();
            (running, ended)
        };
        // When some must be left out, those are a program's own helpers, not its main process.
        running.sort_by_key(|e| (e.origin().0.pid != e.me.pid, -e.me.created));
        running.truncate(MAX_RUNNING);
        running.sort_by_key(|e| -e.me.created);

        let mut ports = if running.is_empty() { HashMap::new() } else { ports() };
        let mut accounts = HashMap::new();
        let running = running.iter().map(|e| Running {
            pid: e.me.pid,
            started: unix(e.me.created),
            user: user(&e.me, e.session == viewer, &mut accounts),
            services: self.ids.services(e.me.pid),
            listening: ports.remove(&e.me.pid).unwrap_or_default(),
            parents: self.name_all(&e.parents),
        });
        let running = running.collect();
        let launches = ended.iter().map(|(at, parents)| Launch { at: unix(*at), parents: self.name_all(parents) }).collect();
        Trace { file: self.facts(path), running, launches }
    }

    /// Who started the newest running copy, else the last one remembered.
    pub fn started_by(&self, path: &str) -> Option<String> {
        let key = path_key(path);
        self.look(LOOK_AGAIN / 2);
        let viewer = console_session();
        let parent = {
            let seen = lock(&self.seen);
            let newest = seen.live.values().filter(|e| e.me.key.as_deref() == Some(&key)).max_by_key(|e| e.me.created);
            match newest {
                Some(e) => e.origin().1.first().cloned(),
                None => seen.launches.get(&key).and_then(|l| l.iter().find(|s| s.shown_to(viewer))?.parents.first().cloned()),
            }
        }?;
        Some(self.name(&parent))
    }

    fn name_all(&self, parents: &[Arc<Proc>]) -> Vec<Parent> {
        parents.iter().map(|p| Parent { pid: p.pid, name: self.name(p), path: p.path.clone(), app: None }).collect()
    }

    fn name(&self, p: &Proc) -> String {
        if p.image.eq_ignore_ascii_case("svchost.exe") && lock(&self.seen).is_running(p) {
            if let Some(service) = host_name(&self.ids.services(p.pid)) {
                return service.into();
            }
        }
        let Some(path) = &p.path else { return file_stem(&p.image) };
        if path == SYSTEM {
            return "Windows kernel".into();
        }
        self.claims(path).and_then(|c| c.description.or(c.product)).unwrap_or_else(|| file_stem(path))
    }

    /// Kept after the file is gone: installers often delete what they ran.
    fn claims(&self, path: &str) -> Option<Claims> {
        let key = path_key(path);
        let now = stamp(path);
        let hit = lock(&self.files).get(&key).filter(|(then, _)| now.is_none_or(|now| now == *then)).map(|(_, c)| c.clone());
        if hit.is_some() || now.is_none() {
            return hit;
        }
        let found = claims(path).unwrap_or_default();
        put(&mut lock(&self.files), key, (now?, found.clone()));
        Some(found)
    }

    fn facts(&self, path: &str) -> FileFacts {
        let Some((file, meta)) = open_itself(path) else { return FileFacts::default() };
        let c = self.claims(path).unwrap_or_default();
        let time = |t: u64| (t != 0).then(|| unix(t as i64));
        FileFacts {
            description: c.description,
            company: c.company,
            product: c.product,
            version: c.version,
            created: time(meta.creation_time()),
            modified: time(meta.last_write_time()),
            size: meta.len(),
            sha256: self.hash(path, file),
        }
    }

    /// Slow the first time only. `None` for files that are huge, changing or not on this PC.
    fn hash(&self, path: &str, file: File) -> Option<String> {
        let (key, before) = (path_key(path), stamp(path)?);
        if let Some((_, hash)) = lock(&self.hashes).get(&key).filter(|(then, _)| *then == before) {
            return Some(hash.clone());
        }
        if before.0 > MAX_HASHED {
            return None;
        }
        let mut file = file.take(before.0 + 1);
        let (mut hasher, mut buffer) = (Sha256::new(), vec![0; 256 << 10]);
        loop {
            match file.read(&mut buffer).ok()? {
                0 => break,
                n => hasher.update(&buffer[..n]),
            }
        }
        if stamp(path) != Some(before) {
            return None;
        }
        let hash: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
        put(&mut lock(&self.hashes), key, (before, hash.clone()));
        Some(hash)
    }
}

/// A shared service process is best known by what it does. Several services share one only in a few
/// fixed groups: the largest is the one that starts Store apps and their helpers.
pub fn host_name(services: &[(String, String)]) -> Option<&str> {
    let named = |name: &str| services.iter().find(|s| s.0.eq_ignore_ascii_case(name));
    let only = || (services.len() == 1).then(|| &services[0]);
    only().or_else(|| named("Schedule")).or_else(|| named("DcomLaunch")).map(|s| s.1.as_str())
}

/// Files on a server are left alone: one that does not answer would hold a worker for a minute.
fn local_file(path: &str) -> Option<std::fs::Metadata> {
    // Offline, or fetched from the cloud when opened or read.
    const ELSEWHERE: u32 = 0x1000 | 0x4_0000 | 0x40_0000;
    if path.starts_with(r"\\") || !path.contains('\\') {
        return None;
    }
    std::fs::metadata(path).ok().filter(|m| m.is_file() && m.file_attributes() & ELSEWHERE == 0)
}

/// The file at `path`, unless a link leads somewhere else by now. The paths of apps have none in them,
/// and whoever owns a folder could put one in later to learn about a file they may not read.
fn open_itself(path: &str) -> Option<(File, std::fs::Metadata)> {
    local_file(path)?;
    let file = File::open(path).ok()?;
    let mut real = [0u16; MAX_PATH + 8];
    // SAFETY: the handle is open and the buffer carries its own length.
    let n = unsafe { GetFinalPathNameByHandleW(HANDLE(file.as_raw_handle()), &mut real, FILE_NAME_NORMALIZED) } as usize;
    // A longer path gives the room it needs, which is not in the buffer either.
    let real = String::from_utf16_lossy(real.get(..n)?);
    let meta = file.metadata().ok()?;
    (path_key(real.strip_prefix(r"\\?\")?) == path_key(path)).then_some((file, meta))
}

fn stamp(path: &str) -> Option<Stamp> {
    local_file(path).map(|m| (m.len(), m.last_write_time()))
}

fn put<V>(map: &mut HashMap<String, V>, key: String, value: V) {
    if map.len() >= MAX_FILES {
        map.clear();
    }
    map.insert(key, value);
}

fn unix(ticks: i64) -> i64 {
    ticks_ms(ticks).div_euclid(1000)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ---- Asking Windows ----

const PROCESSES: u32 = 5;
const IMAGE_BY_PID: u32 = 88;
const TOO_SMALL: i32 = 0xC000_0004_u32 as i32;

#[link(name = "ntdll")]
extern "system" {
    fn NtQuerySystemInformation(class: u32, info: *mut c_void, len: u32, needed: *mut u32) -> i32;
}

/// All processes with their parents and creation times from one call, which the documented ways need
/// a handle to every process for.
fn snapshot() -> Option<Vec<Row>> {
    let mut words = vec![0u64; 96 << 10]; // 768 KiB
    for _ in 0..6 {
        let (len, mut needed) = (words.len() * 8, 0);
        // SAFETY: the buffer is writable for `len` bytes and aligned for its records.
        let status = unsafe { NtQuerySystemInformation(PROCESSES, words.as_mut_ptr().cast(), len as u32, &mut needed) };
        if status == TOO_SMALL && (needed as usize) < 256 << 20 {
            // More may have started by the next try.
            words = vec![0; (needed as usize).max(len) / 8 + (16 << 10)];
            continue;
        }
        if status < 0 {
            return None;
        }
        // SAFETY: a byte view of initialised memory that ends with the borrow.
        let bytes = unsafe { std::slice::from_raw_parts(words.as_ptr().cast::<u8>(), len) };
        return Some(parse(bytes, words.as_ptr() as usize));
    }
    None
}

/// SYSTEM_PROCESS_INFORMATION on 64-bit Windows. `base` is the address the records were written to.
fn parse(all: &[u8], base: usize) -> Vec<Row> {
    fn at<const N: usize>(b: &[u8], from: usize) -> Option<[u8; N]> {
        b.get(from..)?.first_chunk().copied()
    }
    let (mut rows, mut start) = (vec![], 0usize);
    while let Some(b) = all.get(start..) {
        let row = || {
            let name_len = u16::from_le_bytes(at(b, 56)?) as usize;
            let name_at = (u64::from_le_bytes(at(b, 64)?) as usize).wrapping_sub(base);
            let name = name_at.checked_add(name_len).and_then(|end| all.get(name_at..end)).unwrap_or_default();
            let name: Vec<u16> = name.as_chunks::<2>().0.iter().map(|u| u16::from_le_bytes(*u)).collect();
            Some(Row {
                pid: u64::from_le_bytes(at(b, 80)?) as u32,
                parent: u64::from_le_bytes(at(b, 88)?) as u32,
                created: i64::from_le_bytes(at(b, 32)?),
                session: u32::from_le_bytes(at(b, 100)?),
                image: String::from_utf16_lossy(&name),
            })
        };
        // 0 is the idle process.
        rows.extend(row().filter(|r| r.pid != 0));
        match at(b, 0).map(u32::from_le_bytes) {
            Some(next) if next != 0 => start += next as usize,
            _ => break,
        }
    }
    rows
}

/// `\Device\...` path of a process's file. Needs no handle, so it works for protected processes.
fn image_path(pid: u32) -> Option<String> {
    #[repr(C)]
    struct Query {
        pid: usize,
        len: u16,
        max: u16,
        text: *mut u16,
    }
    let mut text = [0u16; MAX_PATH];
    let mut q = Query { pid: pid as usize, len: 0, max: size_of::<[u16; MAX_PATH]>() as u16, text: text.as_mut_ptr() };
    // SAFETY: `q` has the layout of SYSTEM_PROCESS_ID_INFORMATION and states the size of `text`.
    let status = unsafe { NtQuerySystemInformation(IMAGE_BY_PID, (&raw mut q).cast(), size_of::<Query>() as u32, std::ptr::null_mut()) };
    let path = String::from_utf16_lossy(text.get(..q.len as usize / 2)?);
    (status >= 0 && !path.is_empty()).then_some(path)
}

/// Listening TCP and bound UDP ports by process, sorted, TCP first.
fn ports() -> HashMap<u32, Vec<(u16, bool)>> {
    let mut found: HashMap<u32, Vec<(u16, bool)>> = HashMap::new();
    // Where the local port and the process id are in a row, and the length of a row, in u32s.
    for (udp, family, port, pid, row) in [(false, AF_INET, 2, 5, 6), (false, AF_INET6, 5, 13, 14), (true, AF_INET, 1, 2, 3), (true, AF_INET6, 5, 6, 7)] {
        let table = port_table(udp, family.0 as u32);
        let Some((&count, rows)) = table.split_first() else { continue };
        for r in rows.chunks_exact(row).take(count as usize) {
            // In network order in the low half.
            found.entry(r[pid]).or_default().push((u16::from_be(r[port] as u16), udp));
        }
    }
    for list in found.values_mut() {
        list.sort_unstable_by_key(|(port, udp)| (*udp, *port));
        list.dedup();
        list.truncate(MAX_PORTS);
    }
    found
}

fn port_table(udp: bool, family: u32) -> Vec<u32> {
    let mut table = vec![0u32; 4 << 10];
    for _ in 0..4 {
        let mut len = (table.len() * 4) as u32;
        let at = Some(table.as_mut_ptr().cast());
        // SAFETY: `len` states the size of `table`, whose rows need the alignment of a u32.
        let r = unsafe {
            match udp {
                true => GetExtendedUdpTable(at, &mut len, false, family, UDP_TABLE_OWNER_PID, 0),
                false => GetExtendedTcpTable(at, &mut len, false, family, TCP_TABLE_OWNER_PID_LISTENER, 0),
            }
        };
        match r {
            0 => return table,
            r if r == ERROR_INSUFFICIENT_BUFFER.0 => table = vec![0; len as usize / 4 + 1024],
            _ => break,
        }
    }
    vec![]
}

/// Windows tells a normal user the account of their own processes only, and so does this: the
/// accounts of Windows itself, and whoever sits at the screen, who is the only one the pipe lets in.
fn may_name(sid: &[u8], viewers_session: bool) -> bool {
    let first = sid.get(8..12).and_then(|b| b.try_into().ok()).map(u32::from_le_bytes);
    // S-1-5-18 to 20 are the system accounts, 80 to 111 those Windows makes up for services.
    viewers_session || sid.get(2..8) == Some(&[0, 0, 0, 0, 0, 5]) && matches!(first, Some(18..=20 | 80..=111))
}

/// `names` spares looking an account up twice for one trace.
fn user(p: &Proc, viewers_session: bool, names: &mut HashMap<Vec<u8>, Option<String>>) -> Option<String> {
    let sid = owner(p)?;
    if !may_name(&sid, viewers_session) {
        return None;
    }
    names.entry(sid).or_insert_with_key(|sid| account(sid)).clone()
}

/// The SID a process runs as.
fn owner(p: &Proc) -> Option<Vec<u8>> {
    let [mut created, mut exited, mut kernel, mut busy] = [FILETIME::default(); 4];
    let mut buffer = [0u64; 32]; // a TOKEN_USER and the longest SID take 84 bytes
    let mut len = 0;
    // SAFETY: each new handle has one owner, every out pointer is a live local of the stated size,
    // and Windows points `User.Sid` into `buffer`.
    unsafe {
        let raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, p.pid).ok()?;
        let process = OwnedHandle::from_raw_handle(raw.0);
        let raw = HANDLE(process.as_raw_handle());
        GetProcessTimes(raw, &mut created, &mut exited, &mut kernel, &mut busy).ok()?;
        if (created.dwHighDateTime as i64) << 32 | created.dwLowDateTime as i64 != p.created {
            return None;
        }
        let mut token = HANDLE::default();
        OpenProcessToken(raw, TOKEN_QUERY, &mut token).ok()?;
        let token = OwnedHandle::from_raw_handle(token.0);
        let room = size_of::<[u64; 32]>() as u32;
        GetTokenInformation(HANDLE(token.as_raw_handle()), TokenUser, Some(buffer.as_mut_ptr().cast()), room, &mut len).ok()?;
        let sid = (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        Some(std::slice::from_raw_parts(sid.0.cast::<u8>(), GetLengthSid(sid) as usize).to_vec())
    }
}

fn account(sid: &[u8]) -> Option<String> {
    let (mut name, mut domain) = ([0u16; 257], [0u16; 257]);
    let (mut name_len, mut domain_len, mut kind) = (257, 257, SID_NAME_USE::default());
    // SAFETY: `sid` is a whole SID copied from a token, and both buffers come with their length.
    unsafe {
        let (name, domain) = (PWSTR(name.as_mut_ptr()), PWSTR(domain.as_mut_ptr()));
        LookupAccountSidW(None, PSID(sid.as_ptr() as *mut _), Some(name), &mut name_len, Some(domain), &mut domain_len, &mut kind).ok()?;
    }
    Some(String::from_utf16_lossy(name.get(..name_len as usize)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::{Child, Command, Stdio};

    fn row(pid: u32, parent: u32, created: i64) -> (Row, Option<String>) {
        named(pid, parent, created, &format!("p{pid}"))
    }

    fn named(pid: u32, parent: u32, created: i64, name: &str) -> (Row, Option<String>) {
        let image = format!("{name}.exe");
        (Row { pid, parent, created, session: 1, image: image.clone() }, Some(format!(r"C:\{image}")))
    }

    fn parents(s: &Seen, pid: u32) -> Vec<(u32, i64)> {
        s.live[&pid].parents.iter().map(|p| (p.pid, p.created)).collect()
    }

    #[test]
    fn a_reused_id_is_not_a_parent() {
        let mut s = Seen::default();
        // 20 names 10 as its parent, but this 10 is younger. 30 was started by it.
        s.merge(vec![row(30, 10, 70), row(20, 10, 50), row(10, 1, 60)], Instant::now());
        assert_eq!(parents(&s, 20), []);
        assert_eq!(parents(&s, 30), [(10, 60)]);
    }

    #[test]
    fn parents_that_ended_are_remembered_even_when_their_id_is_reused() {
        let mut s = Seen::default();
        s.merge(vec![row(1, 0, 1), row(10, 1, 10)], Instant::now());
        // Since then 10 started 20 and ended, and another program got its id and started 30.
        s.merge(vec![row(1, 0, 1), row(20, 10, 20), row(10, 1, 25), row(30, 10, 30)], Instant::now());
        assert_eq!(parents(&s, 20), [(10, 10), (1, 1)]);
        assert_eq!(parents(&s, 30), [(10, 25), (1, 1)]);
        s.merge(vec![row(20, 10, 20)], Instant::now());
        assert_eq!(parents(&s, 20), [(10, 10), (1, 1)]);
        assert_eq!(s.live.len(), 1);
    }

    #[test]
    fn an_older_look_does_not_undo_a_newer_one() {
        let (mut s, first) = (Seen::default(), Instant::now());
        s.merge(vec![row(1, 0, 1)], Instant::now());
        s.merge(vec![], first);
        assert_eq!(s.live.len(), 1);
    }

    #[test]
    fn chains_end_after_eight_and_loops_cannot_form() {
        let mut s = Seen::default();
        s.merge((1..40).map(|i| row(i, i - 1, i as i64)).chain([row(50, 50, 99)]).collect(), Instant::now());
        assert_eq!(s.live[&39].parents.len(), MAX_PARENTS);
        assert_eq!(parents(&s, 39)[0], (38, 38));
        assert_eq!(parents(&s, 50), []);
    }

    #[test]
    fn helpers_of_a_program_count_as_the_program() {
        let mut s = Seen::default();
        s.merge(vec![named(1, 0, 1, "shell"), named(2, 1, 2, "web"), named(3, 2, 3, "web"), named(4, 3, 4, "web")], Instant::now());
        assert!(s.note_running(r"c:\web.exe"));
        let list = &s.launches[r"c:\web.exe"];
        assert_eq!((list.len(), list[0].who.pid, list[0].parents[0].pid), (1, 2, 1));
        assert!(list[0].shown_to(1) && !list[0].shown_to(2));
    }

    #[test]
    fn launches_are_bounded_and_newest_first() {
        let mut s = Seen::default();
        s.merge(vec![named(1, 0, 1, "tool")], Instant::now());
        s.note_running(r"c:\tool.exe");
        // Known to use the network, so later starts are noted without being asked for.
        for t in 2..20 {
            s.merge(vec![named(1, 0, t, "tool")], Instant::now());
        }
        let times: Vec<i64> = s.launches[r"c:\tool.exe"].iter().map(|l| l.who.created).collect();
        assert_eq!(times, [19, 18, 17, 16, 15]);
        for t in 100..100 + 2 * MAX_LAUNCHES as u32 {
            s.merge(vec![row(t, 0, t as i64)], Instant::now());
            s.note_running(&format!(r"c:\p{t}.exe"));
            assert!(s.launches.values().map(Vec::len).sum::<usize>() <= MAX_LAUNCHES);
        }
        assert!(!s.launches.contains_key(r"c:\tool.exe"));
        assert!(s.launches.contains_key(&format!(r"c:\p{}.exe", 99 + 2 * MAX_LAUNCHES)));
    }

    #[test]
    fn damaged_snapshots_end_quietly() {
        assert!(parse(&[], 0).is_empty());
        let mut b = vec![0xff; 104];
        assert_eq!(parse(&b, 0).len(), 1);
        b[..4].copy_from_slice(&50u32.to_le_bytes());
        assert_eq!(parse(&b, 0).len(), 1);
    }

    #[test]
    fn accounts_of_other_people_are_not_named() {
        let sid = |authority: u8, first: u32| [&[1, 1, 0, 0, 0, 0, 0, authority][..], &first.to_le_bytes()].concat();
        for service in [18, 19, 20, 80, 90] {
            assert!(may_name(&sid(5, service), false));
        }
        for other in [sid(5, 21), sid(12, 18), sid(5, 17), vec![], vec![1, 1, 0, 0]] {
            assert!(!may_name(&other, false));
            assert!(may_name(&other, true));
        }
    }

    #[test]
    fn a_service_host_is_named_by_its_work() {
        let list = |names: &[&str]| names.iter().map(|n| (n.to_string(), format!("The {n}"))).collect::<Vec<_>>();
        assert_eq!(host_name(&list(&["Dnscache"])), Some("The Dnscache"));
        assert_eq!(host_name(&list(&["Power", "DcomLaunch"])), Some("The DcomLaunch"));
        assert_eq!(host_name(&list(&["Power", "PlugPlay"])), None);
        assert_eq!(host_name(&[]), None);
    }

    fn origin() -> Origin {
        Origin::new(Arc::new(Identity::new()))
    }

    fn cmd() -> String {
        format!(r"{}\System32\cmd.exe", std::env::var("SystemRoot").unwrap())
    }

    /// Waits until its input is closed.
    fn waiting(first: &str) -> Child {
        let quiet = || Stdio::null();
        Command::new(cmd()).raw_arg(format!("/d /c \"{first}set /p x=\"")).stdin(Stdio::piped()).stdout(quiet()).stderr(quiet()).spawn().unwrap()
    }

    fn end(mut child: Child) {
        drop(child.stdin.take());
        child.wait().unwrap();
    }

    #[test]
    fn a_child_is_traced_to_this_process_and_remembered_after_it_ends() {
        let (o, child, me) = (origin(), waiting(""), std::process::id());
        let pid = child.id();
        o.dropped(&cmd());
        let t = o.trace(&cmd());
        let run = t.running.iter().find(|r| r.pid == pid).unwrap();
        assert_eq!(run.parents[0].pid, me);
        assert_eq!(path_key(run.parents[0].path.as_ref().unwrap()), path_key(std::env::current_exe().unwrap().to_str().unwrap()));
        assert_eq!(run.user, std::env::var("USERNAME").ok());
        assert!(t.running.is_sorted_by_key(|r| -r.started));
        assert!(t.file.company.is_some_and(|c| c.contains("Microsoft")) && t.file.version.is_some());
        assert_eq!(t.file.sha256.unwrap(), crate::engine::sha256_file(cmd().as_ref()).unwrap());
        let started = run.started;
        end(child);
        let t = o.trace(&cmd());
        assert!(t.running.iter().all(|r| r.pid != pid));
        assert!(t.launches.iter().any(|l| l.at == started && l.parents[0].pid == me));
    }

    #[test]
    fn traffic_notes_a_start_once() {
        let (o, child) = (origin(), waiting(""));
        let p = o.ids.process(child.id(), i64::MAX).unwrap();
        o.watch([&p].into_iter());
        o.watch([&p].into_iter());
        let ours = lock(&o.seen).launches[&path_key(&cmd())].iter().filter(|s| s.who.pid == child.id()).count();
        end(child);
        assert_eq!(ours, 1);
    }

    #[test]
    fn a_parent_that_ended_is_still_named() {
        let o = origin();
        let parent = waiting("start /b ping -n 30 127.0.0.1 >nul & ");
        let parent_pid = parent.id();
        let ping = format!(r"{}\System32\PING.EXE", std::env::var("SystemRoot").unwrap());
        let find = |t: Trace| t.running.into_iter().find(|r| r.parents.first().is_some_and(|p| p.pid == parent_pid));
        let started = (0..100).find_map(|_| {
            std::thread::sleep(Duration::from_millis(50));
            find(o.trace(&ping))
        });
        end(parent);
        let after = find(o.trace(&ping));
        let grandchild = started.unwrap().pid.to_string();
        Command::new("taskkill").args(["/f", "/pid", &grandchild]).output().unwrap();
        let chain = after.unwrap().parents;
        assert_eq!(path_key(chain[0].path.as_ref().unwrap()), path_key(&cmd()));
        assert_eq!(chain[1].pid, std::process::id());
        // One that never saw the parent does not guess.
        assert!(find(origin().trace(&ping)).is_none());
    }

    #[test]
    fn ports_of_this_process() {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = std::net::UdpSocket::bind("[::1]:0").unwrap();
        let mine = ports().remove(&std::process::id()).unwrap();
        assert!(mine.contains(&(tcp.local_addr().unwrap().port(), false)));
        assert!(mine.contains(&(udp.local_addr().unwrap().port(), true)));
    }

    #[test]
    fn windows_parts_have_sensible_chains() {
        let o = origin();
        let kernel = o.trace(SYSTEM);
        assert!(kernel.running.is_empty() && kernel.launches.is_empty() && kernel.file.description.is_some());
        let root = std::env::var("SystemRoot").unwrap();
        let t = o.trace(&format!(r"{root}\System32\svchost.exe"));
        assert!(!t.running.is_empty() && t.running.len() <= MAX_RUNNING);
        assert!(t.running.iter().any(|r| r.parents.iter().any(|p| p.path.as_deref().is_some_and(|p| path_key(p).ends_with("services.exe")))));
        assert!(o.started_by(r"C:\no\such.exe").is_none());
        assert_eq!(o.trace(r"C:\no\such.exe"), Trace::default());
        assert_eq!(o.trace(r"\\localhost\none\x.exe"), Trace::default());
    }

    #[test]
    fn a_changed_file_is_read_again() {
        let o = origin();
        let path = std::env::temp_dir().join(format!("orcawire-origin-{}.bin", std::process::id()));
        std::fs::write(&path, b"abc").unwrap();
        let text = path.to_str().unwrap();
        let first = o.trace(text).file;
        assert_eq!(first.sha256.as_deref(), Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
        std::fs::write(&path, b"abcd").unwrap();
        let second = o.trace(text).file;
        std::fs::remove_file(&path).unwrap();
        assert_eq!((first.size, second.size), (3, 4));
        assert_ne!(first.sha256, second.sha256);
    }

    #[test]
    fn a_folder_that_became_a_link_tells_nothing_about_its_target() {
        let base = std::env::temp_dir().canonicalize().unwrap().join(format!("orcawire-link-{}", std::process::id()));
        let (own, other) = (base.join("own"), base.join("other"));
        std::fs::create_dir_all(&own).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        for d in [&own, &other] {
            std::fs::write(d.join("a.exe"), b"abc").unwrap();
        }
        let app = own.join("a.exe").to_str().unwrap().trim_start_matches(r"\\?\").to_owned();
        let o = origin();
        assert!(o.trace(&app).file.sha256.is_some());
        std::fs::remove_dir_all(&own).unwrap();
        let made = Command::new("cmd").args(["/c", "mklink", "/J"]).arg(app.trim_end_matches(r"\a.exe")).arg(other.to_str().unwrap().trim_start_matches(r"\\?\")).output().unwrap();
        assert!(made.status.success() && std::fs::metadata(&app).is_ok());
        let facts = o.trace(&app).file;
        std::fs::remove_dir(&own).unwrap();
        std::fs::remove_dir_all(&base).unwrap();
        assert_eq!(facts, FileFacts::default());
    }

    #[test]
    fn asking_again_and_again_leaks_no_handles() {
        use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessHandleCount};
        let count = || {
            let mut n = 0;
            // SAFETY: the pseudo handle is always valid.
            unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut n) }.unwrap();
            n
        };
        let (o, exe) = (origin(), std::env::current_exe().unwrap());
        o.trace(exe.to_str().unwrap());
        let before = count();
        for _ in 0..200 {
            o.trace(exe.to_str().unwrap());
        }
        // Other tests open some meanwhile.
        assert!(count() < before + 100);
    }
}
