//! Which program creates, deletes and moves files, writes registry values and starts, from an ETW session
//! of its own. It only helps to name programs, and finds new programs outside personal folders; whether
//! something changed is always asked elsewhere.
//!
//! Windows drops all other events before they get here, and the callback drops paths nobody asked about.
use crate::etw::{close, enable, listen, lost_so_far, open_session};
use crate::changes::is_program;
use crate::identity::ticks_ms;
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use windows::core::{w, Result, GUID, PCWSTR};
use windows::Win32::System::Diagnostics::Etw::*;

const SESSION: PCWSTR = w!("OrcaWire-Changes");
const KERNEL_FILE: GUID = GUID::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);
const KERNEL_REGISTRY: GUID = GUID::from_u128(0x70eb4f03_c1de_4f73_a051_33d13d5413bd);
const KERNEL_PROCESS: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
/// Delete, rename and create, by path. Reads and writes are not asked for: there are too many.
const PATHS: u64 = 0x400 | 0x800 | 0x1000;
const DELETED: u16 = 26;
const MOVED: u16 = 27;
const MADE: u16 = 30;
/// Values set and deleted.
const VALUES: u64 = 0x100 | 0x200;
const SET: u16 = 5;
const UNSET: u16 = 6;
const PROCESSES: u64 = 0x10;
const STARTED: u16 = 1;
/// Events kept between two calls of `drain`, which come twice a second.
const MAX_EVENTS: usize = 20_000;

#[derive(Clone, Debug, PartialEq)]
pub enum What {
    Made(String),
    Deleted(String),
    Moved(String),
    Set { key: String, name: String, kind: u32, size: u32 },
    Unset { key: String, name: String },
    /// The process in `Event::pid`, with its NT path.
    Started(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    pub at_ms: i64,
    pub pid: u32,
    pub what: What,
}

#[derive(Default)]
struct Shared {
    events: Mutex<Vec<Event>>,
    /// Lowercase NT paths: everything in these is wanted.
    folders: Mutex<Vec<String>>,
    dropped: AtomicU64,
    ended: AtomicBool,
}

pub struct Trail {
    session: CONTROLTRACE_HANDLE,
    consumer: PROCESSTRACE_HANDLE,
    thread: Option<JoinHandle<()>>,
    /// The ETW callback holds a raw pointer to this until the thread is joined.
    shared: Arc<Shared>,
    lost: u64,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Trail {
    /// Needs administrator rights.
    pub fn start() -> Result<Self> {
        let session = open_session(SESSION)?;
        // From here on, dropping `t` stops the session.
        let mut t = Self { session, consumer: PROCESSTRACE_HANDLE { Value: u64::MAX }, thread: None, shared: Arc::default(), lost: 0 };
        enable(session, &KERNEL_FILE, PATHS, &[DELETED, MOVED, MADE]).ok()?;
        // Less is known without these two, and still worth having.
        let _ = enable(session, &KERNEL_REGISTRY, VALUES, &[SET, UNSET]);
        let _ = enable(session, &KERNEL_PROCESS, PROCESSES, &[STARTED]);
        // SAFETY: `shared` outlives the consumer because Drop joins the thread first.
        let consumer = unsafe { listen(SESSION, Arc::as_ptr(&t.shared) as *mut c_void, on_event)? };
        t.consumer = consumer;
        let shared = t.shared.clone();
        t.thread = Some(std::thread::Builder::new().name("changes-etw".into()).spawn(move || {
            // SAFETY: `consumer` stays open until Drop closes it. This call returns after that.
            let _ = unsafe { ProcessTrace(&[consumer], None, None) };
            shared.ended.store(true, Ordering::Release);
        })?);
        Ok(t)
    }

    /// False once the session ended, for example because another tool stopped it. Start a new one.
    pub fn is_running(&self) -> bool {
        !self.shared.ended.load(Ordering::Acquire)
    }

    /// Lowercase NT paths of folders and drives whose files are wanted whatever their kind.
    pub fn follow(&self, folders: Vec<String>) {
        *lock(&self.shared.folders) = folders;
    }

    /// What came since the last call, and how many events were lost.
    pub fn drain(&mut self) -> (Vec<Event>, u64) {
        let events = std::mem::take(&mut *lock(&self.shared.events));
        let total = lost_so_far(self.session).unwrap_or(self.lost);
        let lost = total.saturating_sub(self.lost) + self.shared.dropped.swap(0, Ordering::Relaxed);
        self.lost = total;
        (events, lost)
    }
}

impl Drop for Trail {
    fn drop(&mut self) {
        close(self.session, self.consumer);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    // SAFETY: ETW passes a valid record for the length of this call, and UserContext is the
    // `Shared` that Trail keeps alive until ProcessTrace has returned.
    let (record, shared) = unsafe {
        let Some(record) = record.as_ref() else { return };
        let Some(shared) = (record.UserContext as *const Shared).as_ref() else { return };
        (record, shared)
    };
    if record.UserData.is_null() {
        return;
    }
    // SAFETY: UserData points to UserDataLength bytes.
    let payload = unsafe { std::slice::from_raw_parts(record.UserData as *const u8, record.UserDataLength as usize) };
    let h = &record.EventHeader;
    // A panic must not unwind into Windows.
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let Some((pid, what)) = parse(&h.ProviderId, h.EventDescriptor.Id, h.EventDescriptor.Version, h.ProcessId, payload) else { return };
        if let What::Made(p) | What::Deleted(p) | What::Moved(p) = &what {
            if !wanted(p, &lock(&shared.folders)) {
                return;
            }
        }
        let mut events = lock(&shared.events);
        if events.len() >= MAX_EVENTS {
            shared.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        events.push(Event { at_ms: ticks_ms(h.TimeStamp), pid, what });
    }));
}

/// Programs anywhere, what goes to the Recycle Bin or a startup folder, and everything in `folders`.
fn wanted(path: &str, folders: &[String]) -> bool {
    let lower = path.to_lowercase();
    is_program(&lower) || lower.contains(r"\$recycle.bin\") || lower.contains(r"\start menu\programs\startup\") || folders.iter().any(|f| lower.starts_with(f.as_str()))
}

/// Reads a payload from the front. The layouts are those of the providers' manifests on 64-bit Windows.
struct Fields<'a>(&'a [u8]);

impl Fields<'_> {
    fn skip(&mut self, n: usize) -> Option<()> {
        self.0 = self.0.get(n..)?;
        Some(())
    }
    fn u32(&mut self) -> Option<u32> {
        let v = u32::from_le_bytes(self.0.get(..4)?.try_into().ok()?);
        self.skip(4)?;
        Some(v)
    }
    /// Text up to its NUL. Unterminated text is refused: a cut path can look like another.
    fn text(&mut self) -> Option<String> {
        let units = self.0.as_chunks::<2>().0;
        let end = units.iter().position(|u| *u == [0, 0])?;
        let text: Vec<u16> = units[..end].iter().map(|u| u16::from_le_bytes(*u)).collect();
        self.skip(end * 2 + 2)?;
        Some(String::from_utf16_lossy(&text))
    }
    /// A security identifier: revision, number of parts, authority, parts.
    fn skip_sid(&mut self) -> Option<()> {
        let parts = *self.0.get(1)? as usize;
        self.skip(8 + parts * 4)
    }
}

/// The process the event is about, and what it did. `pid` is the one that was running at the time.
fn parse(provider: &GUID, id: u16, version: u8, pid: u32, payload: &[u8]) -> Option<(u32, What)> {
    let mut f = Fields(payload);
    if *provider == KERNEL_FILE {
        match id {
            // Irp, ThreadId (version 0), FileObject, FileKey, ExtraInformation, IssuingThreadId (version 1), InfoClass.
            DELETED | MOVED => f.skip(if version == 0 { 5 * 8 + 4 } else { 4 * 8 + 4 + 4 })?,
            // Irp, ThreadId (version 0), FileObject, IssuingThreadId (version 1), options, attributes, sharing.
            MADE => f.skip(if version == 0 { 3 * 8 + 12 } else { 2 * 8 + 4 + 12 })?,
            _ => return None,
        }
        let path = f.text().filter(|p| !p.is_empty())?;
        return Some((pid, match id {
            DELETED => What::Deleted(path),
            MOVED => What::Moved(path),
            _ => What::Made(path),
        }));
    }
    if *provider == KERNEL_REGISTRY {
        // KeyObject, Status; for a value that is set also its type and size. Then the key and the value.
        f.skip(8)?;
        if f.u32()? != 0 {
            return None; // It failed.
        }
        return match id {
            SET => {
                let (kind, size) = (f.u32()?, f.u32()?);
                Some((pid, What::Set { key: f.text()?, name: f.text()?, kind, size }))
            }
            UNSET => Some((pid, What::Unset { key: f.text()?, name: f.text()? })),
            _ => None,
        };
    }
    if *provider == KERNEL_PROCESS && id == STARTED {
        let started = f.u32()?;
        if version < 3 {
            // CreateTime, ParentProcessID, SessionID, and since version 1 Flags.
            f.skip(8 + 4 + 4 + if version == 0 { 0 } else { 4 })?;
        } else {
            // A sequence number here and after the parent, then how it was elevated, and its label.
            f.skip(8 + 8 + 4 + 8 + 4 + 4 + 4 + 4)?;
            f.skip_sid()?;
        }
        return f.text().filter(|p| p.starts_with('\\')).map(|p| (started, What::Started(p)));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn payloads_of_each_version_are_read_and_cut_ones_are_refused() {
        let path = r"\Device\HarddiskVolume3\é\a.exe";
        let n = |v: u32| v.to_le_bytes().to_vec();
        let sid = [&[1u8, 1, 0, 0, 0, 0, 0, 16][..], &12288u32.to_le_bytes()].concat();
        let cases = [
            (KERNEL_FILE, DELETED, 0, [vec![7; 44], wide(path)].concat(), (9, What::Deleted(path.into()))),
            (KERNEL_FILE, MOVED, 1, [vec![7; 40], wide(path)].concat(), (9, What::Moved(path.into()))),
            (KERNEL_FILE, MADE, 0, [vec![7; 36], wide(path)].concat(), (9, What::Made(path.into()))),
            (KERNEL_FILE, MADE, 1, [vec![7; 32], wide(path)].concat(), (9, What::Made(path.into()))),
            (KERNEL_REGISTRY, SET, 0, [vec![7; 8], n(0), n(1), n(20), wide(""), wide("Spotify")].concat(), (9, What::Set { key: "".into(), name: "Spotify".into(), kind: 1, size: 20 })),
            (KERNEL_REGISTRY, UNSET, 0, [vec![7; 8], n(0), wide("k"), wide("v")].concat(), (9, What::Unset { key: "k".into(), name: "v".into() })),
            (KERNEL_PROCESS, STARTED, 0, [n(44), vec![7; 16], wide(path)].concat(), (44, What::Started(path.into()))),
            (KERNEL_PROCESS, STARTED, 2, [n(44), vec![7; 20], wide(path)].concat(), (44, What::Started(path.into()))),
            (KERNEL_PROCESS, STARTED, 3, [n(44), vec![7; 44], sid, wide(path)].concat(), (44, What::Started(path.into()))),
        ];
        for (provider, id, version, payload, want) in cases {
            assert_eq!(parse(&provider, id, version, 9, &payload), Some(want.clone()), "{id} {version}");
            for cut in 0..payload.len() {
                assert_eq!(parse(&provider, id, version, 9, &payload[..cut]), None, "{id} {version} cut at {cut}");
            }
        }
        let failed = [vec![7; 8], n(0xc0000022), n(1), n(20), wide(""), wide("x")].concat();
        assert_eq!(parse(&KERNEL_REGISTRY, SET, 0, 9, &failed), None);
        assert_eq!(parse(&KERNEL_FILE, 12, 0, 9, &[0; 99]), None);
    }

    #[test]
    fn only_paths_someone_asked_about_are_kept() {
        let folders = [r"\device\harddiskvolume3\users\a\documents\".to_string()];
        let keeps = |p: &str| wanted(&format!(r"\Device\HarddiskVolume3\{p}"), &folders);
        assert!(keeps(r"Users\A\Documents\x.txt") && keeps(r"Program Files\x\x.EXE") && keeps(r"$Recycle.Bin\S-1\$RABC.txt"));
        assert!(!keeps(r"Users\A\AppData\x.txt") && !keeps(r"Users\A\Documents2\x.txt"));
    }
}
