//! Named pipe server. Each client has a reader thread and a writer thread; the engine only ever
//! touches a client's `Outbox`, which never blocks.
//!
//! There are two kinds of pipe. The public one has a name any program can open; it answers `Open` and nothing else.
//! Commands come only through a private one, whose other end `guard` hands to the window when it starts it.
use crate::engine::{Input, Sink};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use orcawire_proto::{ToService, ToUi, MAX_FRAME};
use windows::core::{Owned, HSTRING, PCWSTR};
use windows::Win32::Foundation::*;
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::*;
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::Pipes::*;
use windows::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId;
use windows::Win32::System::Threading::{CreateEventW, GetCurrentThread, OpenThreadToken, ResetEvent};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResultEx, OVERLAPPED};

/// SYSTEM: everything. Network logons: nothing. Interactive users: read and write, without
/// FILE_CREATE_PIPE_INSTANCE (0x4), so they cannot serve this name themselves. An ordinary
/// read-write open works; Windows does not ask client ends for that right.
pub const PIPE_SDDL: &str = "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;0x12019b;;;IU)";

/// Commands are small; the peer's length is not trusted.
const MAX_INBOUND: usize = 64 << 10;
const MAX_CLIENTS: u32 = 8;
const MAX_TICKS: usize = 30;
const MAX_QUEUED: usize = 2 * MAX_FRAME;
const HELLO_WAIT: u32 = 5_000;
/// How long a program gets to read its answer.
const HANG_UP: u32 = 2_000;
const WRITE_WAIT: u32 = 30_000;
/// Connected clients by process, oldest first.
type Clients = Arc<Mutex<Vec<(u32, u64, Arc<Instance>)>>>;

/// A client's bounded queue. When it falls behind, ticks go first; a client that is still too far
/// behind is closed, and gets the full state again when it reconnects.
pub struct Outbox {
    pub id: u64,
    q: Mutex<Queue>,
    wake: Condvar,
}

#[derive(Default)]
struct Queue {
    frames: VecDeque<(bool, Arc<[u8]>)>,
    ticks: usize,
    bytes: usize,
    closed: bool,
}

pub fn encode(msg: &ToUi) -> Option<Arc<[u8]>> {
    let mut buf = Vec::new();
    orcawire_proto::write_frame(&mut buf, msg).ok()?;
    Some(buf.into())
}

impl Outbox {
    pub fn new(id: u64) -> Arc<Self> {
        Arc::new(Self { id, q: Mutex::default(), wake: Condvar::new() })
    }

    pub fn push(&self, msg: &ToUi) {
        match encode(msg) {
            Some(f) => self.push_frame(matches!(msg, ToUi::Tick(_)), f),
            None => self.close(),
        }
    }

    pub fn push_frame(&self, tick: bool, frame: Arc<[u8]>) {
        let mut q = self.q.lock().unwrap();
        if q.closed {
            return;
        }
        while q.ticks > 0 && ((tick && q.ticks >= MAX_TICKS) || q.bytes + frame.len() > MAX_QUEUED) {
            let i = q.frames.iter().position(|f| f.0).unwrap();
            let gone = q.frames.remove(i).unwrap();
            q.bytes -= gone.1.len();
            q.ticks -= 1;
        }
        if q.bytes + frame.len() > MAX_QUEUED {
            if tick {
                return;
            }
            q.closed = true;
        } else {
            q.bytes += frame.len();
            q.ticks += tick as usize;
            q.frames.push_back((tick, frame));
        }
        self.wake.notify_all();
    }

    /// Lets queued frames out, then ends the connection.
    pub fn close(&self) {
        self.q.lock().unwrap().closed = true;
        self.wake.notify_all();
    }

    pub fn is_closed(&self) -> bool {
        self.q.lock().unwrap().closed
    }

    /// Waits for the next frame; `None` once closed and empty.
    pub fn pop(&self) -> Option<Arc<[u8]>> {
        let mut q = self.wake.wait_while(self.q.lock().unwrap(), |q| q.frames.is_empty() && !q.closed).unwrap();
        let (tick, f) = q.frames.pop_front()?;
        q.bytes -= f.len();
        q.ticks -= tick as usize;
        Some(f)
    }

    #[cfg(test)]
    pub fn drain(&self) -> Vec<ToUi> {
        let mut q = self.q.lock().unwrap();
        (q.ticks, q.bytes) = (0, 0);
        q.frames.drain(..).map(|(_, f)| orcawire_proto::read_frame(&mut &f[..]).unwrap()).collect()
    }
}

/// Shows the window in this session, quietly or not, and says which process has it.
pub type Opener = Arc<dyn Fn(u32, bool) -> ToUi + Send + Sync>;

#[derive(Clone)]
enum Door {
    Open(Opener),
    /// Takes commands from whoever connects, to test how they are carried.
    #[cfg(test)]
    Commands,
}

pub struct PipeConfig {
    door: Door,
    pub name: String,
    pub sddl: String,
    /// Session allowed to connect. Injected for tests.
    pub active_session: fn() -> u32,
}

impl PipeConfig {
    pub fn new(open: Opener) -> Self {
        Self { door: Door::Open(open), name: orcawire_proto::PIPE_NAME.into(), sddl: PIPE_SDDL.into(), active_session: console_session }
    }
}

pub fn console_session() -> u32 {
    unsafe { WTSGetActiveConsoleSessionId() }
}

/// Creates the first instance, which fails if any other process already owns the name, then
/// accepts clients on its own thread until the engine stops.
pub fn serve(cfg: PipeConfig, sink: Sink) -> io::Result<()> {
    let first = Instance::create(&cfg, true)?;
    std::thread::Builder::new().name("pipe".into()).spawn(move || accept(cfg, first, sink))?;
    Ok(())
}

fn accept(cfg: PipeConfig, first: Instance, sink: Sink) {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let live = Arc::new(AtomicU32::new(0));
    let clients = Clients::default();
    let mut next = Some(first);
    while !sink.stopping() {
        // Always create the next instance before a client can close the last one, so the name is
        // never free for another process to take.
        let alone = live.load(Ordering::Acquire) == 0;
        let Some(pipe) = next.take().or_else(|| Instance::create(&cfg, alone).ok()) else {
            std::thread::sleep(Duration::from_millis(500));
            continue;
        };
        if pipe.connect(&sink).is_err() {
            // Usually a client that left at once. The instance is kept, and with it the name.
            pipe.disconnect();
            next = Some(pipe);
            std::thread::sleep(Duration::from_millis(20));
            continue;
        }
        while live.load(Ordering::Acquire) >= MAX_CLIENTS - 1 && !sink.stopping() {
            make_room(&clients);
            // Its threads need a moment to end.
            for _ in 0..20 {
                if live.load(Ordering::Acquire) >= MAX_CLIENTS - 1 {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        next = Instance::create(&cfg, false).ok();
        live.fetch_add(1, Ordering::AcqRel);
        let (id, live2, sink, session) = (NEXT.fetch_add(1, Ordering::Relaxed), live.clone(), sink.clone(), cfg.active_session);
        let (pipe, clients, door) = (Arc::new(pipe), clients.clone(), cfg.door.clone());
        clients.lock().unwrap().push((pipe.client_process(), id, pipe.clone()));
        let spawned = std::thread::Builder::new().name("pipe-client".into()).spawn(move || {
            client(pipe, id, &sink, session, &door);
            clients.lock().unwrap().retain(|c| c.1 != id);
            live2.fetch_sub(1, Ordering::AcqRel);
        });
        if spawned.is_err() {
            live.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// Hangs up on the oldest connection of the process that has the most, so one program that holds many
/// cannot keep the interface out.
fn make_room(clients: &Clients) {
    let mut c = clients.lock().unwrap();
    let count = |pid: u32| c.iter().filter(|x| x.0 == pid).count();
    let most = c.iter().map(|x| count(x.0)).max();
    if let Some(i) = c.iter().position(|x| Some(count(x.0)) == most) {
        c.remove(i).2.disconnect();
    }
}

fn client(pipe: Arc<Instance>, _id: u64, _sink: &Sink, active_session: fn() -> u32, door: &Door) {
    // Windows allows impersonation only after something was read, so the greeting comes first and
    // is acted on only when the caller's session is accepted.
    let Ok(hello) = read_command(&mut pipe.io(HELLO_WAIT)) else { return pipe.disconnect() };
    let session = match pipe.client_session() {
        Ok(s) if s == active_session() => s,
        _ => return pipe.disconnect(),
    };
    match door {
        Door::Open(open) => {
            let answer = match hello {
                ToService::Open { quiet } => open(session, quiet),
                // An older window, still open after an update.
                _ => ToUi::Error("OrcaWire was updated. Quit OrcaWire from its icon in the notification area and open it again.".into()),
            };
            if let Some(f) = encode(&answer) {
                let _ = pipe.io(HELLO_WAIT).write_all(&f);
                // Wait for the other side to hang up: disconnecting throws away what it has not read yet.
                // One that goes on talking instead is not listened to for long.
                let _ = (0..16).try_for_each(|_| pipe.io(HANG_UP).read(&mut [0; 512]).ok().filter(|n| *n > 0).map(|_| ()));
            }
            pipe.disconnect();
        }
        #[cfg(test)]
        Door::Commands => talk(pipe, _id, _sink, session, active_session, Some(hello), |_| {}),
    }
}

/// Both ends of a pipe that only SYSTEM can open by name. The second one can be inherited.
pub fn private_pair() -> io::Result<(Instance, Owned<HANDLE>)> {
    pair("D:P(A;;GA;;;SY)")
}

fn pair(sddl: &str) -> io::Result<(Instance, Owned<HANDLE>)> {
    // Nobody can guess it, so nobody can take it first.
    let name = format!(r"\\.\pipe\orcawire-window-{:?}", windows::core::GUID::new()?);
    let ours = Instance::make(&name, sddl, true, 1)?;
    // SAFETY: the attributes and the name live through the call, and the handle is closed once.
    let theirs = unsafe {
        let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: std::ptr::null_mut(), bInheritHandle: true.into() };
        Owned::new(CreateFileW(&HSTRING::from(&name), GENERIC_READ.0 | GENERIC_WRITE.0, FILE_SHARE_NONE, Some(&sa), OPEN_EXISTING, FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, None)?)
    };
    Ok((ours, theirs))
}

/// What the service needs to know about the window's end of a private pipe.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Said {
    /// The user is closing the window.
    Leaving,
    /// The connection is over.
    Gone,
}

/// Carries commands from the window at the other end, on a thread of its own.
pub fn talk_to(pipe: Instance, sink: Sink, session: u32, tell: impl Fn(Said) + Send + 'static) -> io::Result<()> {
    // Far from the numbers of the public pipe's clients, which tests give out.
    static NEXT: AtomicU64 = AtomicU64::new(1 << 32);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    std::thread::Builder::new().name("window".into()).spawn(move || talk(Arc::new(pipe), id, &sink, session, console_session, None, tell))?;
    Ok(())
}

fn talk(pipe: Arc<Instance>, id: u64, sink: &Sink, session: u32, active_session: fn() -> u32, first: Option<ToService>, tell: impl Fn(Said)) {
    let out = Outbox::new(id);
    if !sink.send(Input::Connected(out.clone())) {
        return pipe.disconnect();
    }
    let writer = {
        let (pipe, out) = (pipe.clone(), out.clone());
        std::thread::Builder::new().name("pipe-writer".into()).spawn(move || {
            while let Some(frame) = out.pop() {
                // Another user may have been switched to the console since.
                if session != active_session() || pipe.io(WRITE_WAIT).write_all(&frame).is_err() {
                    break;
                }
            }
            out.close();
            // Disconnecting throws away what the client has not read yet, such as a last error.
            std::thread::sleep(Duration::from_millis(200));
            pipe.disconnect();
        })
    };
    if writer.is_ok() {
        let mut next = first.or_else(|| read_command(&mut pipe.io(u32::MAX)).ok());
        while let Some(msg) = next {
            if msg == ToService::Leaving {
                tell(Said::Leaving);
            }
            if out.is_closed() || session != active_session() || !sink.send(Input::Command { client: id, msg }) {
                break;
            }
            next = read_command(&mut pipe.io(u32::MAX)).ok();
        }
    }
    out.close();
    let _ = writer.map(|w| w.join());
    pipe.disconnect();
    tell(Said::Gone);
    sink.send(Input::Disconnected(id));
}

fn read_command(r: &mut impl Read) -> io::Result<ToService> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_INBOUND {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "command too large"));
    }
    let mut body = vec![0; len];
    r.read_exact(&mut body)?;
    postcard::from_bytes(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// One pipe instance, opened for overlapped I/O so reads and writes do not wait for each other.
pub struct Instance {
    h: Owned<HANDLE>,
}
// The handle is only used through calls that are safe from any thread.
unsafe impl Send for Instance {}
unsafe impl Sync for Instance {}

impl Instance {
    fn create(cfg: &PipeConfig, first: bool) -> io::Result<Self> {
        Self::make(&cfg.name, &cfg.sddl, first, MAX_CLIENTS)
    }

    fn make(name: &str, sddl: &str, first: bool, most: u32) -> io::Result<Self> {
        unsafe {
            let mut sd = PSECURITY_DESCRIPTOR::default();
            ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(sddl), SDDL_REVISION_1, &mut sd, None)?;
            let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0, bInheritHandle: false.into() };
            let mut open = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
            if first {
                open |= FILE_FLAG_FIRST_PIPE_INSTANCE;
            }
            let mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
            let h = CreateNamedPipeW(&HSTRING::from(name), open, mode, most, 64 << 10, 64 << 10, 0, Some(&sa));
            let err = io::Error::last_os_error();
            LocalFree(Some(HLOCAL(sd.0)));
            if h.is_invalid() { Err(err) } else { Ok(Self { h: Owned::new(h) }) }
        }
    }

    /// Runs one overlapped call. A timeout cancels it and waits for the cancellation, because the
    /// kernel owns the buffer until then.
    fn overlapped(&self, wait: u32, start: impl FnOnce(*mut OVERLAPPED) -> windows::core::Result<()>) -> io::Result<usize> {
        unsafe {
            let event = Owned::new(CreateEventW(None, true, false, PCWSTR::null())?);
            let _ = ResetEvent(*event);
            let mut o = OVERLAPPED { hEvent: *event, ..Default::default() };
            if let Err(e) = start(&mut o) {
                if e.code() == ERROR_PIPE_CONNECTED.to_hresult() {
                    return Ok(0);
                }
                if e.code() != ERROR_IO_PENDING.to_hresult() {
                    return Err(e.into());
                }
            }
            let mut n = 0;
            if let Err(e) = GetOverlappedResultEx(*self.h, &o, &mut n, wait, false) {
                if e.code() == WIN32_ERROR(WAIT_TIMEOUT.0).to_hresult() || e.code() == ERROR_IO_INCOMPLETE.to_hresult() {
                    let _ = CancelIoEx(*self.h, Some(&o));
                    // It may have completed in the meantime; then the bytes count.
                    GetOverlappedResultEx(*self.h, &o, &mut n, u32::MAX, false).map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;
                    return Ok(n as usize);
                }
                return Err(e.into());
            }
            Ok(n as usize)
        }
    }

    fn connect(&self, sink: &Sink) -> io::Result<()> {
        loop {
            match self.overlapped(1_000, |o| unsafe { ConnectNamedPipe(*self.h, Some(o)) }) {
                Ok(_) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::TimedOut && !sink.stopping() => {}
                Err(e) => return Err(e),
            }
        }
    }

    fn io(&self, wait: u32) -> PipeIo<'_> {
        PipeIo { pipe: self, wait }
    }

    fn disconnect(&self) {
        unsafe {
            let _ = CancelIoEx(*self.h, None);
            let _ = DisconnectNamedPipe(*self.h);
        }
    }

    /// Process id of the connected client, or 0.
    fn client_process(&self) -> u32 {
        let mut pid = 0;
        // SAFETY: the pipe is open and `pid` is a live local.
        let _ = unsafe { GetNamedPipeClientProcessId(*self.h, &mut pid) };
        pid
    }

    /// Terminal session of the connected client, from its token.
    fn client_session(&self) -> io::Result<u32> {
        unsafe {
            ImpersonateNamedPipeClient(*self.h)?;
            let session = (|| {
                let mut token = Owned::new(HANDLE::default());
                OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut *token)?;
                let (mut session, mut n) = (0u32, 0);
                GetTokenInformation(*token, TokenSessionId, Some((&mut session as *mut u32).cast()), 4, &mut n)?;
                Ok(session)
            })();
            if RevertToSelf().is_err() {
                // This thread would keep running as the client.
                std::process::abort();
            }
            session
        }
    }
}

struct PipeIo<'a> {
    pipe: &'a Instance,
    wait: u32,
}

impl Read for PipeIo<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.pipe.overlapped(self.wait, |o| unsafe { ReadFile(*self.pipe.h, Some(buf), None, Some(o)) })
    }
}

impl Write for PipeIo<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.pipe.overlapped(self.wait, |o| unsafe { WriteFile(*self.pipe.h, Some(buf), None, Some(o)) })
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::sync::mpsc::Receiver;
    use std::time::Instant;
    use orcawire_proto::{read_frame, write_frame, Bytes, Mode, Tick, PROTOCOL};

    fn any_session() -> u32 {
        own_session()
    }
    fn own_session() -> u32 {
        let mut s = 0;
        unsafe { windows::Win32::System::RemoteDesktop::ProcessIdToSessionId(std::process::id(), &mut s).unwrap() };
        s
    }
    fn other_session() -> u32 {
        own_session() + 1
    }
    /// The real descriptor plus this test's own user, who is not SYSTEM.
    fn cfg(tag: &str, active_session: fn() -> u32) -> PipeConfig {
        PipeConfig { door: Door::Commands, name: format!(r"\\.\pipe\orcawire-test-{}-{tag}", std::process::id()), sddl: format!("{PIPE_SDDL}(A;;GA;;;OW)"), active_session }
    }
    fn open(name: &str) -> io::Result<File> {
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            match std::fs::OpenOptions::new().read(true).write(true).open(name) {
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY.0 as i32) && Instant::now() < until => std::thread::sleep(Duration::from_millis(20)),
                r => return r,
            }
        }
    }
    fn next(rx: &Receiver<Input>) -> Input {
        rx.recv_timeout(Duration::from_secs(5)).unwrap()
    }
    fn greet(name: &str, rx: &Receiver<Input>) -> (File, Arc<Outbox>) {
        let mut f = open(name).unwrap();
        write_frame(&mut f, &ToService::Hello { protocol: PROTOCOL }).unwrap();
        let Input::Connected(out) = next(rx) else { panic!() };
        assert!(matches!(next(rx), Input::Command { msg: ToService::Hello { .. }, .. }));
        (f, out)
    }

    #[test]
    fn messages_pass_both_ways_and_hangups_are_seen() {
        let (sink, rx) = crate::engine::channel();
        let c = cfg("both", any_session);
        let name = c.name.clone();
        serve(c, sink.clone()).unwrap();
        let (mut a, out_a) = greet(&name, &rx);
        let (b, out_b) = greet(&name, &rx);
        assert_ne!(out_a.id, out_b.id);
        out_a.push(&ToUi::ModeChanged(Mode::Ask));
        assert_eq!(read_frame::<ToUi>(&mut a).unwrap(), ToUi::ModeChanged(Mode::Ask));
        write_frame(&mut a, &ToService::MarkAlertsRead).unwrap();
        assert!(matches!(next(&rx), Input::Command { client, msg: ToService::MarkAlertsRead } if client == out_a.id));
        drop(b);
        assert!(matches!(next(&rx), Input::Disconnected(id) if id == out_b.id));
        sink.stop();
    }

    #[test]
    fn the_name_cannot_be_taken_and_users_cannot_add_instances() {
        let (sink, _rx) = crate::engine::channel();
        let c = PipeConfig { sddl: PIPE_SDDL.into(), ..cfg("taken", any_session) };
        let first = Instance::create(&c, true).unwrap();
        assert!(Instance::create(&c, true).is_err());
        assert_eq!(Instance::create(&c, false).err().unwrap().raw_os_error(), Some(ERROR_ACCESS_DENIED.0 as i32));
        open(&c.name).unwrap();
        drop(first);
        sink.stop();
    }

    #[test]
    fn other_sessions_and_oversized_commands_are_hung_up_on() {
        let (sink, rx) = crate::engine::channel();
        let c = cfg("session", other_session);
        let name = c.name.clone();
        serve(c, sink.clone()).unwrap();
        let mut f = open(&name).unwrap();
        write_frame(&mut f, &ToService::Hello { protocol: PROTOCOL }).unwrap();
        assert!(read_frame::<ToUi>(&mut f).is_err());
        assert!(rx.try_recv().is_err());

        let c = cfg("large", any_session);
        let name = c.name.clone();
        serve(c, sink.clone()).unwrap();
        let (mut f, out) = greet(&name, &rx);
        f.write_all(&(MAX_INBOUND as u32 + 1).to_le_bytes()).unwrap();
        assert!(matches!(next(&rx), Input::Disconnected(id) if id == out.id));
        sink.stop();
    }

    #[test]
    fn a_client_that_never_reads_does_not_block_and_loses_ticks_first() {
        let (sink, rx) = crate::engine::channel();
        let c = cfg("slow", any_session);
        let name = c.name.clone();
        serve(c, sink.clone()).unwrap();
        let (mut f, out) = greet(&name, &rx);
        let tick = |i| ToUi::Tick(Tick { unix_ms: i, total: Bytes::default(), apps: vec![(1, Bytes { down: 1 << 40, up: 1 }); 2_000] });
        let t = Instant::now();
        for i in 0..5_000 {
            out.push(&tick(i));
        }
        out.push(&ToUi::PromptClosed(9));
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        assert!(!out.is_closed());
        let mut ticks = 0;
        loop {
            match read_frame::<ToUi>(&mut f).unwrap() {
                ToUi::Tick(_) => ticks += 1,
                m => break assert_eq!(m, ToUi::PromptClosed(9)),
            }
        }
        assert!(ticks < 60, "{ticks}");
        sink.stop();
    }

    #[test]
    fn many_connections_cannot_keep_a_new_one_out() {
        let (sink, rx) = crate::engine::channel();
        let c = cfg("full", any_session);
        let name = c.name.clone();
        serve(c, sink.clone()).unwrap();
        let mut held: Vec<_> = (0..MAX_CLIENTS - 1).map(|_| greet(&name, &rx)).collect();
        // Full: the oldest goes, and only that one.
        let mut f = open(&name).unwrap();
        write_frame(&mut f, &ToService::Hello { protocol: PROTOCOL }).unwrap();
        let (mut gone, mut came) = (vec![], None);
        while gone.is_empty() || came.is_none() {
            match next(&rx) {
                Input::Disconnected(id) => gone.push(id),
                Input::Connected(out) => came = Some(out),
                _ => {}
            }
        }
        assert_eq!(gone, [held.remove(0).1.id]);
        came.unwrap().push(&ToUi::PromptClosed(4));
        assert_eq!(read_frame::<ToUi>(&mut f).unwrap(), ToUi::PromptClosed(4));
        assert!(held.iter().all(|(_, out)| !out.is_closed()));
        sink.stop();
    }

    #[test]
    fn the_public_pipe_opens_the_window_and_takes_no_commands() {
        let (sink, rx) = crate::engine::channel();
        let asked = Arc::new(Mutex::new(vec![]));
        let log = asked.clone();
        let door = Door::Open(Arc::new(move |session, quiet| {
            log.lock().unwrap().push((session, quiet));
            ToUi::Opened { pid: 77 }
        }));
        let c = PipeConfig { door, ..cfg("public", any_session) };
        let name = c.name.clone();
        serve(c, sink.clone()).unwrap();
        let mut f = open(&name).unwrap();
        write_frame(&mut f, &ToService::Open { quiet: true }).unwrap();
        assert_eq!(read_frame::<ToUi>(&mut f).unwrap(), ToUi::Opened { pid: 77 });
        drop(f);
        // What a program would try that wants the firewall off, with and without a greeting.
        for first in [ToService::Hello { protocol: PROTOCOL }, ToService::SetFirewall(false), ToService::SetMode(Mode::Monitor), ToService::Leaving, ToService::Open { quiet: true }] {
            let mut f = open(&name).unwrap();
            write_frame(&mut f, &first).unwrap();
            let _ = write_frame(&mut f, &ToService::SetFirewall(false));
            let answer = read_frame::<ToUi>(&mut f).unwrap();
            assert!(matches!(answer, ToUi::Error(_) | ToUi::Opened { .. }), "{answer:?}");
            assert!(read_frame::<ToUi>(&mut f).is_err());
        }
        assert!(rx.try_recv().is_err());
        assert_eq!(*asked.lock().unwrap(), [(own_session(), true), (own_session(), true)]);
        sink.stop();
    }

    #[test]
    fn a_private_pipe_carries_commands_and_says_when_the_user_leaves() {
        let (sink, rx) = crate::engine::channel();
        let (ours, theirs) = pair("D:P(A;;GA;;;OW)").unwrap();
        let told = Arc::new(Mutex::new(vec![]));
        let log = told.clone();
        let talking = {
            let sink = sink.clone();
            std::thread::spawn(move || talk(Arc::new(ours), 5, &sink, own_session(), any_session, None, move |s| log.lock().unwrap().push(s)))
        };
        // Only one other end, and SYSTEM's list keeps everybody else from the real one.
        assert!(pair("D:P(A;;GA;;;SY)").is_err());
        let window = Instance { h: theirs };
        write_frame(&mut window.io(5_000), &ToService::SetMode(Mode::Ask)).unwrap();
        let Input::Connected(out) = next(&rx) else { panic!() };
        assert!(matches!(next(&rx), Input::Command { client: 5, msg: ToService::SetMode(Mode::Ask) }));
        out.push(&ToUi::Show);
        assert_eq!(read_frame::<ToUi>(&mut window.io(5_000)).unwrap(), ToUi::Show);
        write_frame(&mut window.io(5_000), &ToService::Leaving).unwrap();
        assert!(matches!(next(&rx), Input::Command { .. }));
        drop(window);
        assert!(matches!(next(&rx), Input::Disconnected(5)));
        talking.join().unwrap();
        assert_eq!(*told.lock().unwrap(), [Said::Leaving, Said::Gone]);
        sink.stop();
    }

    #[test]
    fn a_hopelessly_slow_client_is_closed() {
        let out = Outbox::new(1);
        for _ in 0..100 {
            out.push(&ToUi::Error("x".repeat(200_000)));
        }
        assert!(out.is_closed());
    }
}
