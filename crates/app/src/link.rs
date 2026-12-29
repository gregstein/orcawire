//! The pipe to the service, on its own threads. The interface only touches two channels, so a
//! slow or missing service can never hold up a frame.
use async_channel::{Receiver, Sender};
use std::io::{self, BufReader, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::{fs::File, os::windows::fs::OpenOptionsExt, os::windows::io::{AsRawHandle, FromRawHandle}, thread, time::Duration};
use orcawire_proto::setup::{from_exit_code, Done, Failure, Reason};
use orcawire_proto::{read_frame, write_frame, ToService, ToUi, PIPE_NAME, PROTOCOL};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_IO_PENDING, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, SECURITY_IDENTIFICATION};
use windows_sys::Win32::System::Threading::CreateEventW;
use windows_sys::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};

pub enum Event {
    /// The service accepted this version of the interface.
    Up,
    /// Nothing answers. `installed`: Windows knows the service all the same. `old`: Weir, OrcaWire's
    /// earlier name, is on this PC.
    /// `newer`: this program is not the one that is installed here.
    Down { installed: bool, old: bool, newer: bool },
    Msg(ToUi),
    /// The service has opened a window that takes the place of this one.
    Replaced,
}

/// Whether Windows knows a service. `None` when it will not say.
fn known(service: &str) -> Option<bool> {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_SERVICE_DOES_NOT_EXIST};
    use windows_sys::Win32::System::Services::*;
    let name: Vec<u16> = service.encode_utf16().chain([0]).collect();
    // SAFETY: a NUL-terminated name, and each handle is closed once.
    unsafe {
        let m = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if m.is_null() {
            return None;
        }
        let s = OpenServiceW(m, name.as_ptr(), SERVICE_QUERY_STATUS);
        let known = if !s.is_null() { Some(true) } else if GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST { Some(false) } else { None };
        if !s.is_null() {
            CloseServiceHandle(s);
        }
        CloseServiceHandle(m);
        known
    }
}

// Declared here, because turning on another windows-sys feature would rebuild all of GPUI.
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetNamedPipeServerProcessId(pipe: HANDLE, process: *mut u32) -> i32;
}

/// The process of a running service, from Windows itself.
fn service_process(service: &str) -> Option<u32> {
    use windows_sys::Win32::System::Services::*;
    let name: Vec<u16> = service.encode_utf16().chain([0]).collect();
    // SAFETY: a NUL-terminated name, a buffer of the size Windows is told, and each handle is closed once.
    unsafe {
        let m = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if m.is_null() {
            return None;
        }
        let s = OpenServiceW(m, name.as_ptr(), SERVICE_QUERY_STATUS);
        let mut now: SERVICE_STATUS_PROCESS = std::mem::zeroed();
        let mut n = 0;
        let ok = !s.is_null() && QueryServiceStatusEx(s, SC_STATUS_PROCESS_INFO, (&raw mut now).cast(), size_of_val(&now) as u32, &mut n) != 0;
        if !s.is_null() {
            CloseServiceHandle(s);
        }
        CloseServiceHandle(m);
        (ok && now.dwProcessId != 0).then_some(now.dwProcessId)
    }
}

/// Whether OrcaWire is installed here and this program is a different version of it, such as an update just downloaded.
/// It offers to install itself then, instead of showing the installed one.
pub fn newer() -> bool {
    let Some(installed) = std::env::var_os("ProgramFiles").map(|p| std::path::Path::new(&p).join(r"OrcaWire\orcawire.exe")) else { return false };
    std::env::current_exe().is_ok_and(|own| differ(&own, &installed))
}

fn differ(a: &std::path::Path, b: &std::path::Path) -> bool {
    let size = |p| std::fs::metadata(p).map(|m| m.len()).ok();
    let (Some(x), Some(y)) = (size(a), size(b)) else { return false };
    let same_file = std::fs::canonicalize(a).ok() == std::fs::canonicalize(b).ok();
    !same_file && (x != y || matches!((std::fs::read(a), std::fs::read(b)), (Ok(a), Ok(b)) if a != b))
}

/// Read and write without FILE_CREATE_PIPE_INSTANCE, which the service's access list refuses.
const ACCESS: u32 = 0x0012_018B;

/// Overlapped, because Windows serialises calls on a synchronous handle: a waiting read would
/// hold back every write.
struct Pipe(File);

impl Pipe {
    /// Only the service itself will do. While it is away, another program could answer to its name.
    fn open() -> io::Result<Self> {
        const BUSY: i32 = 231; // ERROR_PIPE_BUSY: other programs hold every place, and the service is making one free.
        let mut tries = 0;
        let file = loop {
            match std::fs::OpenOptions::new().access_mode(ACCESS).custom_flags(FILE_FLAG_OVERLAPPED).security_qos_flags(SECURITY_IDENTIFICATION).open(PIPE_NAME) {
                Err(e) if e.raw_os_error() == Some(BUSY) && tries < 60 => tries += 1,
                r => break r?,
            }
            thread::sleep(Duration::from_millis(50));
        };
        let mut server = 0;
        // SAFETY: an open pipe and a live local.
        let known = unsafe { GetNamedPipeServerProcessId(file.as_raw_handle() as HANDLE, &mut server) } != 0;
        if known && service_process("orcawire-service") == Some(server) { Ok(Pipe(file)) } else { Err(io::ErrorKind::PermissionDenied.into()) }
    }

    fn run(&self, start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> i32) -> io::Result<usize> {
        // SAFETY: the event and OVERLAPPED outlive the operation, because GetOverlappedResult
        // waits for it to finish before either is released.
        unsafe {
            let h = self.0.as_raw_handle() as HANDLE;
            let event = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
            if event.is_null() {
                return Err(io::Error::last_os_error());
            }
            let mut ov: OVERLAPPED = std::mem::zeroed();
            ov.hEvent = event;
            let mut n = 0;
            let mut res = Ok(());
            if start(h, &mut ov) == 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                    res = Err(e);
                }
            }
            if res.is_ok() && GetOverlappedResult(h, &ov, &mut n, 1) == 0 {
                res = Err(io::Error::last_os_error());
            }
            CloseHandle(event);
            res.map(|_| n as usize)
        }
    }
}

struct Half(Arc<Pipe>);
impl Read for Half {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        // SAFETY: `b` stays borrowed until `run` returns, after the read completes.
        self.0.run(|h, ov| unsafe { ReadFile(h, b.as_mut_ptr(), b.len() as u32, std::ptr::null_mut(), ov) })
    }
}
impl Write for Half {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        // SAFETY: as for `read`.
        self.0.run(|h, ov| unsafe { WriteFile(h, b.as_ptr(), b.len() as u32, std::ptr::null_mut(), ov) })
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The private pipe the service gave this window when it started it. The only way to send it commands.
static GIVEN: Mutex<Option<Arc<Pipe>>> = Mutex::new(None);
static GUARDED: OnceLock<bool> = OnceLock::new();
static OUT: OnceLock<Sender<ToService>> = OnceLock::new();
/// The user closed the window. Another program can end the message loop too, and that is no reason to stay closed.
static MEANT: AtomicBool = AtomicBool::new(false);

/// Takes over the pipe named on the command line. Call it first: until then a program started from here would get it too.
pub fn take(handle: Option<usize>) {
    let pipe = handle.and_then(|h| {
        use windows_sys::Win32::Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT};
        use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_PIPE};
        let h = h as HANDLE;
        // SAFETY: both calls only fail on a number that is no handle. A pipe passed on this way is ours to close.
        unsafe { (GetFileType(h) == FILE_TYPE_PIPE && SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0) != 0).then(|| Arc::new(Pipe(File::from_raw_handle(h)))) }
    });
    let _ = GUARDED.set(pipe.is_some());
    *GIVEN.lock().unwrap() = pipe;
}

/// Whether the service started this window. Only then does it follow the user's choices.
pub fn guarded() -> bool {
    GUARDED.get().copied().unwrap_or(false)
}

/// Asks the service to show the window it looks after. True when it did, and this program has nothing left to do.
pub fn hand_over(quiet: bool) -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow;
    let ask = || -> io::Result<ToUi> {
        let p = Arc::new(Pipe::open()?);
        write_frame(&mut Half(p.clone()), &ToService::Open { quiet })?;
        read_frame(&mut Half(p))
    };
    let Ok(ToUi::Opened { pid }) = ask() else { return false };
    // SAFETY: takes no pointers. The user started this program, so it may pass on the right to come to the front.
    unsafe { AllowSetForegroundWindow(pid) };
    true
}

/// The user chose to close the window.
pub fn meant() {
    MEANT.store(true, Ordering::Relaxed);
}

/// Tells the service that the user is closing the window, or it would open it again.
pub fn leaving() {
    if let Some(tx) = OUT.get().filter(|_| guarded() && MEANT.load(Ordering::Relaxed)) {
        let _ = tx.try_send(ToService::Leaving);
    }
}

pub fn start() -> (Sender<ToService>, Receiver<Event>) {
    let (to_tx, to_rx) = async_channel::bounded::<ToService>(256);
    let (ev_tx, ev_rx) = async_channel::bounded::<Event>(1024);
    let _ = OUT.set(to_tx.clone());
    let given = GIVEN.lock().unwrap().take();
    let out = given.clone();
    thread::spawn(move || {
        while let Ok(m) = to_rx.recv_blocking() {
            // Without the service, commands are dropped: replaying old clicks would surprise.
            if let Some(p) = &out {
                let _ = write_frame(&mut Half(p.clone()), &m);
            }
        }
    });
    thread::spawn(move || {
        if let Some(p) = given {
            if write_frame(&mut Half(p.clone()), &ToService::Hello { protocol: PROTOCOL }).is_ok() {
                let mut r = BufReader::with_capacity(64 << 10, Half(p));
                while let Ok(m) = read_frame::<ToUi>(&mut r) {
                    if matches!(m, ToUi::Welcome { .. }) {
                        let _ = ev_tx.send_blocking(Event::Up);
                    }
                    if ev_tx.send_blocking(Event::Msg(m)).is_err() {
                        return;
                    }
                }
            }
        }
        // The service is gone, or was never there. Once it answers, it opens a window of its own in place of this one.
        let mut wait = 1;
        let mut told = None;
        while !ev_tx.is_closed() {
            // Until this version is the installed one, there is nothing to hand over to.
            let newer = newer();
            if !newer && hand_over(!crate::tray::visible()) {
                let _ = ev_tx.send_blocking(Event::Replaced);
                return;
            }
            // Unsure counts as installed: offering to repair is safer than claiming OrcaWire is not there.
            let state = (known("orcawire-service").unwrap_or(true), known("weir-service").unwrap_or(false), newer);
            if told != Some(state) {
                told = Some(state);
                let _ = ev_tx.send_blocking(Event::Down { installed: state.0, old: state.1, newer });
            }
            thread::sleep(Duration::from_secs(wait));
            wait = (wait * 2).min(8);
        }
    });
    (to_tx, ev_rx)
}

/// Runs the installer with a UAC prompt. Blocks, so call it from a background thread.
pub fn install() -> Result<Done, String> {
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    let exe = std::env::current_exe().map_err(|e| e.to_string())?.with_file_name("orcawire-service.exe");
    if !exe.exists() {
        return Err("orcawire-service.exe isn't in the same folder as orcawire.exe. Put it there and try again.".into());
    }
    let wide = |s: &std::ffi::OsStr| std::os::windows::ffi::OsStrExt::encode_wide(s).chain([0]).collect::<Vec<u16>>();
    let (verb, file, args) = (wide("runas".as_ref()), wide(exe.as_os_str()), wide("--install".as_ref()));
    // SAFETY: the strings outlive the call; the process handle is closed once.
    unsafe {
        let mut i: SHELLEXECUTEINFOW = std::mem::zeroed();
        i.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        i.fMask = SEE_MASK_NOCLOSEPROCESS;
        i.lpVerb = verb.as_ptr();
        i.lpFile = file.as_ptr();
        i.lpParameters = args.as_ptr();
        if ShellExecuteExW(&mut i) == 0 || i.hProcess.is_null() {
            return Err("Windows did not get permission, so nothing was changed. Try again and approve the Windows prompt.".into());
        }
        let mut code = u32::MAX; // No code of ours, should Windows not give one.
        WaitForSingleObject(i.hProcess, INFINITE);
        GetExitCodeProcess(i.hProcess, &mut code);
        CloseHandle(i.hProcess);
        match from_exit_code(code) {
            Some(r) => r.map_err(why),
            None => Err(format!("The installer stopped unexpectedly (code {code:#x}), so changes may be incomplete. Try again.")),
        }
    }
}

/// What failed, the Windows error behind it, and what state the PC is in.
fn why(f: Failure) -> String {
    let what = match f.reason {
        Reason::Rights => "The installer did not get administrator rights.",
        Reason::Source => "The OrcaWire files in this folder could not be read.",
        Reason::StopOld => "Weir's service did not stop.",
        Reason::Stop => "The OrcaWire service did not stop.",
        Reason::DataFolder => "The OrcaWire folder in ProgramData can't be used. If another program made it, or it is a link, remove it and try again.",
        Reason::OldData => "Weir's rules and history could not be copied.",
        Reason::Program => "The files could not be put in Program Files.",
        Reason::Register => "Windows did not accept the service.",
        Reason::StartMenu => "The Start menu entry could not be written.",
        Reason::UninstallEntry => "The entry in Installed apps could not be written.",
        Reason::Filters => "The blocks that Weir set in Windows could not be taken over.",
        Reason::Start => "The OrcaWire service did not start.",
        Reason::SignIn => "Windows did not accept the entry that opens OrcaWire at sign-in.",
        Reason::Other => "Windows did not give the installer what it needs.",
    };
    // Windows' own words, in the user's language. The library adds the number in its own style.
    let text = io::Error::from_raw_os_error(f.windows.into()).to_string();
    let text = text.rsplit_once(" (os error").map_or(&*text, |t| t.0).trim_end_matches('.');
    let cause = if f.windows == 0 { String::new() } else { format!(" Windows error {}: {text}.", f.windows) };
    let state = if f.undone { "Everything was put back as it was. Restart your PC and try again." } else { "Some changes could not be undone, so your rules may not be in force. Try again." };
    format!("{what}{cause} {state}")
}

/// What to say once OrcaWire runs, and whether it is something to act on.
pub fn outcome(done: Done, replaced: bool) -> Option<(&'static str, bool)> {
    match done {
        Done::Clean if replaced => Some(("OrcaWire replaced Weir and kept your rules and history. A backup of Weir's data is kept for 30 days. OrcaWire starts in Don't ask, so choose Ask to connect if you want new apps held back.", false)),
        Done::Clean => None,
        Done::OldDataKept => Some((r"Weir was removed. OrcaWire already had its own rules, so Weir's were not added. They are still in C:\ProgramData\Weir.", true)),
        Done::OldLeftBehind => Some(("OrcaWire is running and has your rules, but part of Weir could not be removed. Restart your PC, then run orcawire-service.exe --install as administrator to try again.", true)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_another_version_offers_to_install_itself() {
        let dir = std::env::temp_dir().join(format!("orcawire-newer-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = |name: &str, text: &str| {
            let p = dir.join(name);
            std::fs::write(&p, text).unwrap();
            p
        };
        let (a, same, other, longer) = (file("a", "one"), file("b", "one"), file("c", "two"), file("d", "three"));
        assert!(!differ(&a, &a) && !differ(&a, &same) && !differ(&a, &dir.join("missing")));
        assert!(differ(&a, &other) && differ(&a, &longer));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_service_that_does_not_run_has_no_process() {
        assert_eq!(service_process("orcawire-no-such-service"), None);
        // One that every Windows runs, and an ordinary user may ask about.
        assert!(service_process("EventLog").is_some());
    }

    #[test]
    fn a_failure_names_the_step_the_cause_and_the_state() {
        let f = Failure { reason: Reason::Program, windows: 112, undone: true };
        let text = why(f);
        assert!(text.starts_with("The files could not be put in Program Files. Windows error 112: ") && text.ends_with(". Everything was put back as it was. Restart your PC and try again."), "{text}");
        assert!(!text.contains("os error") && !text.contains(".."), "{text}");
        let text = why(Failure { windows: 0, undone: false, ..f });
        assert!(!text.contains("Windows error") && text.contains("could not be undone"), "{text}");
    }
}
