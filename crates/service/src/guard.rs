//! Keeps other programs from switching OrcaWire off.
//!
//! Every program the user runs has the user's rights, so "the user asked" cannot be told from "a program asked" by
//! looking at who connects. Instead the service starts the window itself and hands it one end of a private pipe.
//! Nothing else ever gets a pipe that takes commands. The window's process is locked against other programs of the
//! same user: they can neither end it, nor read or write its memory, nor run code in it.
//!
//! What this cannot stop: a program with administrator rights, which can turn off any protection that is not part of
//! Windows itself, and one that moves the mouse and clicks. Both leave a line in the log.
use crate::engine::{Input, Sink};
use crate::install::{Host, Layout, WindowsHost, WEIR};
use crate::pipe::{self, Said};
use orcawire_proto::ToUi;
use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use windows::core::{Owned, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::*;
use windows::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::*;
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::Registry::*;
use windows::Win32::System::RemoteDesktop::WTSQueryUserToken;
use windows::Win32::System::Threading::*;

/// Ended by Windows because its user signs out.
const SIGNED_OUT: u32 = 0x4001_0004;
const SPELL: Duration = Duration::from_secs(600);
const MAX_RESTARTS: usize = 5;

// PROCESS_CREATION_MITIGATION_POLICY_*, which the headers build from shifts.
const NO_EXTENSION_POINTS: u64 = 1 << 32;
const ONLY_MICROSOFT_LIBRARIES: u64 = 1 << 44;
const NO_REMOTE_IMAGES: u64 = 1 << 52;
const NO_LOW_IMAGES: u64 = 1 << 56;

/// Other programs may see that a process is there and wait for it to end, and nothing else. The line for the owner
/// takes away what an owner otherwise always has: the right to change this list.
fn locked(user: &str) -> String {
    format!("D:P(A;;GA;;;SY)(A;;0x101000;;;BA)(A;;0x101000;;;{user})(A;;0x21000;;;OW)")
}

struct Descriptor(PSECURITY_DESCRIPTOR);
impl Descriptor {
    fn parse(sddl: &str) -> windows::core::Result<Self> {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: a NUL-terminated string and a live local; freed in `drop`.
        unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(sddl), SDDL_REVISION_1, &mut sd, None)? };
        Ok(Self(sd))
    }
}
impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by the conversion, freed once.
        unsafe { LocalFree(Some(HLOCAL(self.0 .0))) };
    }
}

/// The account a token stands for, as text.
pub fn user_of(token: HANDLE) -> windows::core::Result<String> {
    // SAFETY: the buffer is aligned for pointers and as large as Windows is told; the text is freed once.
    unsafe {
        let (mut buf, mut n) = ([0u64; 32], 0);
        GetTokenInformation(token, TokenUser, Some(buf.as_mut_ptr().cast()), size_of_val(&buf) as u32, &mut n)?;
        let user = &*buf.as_ptr().cast::<TOKEN_USER>();
        let mut text = PWSTR::null();
        ConvertSidToStringSidW(user.User.Sid, &mut text)?;
        let s = text.to_string();
        LocalFree(Some(HLOCAL(text.0.cast())));
        Ok(s?)
    }
}

/// Room for the attributes a process is started with.
struct Attributes(Vec<usize>);
impl Attributes {
    fn new(count: u32) -> windows::core::Result<Self> {
        let mut n = 0;
        // SAFETY: the first call only reports the size, the second fills a buffer of that size.
        unsafe {
            let _ = InitializeProcThreadAttributeList(None, count, None, &mut n);
            let mut room = vec![0usize; n.div_ceil(size_of::<usize>())];
            InitializeProcThreadAttributeList(Some(LPPROC_THREAD_ATTRIBUTE_LIST(room.as_mut_ptr().cast())), count, None, &mut n)?;
            Ok(Self(room))
        }
    }
    fn list(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        LPPROC_THREAD_ATTRIBUTE_LIST(self.0.as_mut_ptr().cast())
    }
    /// `value` has to outlive the start of the process.
    fn set<T: ?Sized>(&mut self, which: u32, value: &T) -> windows::core::Result<()> {
        // SAFETY: the list is initialised; the caller keeps `value` alive.
        unsafe { UpdateProcThreadAttribute(self.list(), 0, which as usize, Some((value as *const T).cast::<c_void>()), size_of_val(value), None, None) }
    }
}
impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: initialised in `new`.
        unsafe { DeleteProcThreadAttributeList(self.list()) };
    }
}

/// Starts a program with the user's rights and locked against the user's other programs. `inherit` is the one handle
/// it gets. Libraries that Microsoft has not signed are refused, always: were the rule dropped when the window fails to
/// start, a program could make it fail on purpose. Graphics drivers carry Microsoft's signature.
fn start_locked(token: HANDLE, exe: &std::path::Path, args: &str, inherit: Option<HANDLE>) -> windows::core::Result<(Owned<HANDLE>, u32)> {
    let sddl = locked(&user_of(token)?);
    let sd = Descriptor::parse(&sddl)?;
    // SAFETY: everything pointed to is a local that lives until the process has been created, and each handle is
    // closed once.
    unsafe {
        let mut own = Owned::new(HANDLE::default());
        DuplicateTokenEx(token, TOKEN_ALL_ACCESS, None, SecurityImpersonation, TokenPrimary, &mut *own)?;
        let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0 .0, bInheritHandle: false.into() };
        let policy = NO_EXTENSION_POINTS | NO_REMOTE_IMAGES | NO_LOW_IMAGES | ONLY_MICROSOFT_LIBRARIES;
        let handles = [inherit.unwrap_or_default()];
        let mut attributes = Attributes::new(2)?;
        attributes.set(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &policy)?;
        if inherit.is_some() {
            attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles)?;
        }
        let mut desktop: Vec<u16> = "winsta0\\default\0".encode_utf16().collect();
        let mut si = STARTUPINFOEXW::default();
        si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.lpDesktop = PWSTR(desktop.as_mut_ptr());
        si.lpAttributeList = attributes.list();
        // For a look at what the program complains about. The window's pipe is no place for that.
        #[cfg(test)]
        if let Some(h) = inherit {
            si.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
            si.StartupInfo.hStdError = h;
        }
        // Without arguments the closing space would be part of the last one.
        let mut command: Vec<u16> = format!("\"{}\" {args}", exe.display()).trim_end().encode_utf16().chain([0]).collect();
        let folder = exe.parent().map(HSTRING::from).unwrap_or_default();
        let mut env = std::ptr::null_mut();
        CreateEnvironmentBlock(&mut env, Some(*own), false)?;
        let mut pi = PROCESS_INFORMATION::default();
        let started = CreateProcessAsUserW(
            Some(*own), &HSTRING::from(exe), Some(PWSTR(command.as_mut_ptr())), Some(&sa), Some(&sa), inherit.is_some(),
            CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT, Some(env), &folder, &si.StartupInfo, &mut pi,
        );
        let _ = DestroyEnvironmentBlock(env);
        started?;
        let _ = CloseHandle(pi.hThread);
        Ok((Owned::new(pi.hProcess), pi.dwProcessId))
    }
}

/// The window's process, as the service started it.
struct Child {
    /// Kept open, so its number is not given to another program.
    process: Owned<HANDLE>,
    pid: u32,
    session: u32,
    /// The user chose Quit, or signs out.
    leaving: bool,
    /// It has lost its connection, so it can be told nothing any more.
    cut: bool,
}
// SAFETY: a process handle may be used from any thread.
unsafe impl Send for Child {}

impl Child {
    /// The exit code once it has ended.
    fn ended(&self) -> Option<u32> {
        let mut code = 0;
        // SAFETY: the handle is open for as long as `self` lives.
        unsafe {
            (WaitForSingleObject(*self.process, 0) == WAIT_OBJECT_0).then(|| {
                let _ = GetExitCodeProcess(*self.process, &mut code);
                code
            })
        }
    }
}

#[derive(Default)]
struct Window {
    child: Option<Child>,
    /// When it had to be started again.
    restarts: Vec<Instant>,
    /// The session that is owed a window: it lost one, or starting it failed.
    owed: Option<u32>,
}

/// What to do about a window that has ended.
#[derive(Debug, PartialEq)]
enum After {
    Nothing,
    /// Again, because something ended it.
    Restart,
    GiveUp,
}

fn after(code: u32, leaving: bool, restarts: usize) -> After {
    if leaving || code == SIGNED_OUT {
        After::Nothing
    } else if restarts >= MAX_RESTARTS {
        After::GiveUp
    } else {
        After::Restart
    }
}

/// Starts the window when asked and keeps it running.
pub struct Keeper {
    exe: PathBuf,
    sink: Sink,
    window: Mutex<Window>,
}

impl Keeper {
    pub fn new(l: &Layout, sink: Sink) -> Arc<Self> {
        Arc::new(Self { exe: l.app_exe(), sink, window: Mutex::default() })
    }

    fn window(&self) -> std::sync::MutexGuard<'_, Window> {
        self.window.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Any program of the user at the console may ask for this: it shows the window and changes nothing.
    pub fn open(self: &Arc<Self>, session: u32, quiet: bool) -> ToUi {
        let mut w = self.window();
        if let Some(c) = w.child.as_ref().filter(|c| c.session == session && !c.leaving && !c.cut && c.ended().is_none()) {
            if !quiet {
                self.sink.send(Input::Show);
            }
            return ToUi::Opened { pid: c.pid };
        }
        match self.start(&mut w, session, quiet) {
            Ok(pid) => ToUi::Opened { pid },
            Err(e) => ToUi::Error(format!("OrcaWire's service could not open the window. Your rules stay in force. Restart your PC and try again. ({e})")),
        }
    }

    fn start(self: &Arc<Self>, w: &mut Window, session: u32, quiet: bool) -> Result<u32, String> {
        let text = |e: windows::core::Error| e.message();
        // SAFETY: fills a handle that is closed once.
        let token = unsafe {
            let mut token = Owned::new(HANDLE::default());
            WTSQueryUserToken(session, &mut *token).map_err(text)?;
            token
        };
        let (ours, theirs) = pipe::private_pair().map_err(|e| e.to_string())?;
        let args = format!("--link={}{}", theirs.0 as usize, if quiet { " --tray" } else { "" });
        let (process, pid) = start_locked(*token, &self.exe, &args, Some(*theirs)).map_err(text)?;
        // The program has its own by now.
        drop(theirs);
        w.owed = None;
        w.child = Some(Child { process, pid, session, leaving: false, cut: false });
        let me = self.clone();
        pipe::talk_to(ours, self.sink.clone(), session, move |said| me.told(pid, said)).map_err(|e| e.to_string())?;
        Ok(pid)
    }

    fn told(&self, pid: u32, said: Said) {
        if let Some(c) = self.window().child.as_mut().filter(|c| c.pid == pid) {
            match said {
                Said::Leaving => c.leaving = true,
                Said::Gone => c.cut = true,
            }
        }
    }

    /// Looks after the window until the service stops. One look a second at a handle costs nothing to speak of.
    pub fn watch(self: Arc<Self>) {
        while !self.sink.stopping() {
            std::thread::sleep(Duration::from_secs(1));
            let mut w = self.window();
            w.restarts.retain(|at| at.elapsed() < SPELL);
            let ended = w.child.as_ref().and_then(|c| c.ended().map(|code| (c.session, after(code, c.leaving, w.restarts.len()))));
            if let Some((session, what)) = ended {
                w.child = None;
                w.owed = (what != After::Nothing).then_some(session);
            }
            // During a sign-out Windows ends programs one by one, and this may come first.
            let Some(session) = w.owed.filter(|_| w.child.is_none()) else { continue };
            if pipe::console_session() != session {
                w.owed = None;
                continue;
            }
            if w.restarts.len() >= MAX_RESTARTS {
                w.owed = None;
                self.sink.send(Input::Tamper("OrcaWire's window keeps closing, so it was not opened again. Your rules stay in force. Open OrcaWire from the Start menu.".into()));
                continue;
            }
            w.restarts.push(Instant::now());
            // When it fails, the next round tries again.
            if self.start(&mut w, session, true).is_ok() {
                self.sink.send(Input::Tamper("OrcaWire's window was closed by another program, or it stopped working. It was opened again.".into()));
            }
        }
    }
}

/// Notices when another program changes how the service or the sign-in entry is set up, and puts it back.
pub fn watch_setup(l: &Layout, sink: &Sink) {
    let host = WindowsHost;
    let key = HSTRING::from(format!(r"SYSTEM\CurrentControlSet\Services\{}", l.product.service));
    let mut told = false;
    let _ = host.lock(l);
    // An installer that has just started the service still has the sign-in entry to write.
    for _ in 0..20 {
        if sink.stopping() {
            return;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    // SAFETY: the key and the event live until the loop ends and are closed once.
    unsafe {
        let mut k = Owned::new(HKEY::default());
        let Ok(event) = CreateEventW(None, false, false, PCWSTR::null()).map(|e| Owned::new(e)) else { return };
        let watched = RegOpenKeyExW(HKEY_LOCAL_MACHINE, &key, None, KEY_NOTIFY, &mut *k).is_ok();
        while !sink.stopping() {
            // Asked for before looking, so that no change falls in between.
            if watched {
                let _ = RegNotifyChangeKeyValue(*k, true, REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_SECURITY, Some(*event), true);
            }
            // While Weir is being replaced, the installer decides how the service starts.
            if host.service_running(&WEIR).is_ok_and(|s| s.is_none()) {
                match host.secure(l) {
                    Ok(changed) if !changed.is_empty() => {
                        sink.send(Input::Tamper(format!("Another program changed {}. OrcaWire put it back.", changed.join(" and "))));
                        told = false;
                    }
                    Err(e) if !told => {
                        told = true;
                        sink.send(Input::Tamper(format!("OrcaWire's service settings were changed and could not be put back. Install OrcaWire again to repair them. ({})", String::from(e))));
                    }
                    _ => {}
                }
            }
            for _ in 0..60 {
                if sink.stopping() {
                    return;
                }
                if WaitForSingleObject(*event, 1_000) == WAIT_OBJECT_0 {
                    // OrcaWire's own uninstaller changes the setup right before it stops the service.
                    for _ in 0..30 {
                        if sink.stopping() {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn a_window_that_was_ended_comes_back_and_one_that_was_quit_does_not() {
        assert_eq!(after(1, false, 0), After::Restart);
        assert_eq!(after(0, false, 0), After::Restart, "it ended politely, but the user did not ask for it");
        assert_eq!(after(0, true, 0), After::Nothing);
        assert_eq!(after(SIGNED_OUT, false, 0), After::Nothing);
        assert_eq!(after(1, false, MAX_RESTARTS), After::GiveUp);
    }

    /// Shows a window locked, for a look at it: does it draw, and which libraries were kept out? It ends after 25 seconds.
    #[test]
    #[ignore = "opens the window named in ORCAWIRE_TRY, in sample mode"]
    fn try_window() {
        let exe = PathBuf::from(std::env::var("ORCAWIRE_TRY").unwrap());
        // SAFETY: handles are owned, and the process is one this test started.
        unsafe {
            let mut token = Owned::new(HANDLE::default());
            OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut *token).unwrap();
            use std::os::windows::io::AsRawHandle;
            let errors = std::fs::File::create(std::env::var("ORCAWIRE_ERRORS").unwrap()).unwrap();
            let h = HANDLE(errors.as_raw_handle());
            SetHandleInformation(h, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT).unwrap();
            let (process, pid) = start_locked(*token, &exe, "--demo --ocean", Some(h)).unwrap();
            println!("pid {pid}");
            let ended = WaitForSingleObject(*process, 25_000) == WAIT_OBJECT_0;
            let mut code = 0;
            let _ = GetExitCodeProcess(*process, &mut code);
            let _ = TerminateProcess(*process, 0);
            assert!(!ended, "it ended by itself with {code:#x}");
        }
    }

    /// The whole way as the service goes it, without its engine and firewall: starts the window at the console, talks to
    /// it, ends it as an attacker with every right would, and sees it come back.
    #[test]
    #[ignore = "needs to run as SYSTEM; opens the window named in the file orcawire-try.txt beside this program"]
    fn live_window_is_started_heard_and_opened_again() {
        use orcawire_proto::{Mode, ToService, PROTOCOL};
        let exe = std::fs::read_to_string(std::env::current_exe().unwrap().with_file_name("orcawire-try.txt")).unwrap();
        let (sink, rx) = crate::engine::channel();
        let keeper = Arc::new(Keeper { exe: exe.trim().into(), sink: sink.clone(), window: Mutex::default() });
        std::thread::spawn({
            let k = keeper.clone();
            move || k.watch()
        });
        let greeted = |secs| {
            let mut out = None;
            let mut tampered = false;
            let until = Instant::now() + Duration::from_secs(secs);
            while let Ok(i) = rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
                match i {
                    Input::Connected(o) => out = Some(o),
                    Input::Tamper(_) => tampered = true,
                    Input::Command { msg: ToService::Hello { protocol }, .. } => {
                        assert_eq!(protocol, PROTOCOL);
                        out.as_ref().unwrap().push(&ToUi::Welcome { protocol, firewall: true, mode: Mode::Monitor, recording: true, tracking: true, apps: vec![] });
                        return tampered || rx.recv_timeout(Duration::from_secs(4)).is_ok_and(|i| matches!(i, Input::Tamper(_)));
                    }
                    _ => {}
                }
            }
            panic!("no greeting");
        };
        let session = pipe::console_session();
        let ToUi::Opened { pid } = keeper.open(session, true) else { panic!("not opened") };
        assert!(!greeted(20));
        // A second wish finds the same window.
        assert_eq!(keeper.open(session, true), ToUi::Opened { pid });
        let end = |k: &Keeper| unsafe { TerminateProcess(*k.window().child.as_ref().unwrap().process, 1).unwrap() };
        end(&keeper);
        assert!(greeted(20), "opened again and reported");
        let again = keeper.window().child.as_ref().unwrap().pid;
        assert_ne!(again, pid);
        // The user quits: it stays closed.
        keeper.told(again, Said::Leaving);
        end(&keeper);
        std::thread::sleep(Duration::from_secs(4));
        assert!(keeper.window().child.is_none());
        sink.stop();
    }

    /// What the next test starts: this program again, which nobody signed, like the window.
    #[test]
    #[ignore = "only waits"]
    fn sleeper() {
        std::thread::sleep(Duration::from_secs(30));
    }

    /// The real thing, with this test's own user as both the owner and the attacker.
    #[test]
    fn other_programs_of_the_same_user_cannot_end_or_enter_a_locked_one() {
        // SAFETY: handles are owned, and the process is one this test started.
        unsafe {
            let mut token = Owned::new(HANDLE::default());
            OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut *token).unwrap();
            let system = std::env::var("SystemRoot").unwrap() + r"\System32\";
            let (process, pid) = start_locked(*token, &std::env::current_exe().unwrap(), "--exact guard::tests::sleeper --ignored", None).unwrap();
            struct End(Owned<HANDLE>);
            impl Drop for End {
                fn drop(&mut self) {
                    let _ = unsafe { TerminateProcess(*self.0, 0) };
                }
            }
            let process = End(process);
            // It runs, and does not merely exist.
            let mut code = 0;
            let ended = WaitForSingleObject(*process.0, 1_000) == WAIT_OBJECT_0;
            let _ = GetExitCodeProcess(*process.0, &mut code);
            assert!(!ended, "ended with {code:#x}");
            let open = |access| OpenProcess(access, false, pid).map(|h| Owned::new(h));
            assert!(open(PROCESS_QUERY_LIMITED_INFORMATION).is_ok());
            // An elevated test run could do all of this, and is not what is tested.
            if !WindowsHost.elevated() {
                for access in [PROCESS_TERMINATE, PROCESS_VM_READ, PROCESS_VM_WRITE, PROCESS_VM_OPERATION, PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE, PROCESS_SUSPEND_RESUME, PROCESS_SET_INFORMATION, PROCESS_ACCESS_RIGHTS(0x4_0000), PROCESS_ACCESS_RIGHTS(0x8_0000)] {
                    assert_eq!(open(access).err().map(|e| e.code()), Some(E_ACCESSDENIED), "{access:?}");
                }
                let killed = Command::new(system + "taskkill.exe").args(["/f", "/pid", &pid.to_string()]).output().unwrap();
                assert!(!killed.status.success());
                // Its first thread as well. The window shuts the later ones itself.
                use windows::Win32::System::Diagnostics::ToolHelp::*;
                let all = Owned::new(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0).unwrap());
                let mut t = THREADENTRY32 { dwSize: size_of::<THREADENTRY32>() as u32, ..Default::default() };
                let (mut more, mut seen) = (Thread32First(*all, &mut t).is_ok(), 0);
                // Windows lists them in the order they were made.
                while more && seen == 0 {
                    if t.th32OwnerProcessID == pid {
                        seen += 1;
                        for access in [THREAD_SET_CONTEXT, THREAD_TERMINATE, THREAD_SUSPEND_RESUME] {
                            assert!(OpenThread(access, false, t.th32ThreadID).is_err());
                        }
                    }
                    more = Thread32Next(*all, &mut t).is_ok();
                }
                assert!(seen > 0);
            }
            assert_eq!(WaitForSingleObject(*process.0, 0), WAIT_TIMEOUT);
        }
    }
}
