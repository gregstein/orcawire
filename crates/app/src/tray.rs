//! Notification-area icon on its own thread. It keeps working while the window is hidden, tells
//! the user when an app is waiting for an answer, and keeps OrcaWire to one running copy.
use crate::{chrome, link, prefs, traffic::MODES};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Mutex, OnceLock};
use orcawire_proto::Mode;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::{CreateMutexW, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const WM_TRAY: u32 = WM_APP + 1;
const WM_SHOW: u32 = WM_APP + 2;
const WM_LOOK: u32 = WM_APP + 3;
const OPEN: usize = 1;
const QUIT: usize = 2;
const FIREWALL: usize = 3;
const MINI: usize = 4;
const MODE: usize = 10;

static TRAY: AtomicIsize = AtomicIsize::new(0);
static MAIN: AtomicIsize = AtomicIsize::new(0);
/// Closing the window keeps OrcaWire in the notification area only once there is something to watch.
static STAY: AtomicBool = AtomicBool::new(false);
/// The icon is there to come back from.
static SHOWN: AtomicBool = AtomicBool::new(false);
static MINI_ON: AtomicBool = AtomicBool::new(false);
/// Where the window goes when it is first shown, and whether maximized, after a start without it.
static FIRST: Mutex<Option<(prefs::Rect, bool)>> = Mutex::new(None);
static LOOK: Mutex<Look> = Mutex::new(Look { state: State::Normal, tip: String::new(), firewall: None, note: None });

/// Numbers are the icon resources in build.rs.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum State {
    Normal = 1,
    Waiting = 2,
    BlockAll = 3,
    Stopped = 4,
    Off = 5,
}

struct Look {
    state: State,
    tip: String,
    /// The switch and its mode, as last reported. `None` without the service.
    firewall: Option<(bool, Mode)>,
    note: Option<(String, String)>,
}

/// What was chosen in the menu. The interface carries it out; this thread changes nothing itself.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Order {
    Quit,
    Mini,
    Firewall(bool),
    Mode(Mode),
}
static ORDERS: OnceLock<async_channel::Sender<Order>> = OnceLock::new();

fn order(o: Order) {
    if let Some(tx) = ORDERS.get() {
        let _ = tx.try_send(o);
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// False when OrcaWire is already running; that copy is asked to show its window, unless this start was `quiet`.
///
/// The service starts only one window, so a `guarded` one runs in any case. It gives the one it replaces a moment to go.
pub fn claim_single_instance(quiet: bool, guarded: bool) -> bool {
    // SAFETY: a named mutex kept for the life of the process, and a post to a window we looked up.
    unsafe {
        let m = CreateMutexW(std::ptr::null(), 0, wide(r"Local\OrcaWire.SingleInstance").as_ptr());
        // 0 = acquired, 0x80 = the previous owner died without releasing it.
        if m.is_null() || matches!(WaitForSingleObject(m, if guarded { 3_000 } else { 0 }), 0 | 0x80) || guarded {
            return true;
        }
        if quiet {
            return false;
        }
        let other = FindWindowExW(std::ptr::null_mut(), std::ptr::null_mut(), wide("OrcaWireTray").as_ptr(), std::ptr::null());
        if !other.is_null() {
            AllowSetForegroundWindow(ASFW_ANY); // Only the program just started may come to the front.
            PostMessageW(other, WM_SHOW, 0, 0);
        }
        false
    }
}

/// Remembers the main window, from GPUI's own handle.
pub fn set_main(h: isize) {
    MAIN.store(h, Ordering::Relaxed);
}

pub fn main() -> isize {
    MAIN.load(Ordering::Relaxed)
}

/// Whether the menu shows the mini graph as on.
pub fn mini(on: bool) {
    MINI_ON.store(on, Ordering::Relaxed);
}

pub fn stay(on: bool) {
    STAY.store(on, Ordering::Relaxed);
}

/// Hides the window instead of closing it. False when it should really close.
pub fn hide_instead() -> bool {
    let keep = SHOWN.load(Ordering::Relaxed) && STAY.load(Ordering::Relaxed);
    if keep {
        hide();
    }
    keep
}

pub fn hide() {
    // SAFETY: ShowWindow tolerates a stale or null handle.
    unsafe { ShowWindow(MAIN.load(Ordering::Relaxed) as HWND, SW_HIDE) };
}

/// Whether the window is open, minimized or not.
pub fn visible() -> bool {
    // SAFETY: tolerates a stale or null handle.
    unsafe { IsWindowVisible(MAIN.load(Ordering::Relaxed) as HWND) != 0 }
}

/// Gives the keyboard back to the window, if it is there to be seen.
pub fn front() {
    // SAFETY: tolerates a stale or null handle.
    unsafe {
        let h = MAIN.load(Ordering::Relaxed) as HWND;
        if IsWindowVisible(h) != 0 && IsIconic(h) == 0 {
            SetForegroundWindow(h);
        }
    }
}

/// Leaves the window hidden until someone asks for it.
pub fn show_later(r: prefs::Rect, maximized: bool) {
    *FIRST.lock().unwrap() = Some((r, maximized));
}

pub fn show() {
    let h = MAIN.load(Ordering::Relaxed) as HWND;
    let first = FIRST.lock().unwrap().take();
    if let Some((r, maximized)) = first {
        // Fitted only now: the screens may have changed since sign-in.
        chrome::place(h, prefs::window_on_screen(r), maximized);
    }
    // SAFETY: as for `hide`.
    unsafe {
        ShowWindow(h, if IsIconic(h) != 0 { SW_RESTORE } else { SW_SHOW });
        SetForegroundWindow(h);
    }
}

fn data(h: HWND) -> NOTIFYICONDATAW {
    // SAFETY: all-zero is a valid NOTIFYICONDATAW.
    let mut d: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    d.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    d.hWnd = h;
    d.uID = 1;
    d
}

fn put(dst: &mut [u16], s: &str) {
    let room = dst.len() - 1;
    dst.iter_mut().zip(s.encode_utf16().take(room)).for_each(|(d, c)| *d = c);
}

fn post() {
    // The tray's own thread talks to Explorer, which can be slow; the interface never waits for it.
    // SAFETY: posting to a null or stale window only fails.
    unsafe { PostMessageW(TRAY.load(Ordering::Relaxed) as HWND, WM_LOOK, 0, 0) };
}

/// A system notification; clicking it opens OrcaWire.
pub fn notify(title: &str, text: &str) {
    LOOK.lock().unwrap().note = Some((title.into(), text.into()));
    post();
}

pub fn look(state: State, tip: String, firewall: Option<(bool, Mode)>) {
    let mut l = LOOK.lock().unwrap();
    if (l.state, &l.tip, l.firewall) != (state, &tip, firewall) {
        (l.state, l.tip, l.firewall) = (state, tip, firewall);
        drop(l);
        post();
    }
}

pub fn remove() {
    // SAFETY: a valid, sized struct.
    unsafe { Shell_NotifyIconW(NIM_DELETE, &data(TRAY.load(Ordering::Relaxed) as HWND)) };
}

/// Adds or updates the icon from `LOOK`. Runs on the tray thread.
unsafe fn put_icon(h: HWND, how: NOTIFY_ICON_MESSAGE) {
    let (state, tip, note) = {
        let mut l = LOOK.lock().unwrap();
        (l.state, l.tip.clone(), l.note.take())
    };
    let mut d = data(h);
    d.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    d.uCallbackMessage = WM_TRAY;
    // The small size, or Windows shrinks the 32 px drawing. Shared icons need no cleanup.
    d.hIcon = LoadImageW(GetModuleHandleW(std::ptr::null()), state as usize as _, IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_SHARED);
    put(&mut d.szTip, if tip.is_empty() { "OrcaWire" } else { &tip });
    if let Some((title, text)) = note {
        d.uFlags |= NIF_INFO;
        d.dwInfoFlags = NIIF_NONE;
        put(&mut d.szInfoTitle, &title);
        put(&mut d.szInfo, &text);
    }
    // An icon that Explorer lost, or was too busy to take, cannot be changed, only added.
    let there = Shell_NotifyIconW(how, &d) != 0 || (how == NIM_MODIFY && Shell_NotifyIconW(NIM_ADD, &d) != 0);
    SHOWN.store(there, Ordering::Relaxed);
}

unsafe fn menu(h: HWND) {
    let m = CreatePopupMenu();
    AppendMenuW(m, MF_STRING, OPEN, wide("Open OrcaWire").as_ptr());
    AppendMenuW(m, MF_STRING | if MINI_ON.load(Ordering::Relaxed) { MF_CHECKED } else { 0 }, MINI, wide("Mini graph").as_ptr());
    AppendMenuW(m, MF_SEPARATOR, 0, std::ptr::null());
    let firewall = LOOK.lock().unwrap().firewall;
    if let Some((on, mode)) = firewall {
        AppendMenuW(m, MF_STRING | if on { MF_CHECKED } else { 0 }, FIREWALL, wide("Firewall").as_ptr());
        for (i, (name, v)) in MODES.iter().enumerate() {
            AppendMenuW(m, MF_STRING | if on { 0 } else { MF_GRAYED }, MODE + i, wide(name).as_ptr());
            if *v == mode {
                CheckMenuRadioItem(m, (MODE + i) as u32, (MODE + i) as u32, (MODE + i) as u32, MF_BYCOMMAND);
            }
        }
        AppendMenuW(m, MF_SEPARATOR, 0, std::ptr::null());
    }
    // Quitting closes the window only; the service keeps applying the rules.
    let quit = match firewall {
        Some((true, Mode::Ask)) => "Quit (new apps stay held back)",
        Some((false, _)) | None => "Quit",
        _ => "Quit (rules stay on)",
    };
    AppendMenuW(m, MF_STRING, QUIT, wide(quit).as_ptr());
    let mut p = POINT { x: 0, y: 0 };
    GetCursorPos(&mut p);
    SetForegroundWindow(h); // Without this the menu stays open after a click elsewhere.
    // The choice comes back from the call and not as a message, which any program could send.
    let chosen = TrackPopupMenu(m, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_RETURNCMD | TPM_NONOTIFY, p.x, p.y, 0, h, std::ptr::null());
    DestroyMenu(m);
    match chosen as usize {
        OPEN => show(),
        QUIT => order(Order::Quit),
        MINI => order(Order::Mini),
        FIREWALL => {
            // As it is now: it may have changed while the menu was open.
            let now = LOOK.lock().unwrap().firewall;
            if let Some((on, _)) = now {
                order(Order::Firewall(!on));
            }
        }
        i if (MODE..MODE + MODES.len()).contains(&i) => order(Order::Mode(MODES[i - MODE].1)),
        _ => {}
    }
}

unsafe extern "system" fn proc(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    static RESTARTED: OnceLock<u32> = OnceLock::new();
    match msg {
        WM_TRAY => match lp as u32 {
            WM_LBUTTONUP | NIN_BALLOONUSERCLICK => show(),
            WM_RBUTTONUP => menu(h),
            _ => {}
        },
        WM_SHOW => show(),
        WM_LOOK => put_icon(h, NIM_MODIFY),
        // Something asks the whole program to end. Losing only the icon would strand the window, and a guarded one goes
        // only when the user says so.
        WM_CLOSE => if !link::guarded() { order(Order::Quit) },
        // Windows signs out: not somebody ending OrcaWire.
        // Another program can send this message as well, so Windows is asked.
        WM_ENDSESSION if wp != 0 && GetSystemMetrics(SM_SHUTTINGDOWN) != 0 => {
            link::meant();
            link::leaving();
        }
        // Explorer restarted, so the icon has to be added again.
        m if m == *RESTARTED.get_or_init(|| RegisterWindowMessageW(wide("TaskbarCreated").as_ptr())) => put_icon(h, NIM_ADD),
        _ => return DefWindowProcW(h, msg, wp, lp),
    }
    0
}

/// Starts the icon. The returned channel carries what the user chooses in its menu.
pub fn start() -> async_channel::Receiver<Order> {
    let (tx, rx) = async_channel::bounded(8);
    let _ = ORDERS.set(tx);
    std::thread::spawn(|| {
        // SAFETY: a standard window class and message loop, all on this thread.
        unsafe {
            let class = wide("OrcaWireTray");
            let mut wc: WNDCLASSW = std::mem::zeroed();
            wc.lpfnWndProc = Some(proc);
            wc.hInstance = GetModuleHandleW(std::ptr::null());
            wc.lpszClassName = class.as_ptr();
            RegisterClassW(&wc);
            // Never shown. Not a message-only window: those are not told when Explorer restarts.
            let h = CreateWindowExW(WS_EX_TOOLWINDOW, class.as_ptr(), class.as_ptr(), WS_POPUP, 0, 0, 0, 0, std::ptr::null_mut(), std::ptr::null_mut(), wc.hInstance, std::ptr::null());
            if h.is_null() {
                return;
            }
            // Before the icon, so that a change meanwhile finds its way here.
            TRAY.store(h as isize, Ordering::Relaxed);
            put_icon(h, NIM_ADD);
            let mut m: MSG = std::mem::zeroed();
            while GetMessageW(&mut m, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&m);
                DispatchMessageW(&m);
            }
        }
    });
    rx
}
