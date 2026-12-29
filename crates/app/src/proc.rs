//! An app's processes: how they are grouped on its page, and what Windows tells this user about one.
use orcawire_proto::{AppId, Parent, Running};
use std::ffi::c_void;
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows_sys::Win32::System::Threading::{GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};

/// Processes with the same origin. `chain` holds the program that started them first.
pub struct Group<'a> {
    pub chain: Vec<&'a Parent>,
    pub of: Vec<&'a Running>,
}

pub fn same(a: &Parent, b: &Parent) -> bool {
    match (&a.path, &b.path) {
        (Some(x), Some(y)) => x.to_lowercase() == y.to_lowercase(),
        (None, None) => a.name == b.name,
        _ => false,
    }
}

pub fn is_self(p: &Parent, app: AppId, path: &str) -> bool {
    p.app == Some(app) || p.path.as_ref().is_some_and(|x| x.to_lowercase() == path.to_lowercase())
}

/// A program that starts itself several times over counts once, so helpers of helpers stay together.
pub fn chain(parents: &[Parent]) -> Vec<&Parent> {
    let mut out: Vec<&Parent> = vec![];
    for p in parents {
        if !out.last().is_some_and(|l| same(l, p)) {
            out.push(p);
        }
    }
    out
}

/// Those started by something else come first: they say where the app comes from.
pub fn groups<'a>(app: AppId, path: &str, running: &'a [Running]) -> Vec<Group<'a>> {
    let mut out: Vec<Group> = vec![];
    for r in running {
        let c = chain(&r.parents);
        match out.iter_mut().find(|g| g.chain.len() == c.len() && g.chain.iter().zip(&c).all(|(a, b)| same(a, b))) {
            Some(g) => g.of.push(r),
            None => out.push(Group { chain: c, of: vec![r] }),
        }
    }
    out.sort_by_key(|g| g.chain.first().is_some_and(|p| is_self(p, app, path)));
    out
}

/// Services people are likely to have heard of, by their short names, best known first.
const FAMILIAR: &[&str] = &[
    "wuauserv", "dnscache", "dhcp", "wlansvc", "windefend", "mpssvc", "bits", "dosvc", "spooler", "audiosrv", "bthserv", "w32time", "termservice",
    "lanmanserver", "lanmanworkstation", "schedule", "eventlog", "cryptsvc", "diagtrack", "wersvc", "winmgmt", "themes", "usermanager", "sysmain", "iphlpsvc", "nlasvc", "ssdpsrv",
];

pub fn services(all: &[(String, String)]) -> Vec<&(String, String)> {
    let mut out: Vec<_> = all.iter().collect();
    out.sort_by_key(|s| {
        // Per-user copies end in "_1a2b3".
        let short = s.0.to_lowercase();
        let short = short.split('_').next().unwrap_or_default();
        (FAMILIAR.iter().position(|f| *f == short).unwrap_or(usize::MAX), s.1.to_lowercase())
    });
    out
}

#[derive(Clone, Debug, PartialEq)]
pub enum Refused {
    /// Gone, or the number belongs to another program by now.
    Ended,
    Rights,
}

#[link(name = "ntdll", kind = "raw-dylib")]
extern "system" {
    fn NtQueryInformationProcess(process: HANDLE, class: i32, out: *mut c_void, len: u32, needed: *mut u32) -> i32;
}

/// ProcessCommandLineInformation: a UNICODE_STRING followed by its text.
const COMMAND_LINE: i32 = 60;
/// The longest text a UNICODE_STRING can hold, and its header.
const ROOM: usize = 65_536 + 16;

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: opened by us and closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// The command line of the process that was `path` with this number and start time, with the
/// user's own rights. Call it from a background thread.
pub fn command_line(pid: u32, started: i64, path: &str) -> Result<String, Refused> {
    // SAFETY: every out pointer is a live local of the stated size, and the handle has one owner.
    unsafe {
        let raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if raw.is_null() {
            // 87 is what Windows says when no process has this number.
            return Err(if std::io::Error::last_os_error().raw_os_error() == Some(87) { Refused::Ended } else { Refused::Rights });
        }
        // While the handle is open the number can't pass to another process.
        let h = Handle(raw);
        let (mut name, mut len) = (vec![0u16; 32_768], 32_768u32);
        let [mut born, mut a, mut b, mut c]: [FILETIME; 4] = std::mem::zeroed();
        if QueryFullProcessImageNameW(h.0, 0, name.as_mut_ptr(), &mut len) == 0 || GetProcessTimes(h.0, &mut born, &mut a, &mut b, &mut c) == 0 {
            return Err(Refused::Rights);
        }
        let born = (((born.dwHighDateTime as i64) << 32) | born.dwLowDateTime as i64) / 10_000_000 - 11_644_473_600;
        let name = String::from_utf16_lossy(&name[..(len as usize).min(name.len())]);
        if name.to_lowercase() != path.to_lowercase() || (born - started).abs() > 2 {
            return Err(Refused::Ended);
        }
        let mut buf = vec![0u64; ROOM / 8];
        if NtQueryInformationProcess(h.0, COMMAND_LINE, buf.as_mut_ptr().cast(), ROOM as u32, std::ptr::null_mut()) < 0 {
            return Err(Refused::Rights);
        }
        let bytes = std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), ROOM);
        text(bytes, buf.as_ptr() as usize).ok_or(Refused::Rights)
    }
}

/// Reads the UNICODE_STRING at the start of `buf`, which lies at `base`, without trusting its pointer.
fn text(buf: &[u8], base: usize) -> Option<String> {
    let len = u16::from_le_bytes(buf.get(..2)?.try_into().ok()?) as usize;
    if len == 0 {
        return Some(String::new());
    }
    let at = usize::from_le_bytes(buf.get(8..16)?.try_into().ok()?).checked_sub(base)?;
    let wide: Vec<u16> = buf.get(at..at.checked_add(len)?)?.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    Some(String::from_utf16_lossy(&wide))
}

#[link(name = "shell32", kind = "raw-dylib")]
extern "system" {
    fn SHParseDisplayName(name: *const u16, bind: *mut c_void, list: *mut *mut c_void, ask: u32, got: *mut u32) -> i32;
    fn SHOpenFolderAndSelectItems(folder: *const c_void, count: u32, items: *const *const c_void, flags: u32) -> i32;
}

/// Opens File Explorer at a file and selects it. The path goes to Windows as data, never as part
/// of a command. Call it from a background thread.
pub fn show_file(path: &str) -> Result<(), &'static str> {
    use windows_sys::Win32::System::Com::{CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_APARTMENTTHREADED};
    let p = std::path::Path::new(path);
    if !p.is_absolute() || !p.is_file() {
        return Err("The file isn't there any more, or your account can't see it.");
    }
    let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
    // SAFETY: the path is NUL-terminated, the item list is freed once, and COM is closed only if it opened here.
    let done = unsafe {
        let com = CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32) >= 0;
        let mut list = std::ptr::null_mut();
        // With no items given, the list names the file itself: its folder opens with it selected.
        let done = SHParseDisplayName(wide.as_ptr(), std::ptr::null_mut(), &mut list, 0, std::ptr::null_mut()) >= 0
            && SHOpenFolderAndSelectItems(list, 0, std::ptr::null(), 0) >= 0;
        CoTaskMemFree(list);
        if com {
            CoUninitialize();
        }
        done
    };
    if done { Ok(()) } else { Err("Windows couldn't open the folder. Use Copy path and open it yourself.") }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn by(pid: u32, path: &str) -> Parent {
        Parent { pid, name: path.rsplit('\\').next().unwrap().into(), path: Some(path.into()), app: None }
    }

    fn run(pid: u32, parents: Vec<Parent>) -> Running {
        Running { pid, started: 0, user: None, services: vec![], listening: vec![], parents }
    }

    #[test]
    fn processes_with_one_origin_are_one_group() {
        let (me, shell) = (r"C:\B\b.exe", r"C:\Windows\explorer.exe");
        let all = [
            run(30, vec![by(10, me), by(1, shell)]),
            run(31, vec![by(11, r"c:\b\B.EXE"), by(10, me), by(1, shell)]), // A helper's helper.
            run(10, vec![by(1, shell)]),
            run(40, vec![]),
            run(50, vec![by(2, shell)]), // Another explorer process, but the same program.
            run(60, vec![by(3, r"C:\Temp\explorer.exe")]),
        ];
        let g = groups(7, me, &all);
        let pids: Vec<Vec<u32>> = g.iter().map(|g| g.of.iter().map(|r| r.pid).collect()).collect();
        assert_eq!(pids, [vec![10, 50], vec![40], vec![60], vec![30, 31]]);
        assert!(g[1].chain.is_empty() && is_self(g[3].chain[0], 7, me) && g[3].chain.len() == 2);
        assert!(groups(7, me, &[]).is_empty());
    }

    #[test]
    fn familiar_services_lead() {
        let s = |a: &str, b: &str| (a.to_string(), b.to_string());
        let all = [s("AarSvc_5c2f1", "Agent"), s("BthServ", "Bluetooth"), s("UserManager_9", "User Manager"), s("Dnscache", "DNS Client")];
        assert_eq!(services(&all).iter().map(|s| s.1.as_str()).collect::<Vec<_>>(), ["DNS Client", "Bluetooth", "User Manager", "Agent"]);
    }

    #[test]
    fn own_command_line_is_read_and_checked() {
        let (pid, me) = (std::process::id(), std::env::current_exe().unwrap());
        let me = me.to_str().unwrap().trim_start_matches(r"\\?\");
        // The start time is not known here, so find it within the last minutes.
        let now = crate::time::now();
        let (started, line) = (0..900).step_by(3).find_map(|ago| Some((now - ago, command_line(pid, now - ago, me).ok()?))).expect("readable");
        let first = std::env::args().next().unwrap();
        assert!(line.contains(first.trim_matches('"')), "{line}");
        assert_eq!(command_line(pid, started - 60, me), Err(Refused::Ended));
        assert_eq!(command_line(pid, started, r"C:\Windows\explorer.exe"), Err(Refused::Ended));
        assert_eq!(command_line(3, started, me), Err(Refused::Ended));
    }

    #[test]
    fn a_wrong_pointer_is_not_followed() {
        let with = |len: u16, at: usize| {
            let mut b = vec![0u8; 24];
            b[..2].copy_from_slice(&len.to_le_bytes());
            b[8..16].copy_from_slice(&at.to_le_bytes());
            b[16..20].copy_from_slice(&[b'h', 0, b'i', 0]);
            b
        };
        assert_eq!(text(&with(4, 1016), 1000).as_deref(), Some("hi"));
        assert_eq!(text(&with(0, 0), 1000).as_deref(), Some(""));
        for (len, at) in [(4, 999), (10, 1016), (4, usize::MAX), (4, 1022)] {
            assert_eq!(text(&with(len, at), 1000), None);
        }
        assert_eq!(text(&[4], 0), None);
    }

    #[test]
    fn only_real_files_are_shown_in_explorer() {
        for p in ["", "System", "svchost.exe", r"C:\Windows\no such file.exe", r"C:\Windows", "shell:Downloads", "::{20D04FE0-3AEA-1069-A2D8-08002B30309D}"] {
            assert!(show_file(p).is_err(), "{p}");
        }
    }
}
