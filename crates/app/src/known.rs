//! What can be said about a program from its name, place and signer: facts to judge by, never a verdict.
//! Nothing here reads the file or the network.
use crate::time;
use orcawire_proto::{AppInfo, FileFacts};
use std::sync::LazyLock;

/// The path the service gives to traffic of the Windows kernel.
pub const KERNEL: &str = "System";
const DAY: i64 = 86_400;

/// Where Windows keeps things on this PC, without a closing backslash.
pub struct Folders {
    windows: String,
    programs: String,
    programs86: String,
    data: String,
}

/// Asked of Windows once. Touch it from a background thread before the first page needs it.
pub static FOLDERS: LazyLock<Folders> = LazyLock::new(|| {
    use windows_sys::Win32::{System::Com::CoTaskMemFree, UI::Shell::{FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_Windows, SHGetKnownFolderPath}};
    let ask = |id, usual: &str| {
        let mut p = std::ptr::null_mut();
        // SAFETY: on success `p` is a NUL-terminated string we own; it is freed once in either case.
        unsafe {
            let ok = SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut p) == 0 && !p.is_null();
            let s = if ok { String::from_utf16_lossy(std::slice::from_raw_parts(p, (0..).take_while(|&i| *p.add(i) != 0).count())) } else { usual.into() };
            CoTaskMemFree(p.cast());
            s
        }
    };
    Folders {
        windows: ask(&FOLDERID_Windows, r"C:\Windows"),
        programs: ask(&FOLDERID_ProgramFiles, r"C:\Program Files"),
        programs86: ask(&FOLDERID_ProgramFilesX86, r"C:\Program Files (x86)"),
        data: ask(&FOLDERID_ProgramData, r"C:\ProgramData"),
    }
});

#[derive(Clone, Copy, PartialEq)]
enum Base {
    Windows,
    Programs,
    Data,
    /// AppData\Local of any user.
    Local,
}

/// A folder a program belongs in: that folder itself, or anything under it.
type Place = (Base, &'static str, bool);

const SYSTEM: &[Place] = &[(Base::Windows, "System32", false)];
/// Also there in a 32-bit edition.
const BOTH: &[Place] = &[(Base::Windows, "System32", false), (Base::Windows, "SysWOW64", false)];
const ROOT: &[Place] = &[(Base::Windows, "", false), (Base::Windows, "SysWOW64", false)];
const APPS: &[Place] = &[(Base::Windows, "SystemApps", true)];
const DEFENDER: &[Place] = &[(Base::Data, r"Microsoft\Windows Defender\Platform", true), (Base::Programs, "Windows Defender", false)];
const UPDATE: &[Place] = &[(Base::Windows, "UUS", true), (Base::Windows, "System32", false)];
const EDGE: &[Place] = &[(Base::Programs, r"Microsoft\Edge\Application", true)];
const WEBVIEW: &[Place] = &[(Base::Programs, r"Microsoft\EdgeWebView\Application", true), (Base::Programs, r"Microsoft\Edge\Application", true), (Base::Windows, r"System32\Microsoft-Edge-WebView", true), (Base::Local, r"Microsoft\EdgeWebView", true)];
const EDGE_UPDATE: &[Place] = &[(Base::Programs, r"Microsoft\EdgeUpdate", true), (Base::Local, r"Microsoft\EdgeUpdate", true)];
const ONEDRIVE: &[Place] = &[(Base::Local, r"Microsoft\OneDrive", true), (Base::Programs, "Microsoft OneDrive", true)];
const STORE: &[Place] = &[(Base::Programs, "WindowsApps", true)];

/// Lowercase name without ".exe", where it belongs, and what it is for.
#[rustfmt::skip]
const PROGRAMS: &[(&str, &[Place], &str)] = &[
    ("applicationframehost", SYSTEM, "Draws the window frames of Store apps."),
    ("audiodg", SYSTEM, "Processes sound and audio effects for Windows."),
    ("backgroundtaskhost", BOTH, "Runs short background jobs for Store apps, such as updating a tile or fetching notifications."),
    ("bitsadmin", BOTH, "A command line tool that manages background downloads. Scripts can use it to fetch files, so check what started it."),
    ("certutil", BOTH, "A command line tool for certificates. It can also download files, so check its command line."),
    ("cmd", BOTH, "The Command Prompt. It does what its command line or the person at the keyboard tells it."),
    ("compattelrunner", SYSTEM, "Collects details about this PC's programs and compatibility for Microsoft."),
    ("conhost", SYSTEM, "Shows the text window of command line programs."),
    ("consent", SYSTEM, "Shows the prompt that asks before a program gets administrator rights."),
    ("crossdeviceservice", STORE, "Links this PC with a phone or tablet."),
    ("cscript", BOTH, "Runs script files. Its command line names the script."),
    ("csrss", SYSTEM, "A core part of Windows that supports every program with a window or console."),
    ("ctfmon", BOTH, "Handles keyboard layouts, handwriting and other text input."),
    ("dashost", SYSTEM, "Connects Windows with paired devices such as printers, TVs and wireless accessories."),
    ("devicecensus", SYSTEM, "Reports the PC's hardware and settings to Microsoft, to choose suitable updates."),
    ("dllhost", BOTH, "Runs a component on behalf of another program. Its command line has the component's ID."),
    ("dwm", SYSTEM, "Draws the desktop and combines all windows into one picture."),
    ("explorer", ROOT, "The taskbar, the desktop and File Explorer."),
    ("fontdrvhost", SYSTEM, "Handles fonts apart from the rest of Windows."),
    ("logonui", SYSTEM, "Shows the sign-in screen."),
    ("lsaiso", SYSTEM, "Keeps sign-in secrets in a protected area away from the rest of Windows."),
    ("lsass", SYSTEM, "Checks passwords and sign-ins. On work networks it talks to the company's sign-in servers."),
    ("microsoftedgeupdate", EDGE_UPDATE, "Keeps Microsoft Edge and its WebView2 component up to date."),
    ("mousocoreworker", UPDATE, "Part of Windows Update."),
    ("mpcmdrun", DEFENDER, "Runs Microsoft Defender Antivirus tasks such as scans and definition updates."),
    ("mpdefendercoreservice", DEFENDER, "Part of Microsoft Defender Antivirus."),
    ("msedge", EDGE, "The Microsoft Edge browser."),
    ("msedgewebview2", WEBVIEW, "Shows web content inside other apps. The app that started it decides what it loads."),
    ("mshta", BOTH, "Runs small web pages as programs. Few programs still need it, so check its command line and what started it."),
    ("msiexec", BOTH, "Installs, updates and removes programs. Its command line names the package."),
    ("msmpeng", DEFENDER, "Microsoft Defender Antivirus. It scans files and downloads virus definitions."),
    ("mstsc", BOTH, "Remote Desktop Connection, for controlling another PC."),
    ("nissrv", DEFENDER, "The part of Microsoft Defender Antivirus that inspects network traffic."),
    ("onedrive", ONEDRIVE, "Syncs files with Microsoft's OneDrive storage."),
    ("powershell", &[(Base::Windows, r"System32\WindowsPowerShell\v1.0", false), (Base::Windows, r"SysWOW64\WindowsPowerShell\v1.0", false)], "Runs commands and scripts. What it does depends on its command line and on what started it."),
    ("regsvr32", BOTH, "Registers components with Windows. Its command line names the file it loads."),
    ("rundll32", BOTH, "Runs a function from a library file. Its command line names the file."),
    ("runtimebroker", SYSTEM, "Checks what Store apps may use, such as the camera or your files."),
    ("searchfilterhost", BOTH, "Reads the text inside files for Windows Search."),
    ("searchhost", APPS, "The search box on the taskbar. Web results make it go online."),
    ("searchindexer", BOTH, "Keeps the index that makes Windows Search fast."),
    ("searchprotocolhost", BOTH, "Collects files and mail for the Windows Search index."),
    ("securityhealthservice", SYSTEM, "Reports the state of virus protection and other safeguards to the Windows Security app."),
    ("securityhealthsystray", SYSTEM, "Shows the Windows Security icon near the clock."),
    ("services", SYSTEM, "Starts and stops Windows services."),
    ("sgrmbroker", SYSTEM, "Watches that core parts of Windows haven't been altered. Newer versions of Windows no longer have it."),
    ("shellexperiencehost", APPS, "Shows parts of the desktop such as the calendar and notification panels."),
    ("sihost", SYSTEM, "Runs parts of the desktop such as the Start menu and notifications."),
    ("smartscreen", SYSTEM, "Checks downloaded files and apps against Microsoft's reputation service before they open."),
    ("smss", SYSTEM, "The first program Windows starts. It sets up each sign-in session."),
    ("spoolsv", SYSTEM, "Manages printing, including printers on the network."),
    ("sppsvc", SYSTEM, "Checks the licences of Windows and Office."),
    ("startmenuexperiencehost", APPS, "The Start menu."),
    ("svchost", BOTH, "Runs Windows services. Many copies at once are normal; the services inside each one are listed below."),
    ("systemsettings", &[(Base::Windows, "ImmersiveControlPanel", false)], "The Settings app."),
    ("taskhostw", SYSTEM, "Runs scheduled tasks that come as libraries instead of programs."),
    ("taskmgr", BOTH, "Task Manager."),
    ("textinputhost", APPS, "The touch keyboard, emoji panel and clipboard history."),
    ("tiworker", &[(Base::Windows, "WinSxS", true)], "Installs Windows updates and optional features."),
    ("trustedinstaller", &[(Base::Windows, "servicing", false)], "The service that installs Windows updates and optional features."),
    ("userinit", BOTH, "Starts the desktop after sign-in, then closes."),
    ("usoclient", SYSTEM, "Starts checks for Windows updates."),
    ("werfault", BOTH, "Reports crashed programs and can send the report to Microsoft."),
    ("widgets", STORE, "The Widgets panel with news and weather."),
    ("widgetservice", STORE, "Fetches content for the Widgets panel."),
    ("wininit", SYSTEM, "Starts core Windows services while the PC starts."),
    ("winlogon", SYSTEM, "Handles signing in, signing out and locking the PC."),
    ("wmiprvse", &[(Base::Windows, r"System32\wbem", false), (Base::Windows, r"SysWOW64\wbem", false)], "Answers questions from other programs about this PC, such as its hardware and settings."),
    ("wscript", BOTH, "Runs script files. Its command line names the script."),
    ("wuauclt", SYSTEM, "Part of Windows Update."),
    ("wudfhost", SYSTEM, "Runs device drivers apart from the core of Windows."),
];

/// The part of `path` after `base`, compared folder by folder: "System32x" is not in "System32".
fn under<'a>(path: &'a str, base: &str) -> Option<&'a str> {
    let head = path.get(..base.len())?;
    (!base.is_empty() && head.to_lowercase() == base.to_lowercase()).then(|| path[base.len()..].strip_prefix('\\')).flatten()
}

/// A plain drive path, with nothing in it that could make it mean another file than it seems to.
fn plain(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() > 3 && b[0].is_ascii_alphabetic() && &b[1..3] == br":\" && !path[2..].contains([':', '/']) && !path.split('\\').any(|p| p == ".." || p == ".")
}

/// The part after AppData\Local for whichever user it belongs to.
fn local(path: &str) -> Option<&str> {
    let home = path.get(3..).filter(|_| plain(path)).and_then(|p| under(p, "Users"))?;
    under(home.split_once('\\')?.1, r"AppData\Local")
}

impl Folders {
    fn holds(&self, dir: &str, (base, at, deep): Place) -> bool {
        let inside = |rest: &str| {
            let rest = if at.is_empty() { Some(rest) } else { under(rest, at) };
            rest.is_some_and(|r| deep || r.is_empty())
        };
        // A closing backslash makes the folder itself count as inside itself.
        match base {
            Base::Windows => under(dir, &self.windows).is_some_and(inside),
            Base::Programs => [&self.programs, &self.programs86].iter().any(|b| under(dir, b).is_some_and(inside)),
            Base::Data => under(dir, &self.data).is_some_and(inside),
            Base::Local => local(dir).is_some_and(inside),
        }
    }

    fn home(&self, (base, at, _): Place) -> String {
        let base = match base { Base::Windows => &self.windows, Base::Programs => &self.programs, Base::Data => &self.data, Base::Local => r"AppData\Local" };
        if at.is_empty() { base.into() } else { format!(r"{base}\{at}") }
    }
}

fn split(path: &str) -> (&str, &str) {
    path.split_at(path.rfind('\\').map_or(0, |i| i + 1))
}

/// Microsoft also signs other makers' drivers, under other names than these.
fn microsoft(publisher: Option<&str>) -> bool {
    matches!(publisher, Some("Microsoft Windows" | "Microsoft Windows Publisher" | "Microsoft Corporation"))
}

#[derive(Debug, PartialEq)]
pub enum What {
    Kernel,
    /// Named, placed and signed like the Windows program it is.
    Known(&'static str),
    /// The name of a Windows program, in a folder that isn't its own, which is this one.
    Elsewhere(String),
    /// In the right folder, but without a verified Microsoft publisher.
    Unsigned,
    /// It would be known if the signature holds, which is still being looked at.
    Checking,
    /// Only the file's own word for it.
    Claim,
}

pub fn what(a: &AppInfo, f: &Folders) -> What {
    if a.path == KERNEL {
        return What::Kernel;
    }
    let (dir, file) = split(&a.path);
    let file = file.to_lowercase();
    let Some((_, places, text)) = file.strip_suffix(".exe").and_then(|name| PROGRAMS.iter().find(|p| p.0 == name)) else { return What::Claim };
    if !plain(&a.path) || !places.iter().any(|&p| f.holds(dir, p)) {
        return What::Elsewhere(f.home(places[0]));
    }
    match (microsoft(a.publisher.as_deref()), a.checked) {
        (true, _) => What::Known(text),
        (false, false) => What::Checking,
        // Store packages are signed as a whole, so the program inside may carry no signature.
        (false, true) if places[0].1 == "WindowsApps" && a.publisher.is_none() => What::Claim,
        (false, true) => What::Unsigned,
    }
}

fn hidden(c: char) -> bool {
    c.is_control() || matches!(c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

/// The name as a hurried reader sees it.
fn seen(name: &str) -> String {
    name.to_lowercase().chars().filter(|&c| !c.is_whitespace() && !hidden(c)).map(|c| match c {
        '0' | 'о' | 'ο' => 'o', '1' | 'і' | 'ı' | '|' => 'l', 'а' | 'α' => 'a', 'е' => 'e', 'р' | 'ρ' => 'p', 'с' => 'c', 'х' => 'x', 'у' => 'y', 'ѕ' => 's', 'һ' => 'h', c => c,
    }).collect::<String>().replace("rn", "m").replace("vv", "w").replace('i', "l")
}

/// Whether one letter added, dropped, changed or swapped with its neighbour turns one into the other.
fn one_off(a: &str, b: &str) -> bool {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let (short, long) = if a.len() <= b.len() { (&a, &b) } else { (&b, &a) };
    let start = short.iter().zip(long).take_while(|(x, y)| x == y).count();
    match long.len() - short.len() {
        0 if start == short.len() => false,
        0 => short[start + 1..] == long[start + 1..] || (start + 1 < long.len() && short[start] == long[start + 1] && short[start + 1] == long[start] && short[start + 2..] == long[start + 2..]),
        1 => short[start..] == long[start + 1..],
        _ => false,
    }
}

/// The Windows program whose name this one could be taken for.
fn lookalike(file: &str) -> Option<&'static str> {
    let mut name = seen(file);
    if !file.to_lowercase().trim_end().ends_with(".exe") {
        return None;
    }
    while let Some(cut) = name.strip_suffix(".exe") {
        name.truncate(cut.len());
    }
    let same = PROGRAMS.iter().find(|p| seen(p.0) == name);
    // Short names are one letter away from half of everything. Of two, the longer is the closer match.
    let found = same.or_else(|| PROGRAMS.iter().filter(|p| p.0.len() >= 6 && one_off(&seen(p.0), &name)).max_by_key(|p| p.0.len()))?.0;
    (file.to_lowercase() != format!("{found}.exe")).then_some(found)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mark {
    Verified,
    Note,
    Look,
    Time,
}

/// One fact, and what it does or doesn't mean.
#[derive(Debug, PartialEq)]
pub struct Check {
    pub mark: Mark,
    pub fact: String,
    pub more: String,
}

fn check(mark: Mark, fact: impl Into<String>, more: impl Into<String>) -> Check {
    Check { mark, fact: fact.into(), more: more.into() }
}

/// The service answered but had no file to read.
pub fn missing(f: &FileFacts) -> bool {
    f.size == 0 && f.sha256.is_none()
}

/// `changed`: when OrcaWire itself saw the file change, and what it made of that.
pub fn checks(a: &AppInfo, file: Option<&FileFacts>, changed: Option<(i64, &str)>, now: i64, off: i64, f: &Folders) -> Vec<Check> {
    let mut out = vec![];
    if a.path != KERNEL {
        let gone = file.is_some_and(missing);
        out.push(match &a.publisher {
            Some(p) if gone => check(Mark::Note, format!("Was signed by {p}"), "That was when OrcaWire last read the file."),
            Some(p) => check(Mark::Verified, format!("Signed by {p}"), "Windows verified the signature, so the file is as this publisher released it."),
            None if a.checked => check(Mark::Note, "No verified publisher", "Many small programs aren't signed. Nothing proves who made this one, so consider where you got it."),
            None => check(Mark::Time, "Checking the publisher", ""),
        });
        let (fact, more) = folder(&a.path, f);
        out.push(check(Mark::Note, fact, more));
        out.extend(name(split(&a.path).1, microsoft(a.publisher.as_deref())));
    }
    if let Some((at, detail)) = changed.filter(|c| now - c.0 < 30 * DAY) {
        out.push(check(Mark::Time, format!("OrcaWire saw the file change {}", when(at, now, off)), detail));
    } else if let Some(at) = file.and_then(|f| f.modified).filter(|m| (0..7 * DAY).contains(&(now - m))) {
        out.push(check(Mark::Time, format!("The file is dated {}", when(at, now, off)), "It is new or was updated. If you didn't expect that, look at what started it."));
    }
    if a.first_seen > 0 {
        out.push(check(Mark::Time, format!("OrcaWire first saw it {}", when(a.first_seen, now, off)), ""));
    }
    out
}

fn name(file: &str, microsoft: bool) -> Option<Check> {
    if file.chars().any(hidden) {
        return Some(check(Mark::Look, "The file name has invisible characters", "It may read differently from what it really is."));
    }
    if let Some(like) = lookalike(file).filter(|_| !microsoft) {
        return Some(check(Mark::Look, format!("The name is close to {like}.exe, a Windows program"), "It isn't that program. Look at where the file is and what started it."));
    }
    let lower = file.to_lowercase();
    let inner = lower.strip_suffix(".exe").and_then(|n| n.rsplit_once('.')).map(|n| n.1)?;
    ["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif", "mp3", "mp4", "zip"].contains(&inner)
        .then(|| check(Mark::Look, format!("The name ends in .{inner}.exe"), "It is a program, not a document or picture."))
}

/// Who can normally put or change a file there.
fn folder(path: &str, f: &Folders) -> (&'static str, &'static str) {
    const ADMIN: &str = "Normally only administrators can change files there.";
    const ANY: &str = "Any program you run can put files there, without asking.";
    let (dir, _) = split(path);
    let has = |name: &str| dir.split('\\').any(|p| p.eq_ignore_ascii_case(name));
    let within = |base, at| f.holds(dir, (base, at, true));
    if path.starts_with(r"\\") {
        ("In a shared folder on the network", "Others on the network may be able to change it.")
    } else if !plain(path) {
        ("In a place without a drive letter", "Open its location to see where that is.")
    } else if within(Base::Programs, "WindowsApps") {
        ("Installed as a Store app package", "Windows guards that folder, even from administrators.")
    } else if within(Base::Programs, "") {
        ("In Program Files", ADMIN)
    } else if within(Base::Windows, "Temp") || local(dir).is_some_and(|l| under(l, "Temp").is_some()) {
        ("In a folder for temporary files", "Installers run from there for a short time. Few programs stay there.")
    } else if within(Base::Windows, "") {
        ("In the Windows folder", ADMIN)
    } else if has("Downloads") {
        ("In a Downloads folder", "Consider which site it came from.")
    } else if has("AppData") {
        ("In AppData, your own app folder", "Apps that install without administrator rights live there. Any program you run can change it.")
    } else if under(&path[3..], "Users").is_some() {
        ("In a personal folder", ANY)
    } else if within(Base::Data, "") {
        ("In ProgramData, which programs share", "Some folders in it are open to every program.")
    } else {
        ("In a folder Windows doesn't protect", "Any program you run may be able to change files there.")
    }
}

pub fn when(at: i64, now: i64, off: i64) -> String {
    let days = (now + off).div_euclid(DAY) - (at + off).div_euclid(DAY);
    match days {
        ..=0 => format!("today at {}", time::clock(at, off)),
        1 => format!("yesterday at {}", time::clock(at, off)),
        2..=300 => format!("{days} days ago, on {}", time::day(at, off)),
        301..=729 => format!("about {} months ago", days / 30),
        _ => format!("about {} years ago", days / 365),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use orcawire_proto::Rule;

    fn folders() -> Folders {
        Folders { windows: r"C:\Windows".into(), programs: r"C:\Program Files".into(), programs86: r"C:\Program Files (x86)".into(), data: r"C:\ProgramData".into() }
    }

    fn app(path: &str, publisher: Option<&str>) -> AppInfo {
        AppInfo { id: 1, path: path.into(), name: "x".into(), publisher: publisher.map(Into::into), rule: Rule::Unset, until: None, checked: true, first_seen: 0 }
    }

    fn at(path: &str) -> What {
        what(&app(path, Some("Microsoft Windows")), &folders())
    }

    #[test]
    fn windows_programs_in_their_place() {
        for p in [r"C:\Windows\System32\svchost.exe", r"c:\WINDOWS\system32\SVCHOST.EXE", r"C:\Windows\SysWOW64\svchost.exe", r"C:\Windows\explorer.exe", r"C:\Windows\System32\wbem\WmiPrvSE.exe",
            r"C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\SearchHost.exe", r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25080.5-0\MsMpEng.exe",
            r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\142.0.3595.94\msedgewebview2.exe", r"C:\Users\sample\AppData\Local\Microsoft\OneDrive\OneDrive.exe",
            r"C:\Windows\UUS\amd64\MoUsoCoreWorker.exe", r"C:\Windows\WinSxS\amd64_x\TiWorker.exe"] {
            assert!(matches!(at(p), What::Known(_)), "{p} {:?}", at(p));
        }
        assert_eq!(at("System"), What::Kernel);
    }

    #[test]
    fn borrowed_names_are_told_apart_by_folder() {
        for p in [r"C:\Windows\System32x\svchost.exe", r"C:\Windows \System32\svchost.exe", r"C:\Windows\System32 \svchost.exe", r"D:\Windows\System32\svchost.exe", r"C:\Windows\svchost.exe",
            r"C:\Windows\System32\drivers\svchost.exe", r"C:\Users\a\Windows\System32\svchost.exe", r"C:\Windows\System32\..\Temp\svchost.exe", r"C:/Windows/System32\svchost.exe",
            r"\\server\Windows\System32\svchost.exe", r"\\?\C:\Windows\System32\svchost.exe", r"C:\Windows\System32\x:svchost.exe\svchost.exe", r"C:\Windows\System32\explorer.exe", r"C:\WindowsSystem32\svchost.exe"] {
            assert!(matches!(at(p), What::Elsewhere(_)), "{p} {:?}", at(p));
        }
        assert_eq!(at(r"C:\Temp\svchost.exe"), What::Elsewhere(r"C:\Windows\System32".into()));
        // Characters whose lowercase has another length must not break the comparison.
        assert_eq!(at("C:\\Windowİ\\System32\\svchost.exe"), What::Elsewhere(r"C:\Windows\System32".into()));
        assert_eq!([at("svchost.exe "), at(""), at(r"C:\Windows\System32\"), at(r"C:\Windows\System32\svchost.exe ")], [What::Claim, What::Claim, What::Claim, What::Claim]);
    }

    #[test]
    fn the_right_folder_is_not_enough() {
        let path = r"C:\Windows\System32\svchost.exe";
        for p in [None, Some("Microsoft Windows Hardware Compatibility Publisher"), Some("Microsoft Windоws"), Some("microsoft corporation ltd")] {
            assert_eq!(what(&app(path, p), &folders()), What::Unsigned, "{p:?}");
        }
        assert_eq!(what(&AppInfo { checked: false, ..app(path, None) }, &folders()), What::Checking);
        assert_eq!(what(&app(r"C:\Program Files\WindowsApps\MicrosoftWindows.Client.WebExperience_1\Dashboard\Widgets.exe", None), &folders()), What::Claim);
    }

    #[test]
    fn names_that_can_be_misread() {
        for (n, like) in [("svch0st.exe", "svchost"), ("scvhost.exe", "svchost"), ("svhost.exe", "svchost"), ("svchosts.exe", "svchost"), ("svchost.exe.exe", "svchost"), ("svchost .exe", "svchost"),
            ("svchost.exe ", "svchost"), ("ѕvchost.exe", "svchost"), ("1sass.exe", "lsass"), ("Isass.exe", "lsass"), ("exp1orer.exe", "explorer"), ("RuntirneBroker.exe", "runtimebroker"), ("service.exe", "services")] {
            assert_eq!(lookalike(n), Some(like), "{n}");
        }
        for n in ["svchost.exe", "SearchHost.exe", "firefox.exe", "cmdr.exe", "smss.exe", "discord.exe", "svchost.dll", ".exe", ""] {
            assert_eq!(lookalike(n), None, "{n}");
        }
        assert!(PROGRAMS.windows(2).all(|p| p[0].0 < p[1].0), "sorted, so none is listed twice");
        // No Windows program may be reported as an imitation of another.
        PROGRAMS.iter().for_each(|p| assert_eq!(lookalike(&format!("{}.exe", p.0)), None, "{}", p.0));
    }

    #[test]
    fn checks_say_where_and_when() {
        let f = folders();
        let facts = |path: &str| folder(path, &f).0;
        assert_eq!(facts(r"C:\Program Files\A\a.exe"), "In Program Files");
        assert_eq!(facts(r"C:\Program FilesX\A\a.exe"), "In a folder Windows doesn't protect");
        assert_eq!(facts(r"C:\Windows\Temp\a.exe"), "In a folder for temporary files");
        assert_eq!(facts(r"C:\Users\x\AppData\Local\Temp\7z\a.exe"), "In a folder for temporary files");
        assert_eq!(facts(r"C:\Users\x\AppData\Roaming\a.exe"), "In AppData, your own app folder");
        assert_eq!(facts(r"D:\Downloads\a.exe"), "In a Downloads folder");
        assert_eq!(facts(r"C:\Users\x\Desktop\a.exe"), "In a personal folder");
        assert_eq!(facts(r"\\nas\tools\a.exe"), "In a shared folder on the network");
        assert_eq!(facts(r"\Device\HarddiskVolume9\a.exe"), "In a place without a drive letter");

        let now = 1_709_209_800;
        let a = AppInfo { first_seen: now - 3 * DAY, ..app(r"C:\Users\x\Downloads\invoice.pdf.exe", None) };
        let file = FileFacts { modified: Some(now - 60), ..Default::default() };
        let marks: Vec<_> = checks(&a, Some(&file), None, now, 0, &f).into_iter().map(|c| c.mark).collect();
        assert_eq!(marks, [Mark::Note, Mark::Note, Mark::Look, Mark::Time, Mark::Time]);
        assert_eq!(checks(&app(r"C:\A\a.exe", Some("B")), Some(&FileFacts::default()), None, now, 0, &f)[0].mark, Mark::Note, "a missing file isn't shown as verified");
        // A file date in the future or long ago says nothing about a recent change.
        for m in [now + 500, now - 30 * DAY] {
            assert_eq!(checks(&a, Some(&FileFacts { modified: Some(m), ..Default::default() }), None, now, 0, &f).len(), 4);
        }
        assert_eq!([when(now, now, 0), when(now - DAY, now, 0), when(now - 9 * DAY, now, 0), when(now - 800 * DAY, now, 0)], ["today at 12:30", "yesterday at 12:30", "9 days ago, on 20 Feb", "about 2 years ago"]);
    }

    #[test]
    fn this_pc_has_the_usual_folders() {
        assert!(std::path::Path::new(&FOLDERS.windows).join("System32").is_dir());
        assert!(!FOLDERS.data.is_empty() && !FOLDERS.programs.ends_with('\\'));
    }
}
