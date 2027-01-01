//! Watches the PC for changes: files in the personal folders of whoever is at the PC, programs elsewhere,
//! and, by reading them again every few seconds, the settings, services, startup entries, devices and
//! programs of Windows. Everything happens on the caller's thread, half a second apart.
//!
//! It only reads; `undo` is what changes something. Files are never opened, apart from the notes the Recycle Bin keeps, the definitions of
//! scheduled tasks and the hosts file.
use crate::changes::*;
use crate::engine::{Changes, Look};
use crate::etw::now_ms;
use crate::guard::user_of;
use crate::identity::{claims, file_stem, list_services, path_key, Identity, SYSTEM};
use crate::origin::host_name;
use crate::pipe::console_session;
use crate::trail::{self, Trail, What};
use orcawire_proto::{Action, Actor, Area};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::ffi::c_void;
use std::io::Read;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows::core::{w, Owned, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Devices::DeviceAndDriverInstallation::*;
use windows::Win32::Foundation::*;
use windows::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows::Win32::Security::{ImpersonateLoggedOnUser, LookupAccountSidW, RevertToSelf, PSID, SID_NAME_USE};
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::EventLog::*;
use windows::Win32::System::Ioctl::{PropertyStandardQuery, StorageDeviceProperty, IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY};
use windows::Win32::System::Registry::*;
use windows::Win32::System::RemoteDesktop::WTSQueryUserToken;
use windows::Win32::System::Services::{SERVICE_ACTIVE, SERVICE_STATE_ALL};
use windows::Win32::System::Threading::CreateEventW;
use windows::Win32::System::IO::{CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED};

/// Room for the changes in one folder between two looks.
const FOLDER_BUFFER: usize = 128 << 10;
/// Time for the name of a program to arrive, as Windows hands its events over once a second.
const WAIT_FOR_NAMES: Duration = Duration::from_secs(3);
const RETRY: Duration = Duration::from_secs(10);
/// A source that is away for this long gets a row.
const AWAY: Duration = Duration::from_secs(60);
/// Values read below one key. More is not a place people or programs put settings in.
const MAX_VALUES: usize = 4_000;
/// Bytes of values kept while one place is read. Users can fill theirs, and this runs next to the firewall.
const MAX_BYTES: usize = 8 << 20;
const MAX_NAMES: usize = 4_096;
const MAX_TASKS: usize = 2_000;
/// Scope of what belongs to the whole PC.
const PC: &str = "pc";
const REPARSE: u32 = FILE_ATTRIBUTE_REPARSE_POINT.0;

// ---- Registry ----

pub struct Key {
    key: HKEY,
    /// The roots belong to the whole process and are never closed.
    root: bool,
}

impl Drop for Key {
    fn drop(&mut self) {
        if !self.root {
            // SAFETY: opened in `open` and closed once.
            let _ = unsafe { RegCloseKey(self.key) };
        }
    }
}

impl Key {
    fn root(key: HKEY) -> Self {
        Self { key, root: true }
    }

    /// Takes over a key that is open. It is closed with this.
    pub fn owned(key: HKEY) -> Self {
        Self { key, root: false }
    }

    pub fn raw(&self) -> HKEY {
        self.key
    }

    /// `Ok(None)` when there is no such key.
    fn open(root: HKEY, path: &str) -> Result<Option<Self>, WIN32_ERROR> {
        let mut key = HKEY::default();
        // SAFETY: `key` is a live local.
        match unsafe { RegOpenKeyExW(root, &HSTRING::from(path), None, KEY_READ, &mut key) } {
            ERROR_SUCCESS => Ok(Some(Self { key, root: false })),
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_KEY_DELETED => Ok(None),
            e => Err(e),
        }
    }

    fn at(&self, path: &str) -> Result<Option<Self>, WIN32_ERROR> {
        Self::open(self.key, path)
    }

    /// Those called one of `only`, or all. `room` is how many bytes may still be kept.
    pub fn values(&self, only: &[&str], room: &mut usize) -> Result<Vec<(String, u32, Vec<u8>)>, WIN32_ERROR> {
        let (mut out, mut data) = (vec![], vec![0u8; 4_096]);
        let mut name = vec![0u16; 16_384];
        for i in 0..MAX_VALUES as u32 {
            loop {
                let (mut n, mut kind, mut size) = (name.len() as u32, 0, data.len() as u32);
                // SAFETY: both buffers carry their own length.
                let r = unsafe { RegEnumValueW(self.key, i, Some(PWSTR(name.as_mut_ptr())), &mut n, None, Some(&mut kind), Some(data.as_mut_ptr()), Some(&mut size)) };
                match r {
                    ERROR_SUCCESS => {
                        let name = String::from_utf16_lossy(&name[..n as usize]);
                        if only.is_empty() || only.contains(&name.to_lowercase().as_str()) {
                            *room = room.checked_sub(size as usize + name.len()).ok_or(ERROR_NOT_ENOUGH_MEMORY)?;
                            out.push((name, kind, data[..size as usize].to_vec()));
                        }
                    }
                    ERROR_MORE_DATA if data.len() < 1 << 20 => {
                        data.resize((size as usize).max(data.len() * 2), 0);
                        continue;
                    }
                    ERROR_MORE_DATA => {}
                    ERROR_NO_MORE_ITEMS | ERROR_KEY_DELETED => return Ok(out),
                    e => return Err(e),
                }
                break;
            }
        }
        Ok(out)
    }

    fn keys(&self) -> Result<Vec<String>, WIN32_ERROR> {
        let mut out = vec![];
        for i in 0..MAX_VALUES as u32 {
            let mut name = [0u16; 256];
            let mut n = name.len() as u32;
            // SAFETY: the buffer carries its own length.
            match unsafe { RegEnumKeyExW(self.key, i, Some(PWSTR(name.as_mut_ptr())), &mut n, None, None, None, None) } {
                ERROR_SUCCESS => out.push(String::from_utf16_lossy(&name[..n as usize])),
                ERROR_NO_MORE_ITEMS | ERROR_KEY_DELETED => break,
                e => return Err(e),
            }
        }
        Ok(out)
    }

    fn some(&self, only: &[&str], room: &mut usize) -> Result<Values, WIN32_ERROR> {
        Ok(self.values(only, room)?.into_iter().map(|(name, kind, data)| (name.to_lowercase(), (kind, data))).collect())
    }
}

type Values = HashMap<String, (u32, Vec<u8>)>;

fn text_of(v: &Values, name: &str) -> Option<String> {
    let (kind, data) = v.get(&name.to_lowercase())?;
    matches!(kind, 1 | 2).then(|| value_text("", *kind, data)).filter(|s| !s.is_empty())
}

fn number_of(v: &Values, name: &str) -> Option<u32> {
    let (kind, data) = v.get(&name.to_lowercase())?;
    (*kind == 4).then(|| data.first_chunk().map(|b| u32::from_le_bytes(*b)))?
}

/// Users whose settings are loaded, with an open key that keeps them from going away while they are read.
fn users() -> Vec<(String, Key)> {
    let root = Key::root(HKEY_USERS);
    let people = |s: &String| (s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-1-")) && !s.ends_with("_Classes");
    root.keys().unwrap_or_default().into_iter().filter(people).filter_map(|sid| root.at(&sid).ok()?.map(|k| (sid, k))).collect()
}

/// A place in the registry that decides what runs or how Windows protects itself.
struct Place {
    path: &'static str,
    /// Levels of keys below it that count too.
    depth: u8,
    /// Empty for all values.
    only: &'static [&'static str],
}

const fn place(path: &'static str, depth: u8, only: &'static [&'static str]) -> Place {
    Place { path, depth, only }
}

const FOR_PC: [Place; 25] = [
    place(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies", 3, &[]),
    place(r"SOFTWARE\Policies", 6, &[]),
    place(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", 0, &["shell", "userinit", "taskman", "vmapplet", "autoadminlogon", "defaultusername", "defaultpassword"]),
    place(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options", 1, &["debugger", "globalflag", "verifierdlls"]),
    place(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit", 1, &["monitorprocess"]),
    place(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", 0, &["appinit_dlls", "loadappinit_dlls"]),
    place(r"SYSTEM\CurrentControlSet\Control\Lsa", 0, &["authentication packages", "security packages", "notification packages", "runasppl", "limitblankpassworduse", "restrictanonymous"]),
    place(r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", 0, &["uselogoncredential"]),
    place(r"SYSTEM\CurrentControlSet\Control\Session Manager", 0, &["bootexecute", "setupexecute"]),
    place(r"SYSTEM\CurrentControlSet\Control\Terminal Server", 0, &["fdenytsconnections"]),
    place(r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", 0, &["portnumber", "userauthentication"]),
    place(r"SYSTEM\CurrentControlSet\Control\Print\Monitors", 1, &["driver"]),
    place(r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile", 0, &["enablefirewall"]),
    place(r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile", 0, &["enablefirewall"]),
    place(r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile", 0, &["enablefirewall"]),
    place(r"SOFTWARE\Microsoft\Windows Defender", 0, &["disableantispyware", "disableantivirus"]),
    place(r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection", 0, &["disablerealtimemonitoring", "disablebehaviormonitoring", "disableioavprotection"]),
    place(r"SOFTWARE\Microsoft\Windows Defender\Features", 0, &["tamperprotection"]),
    place(r"SOFTWARE\Microsoft\Windows Defender\Exclusions", 1, &[]),
    place(r"SOFTWARE\Classes\.exe", 0, &[""]),
    place(r"SOFTWARE\Classes\exefile\shell\open\command", 0, &[]),
    place(r"SOFTWARE\Classes\batfile\shell\open\command", 0, &[]),
    place(r"SOFTWARE\Classes\Microsoft.PowerShellScript.1\Shell\Open\Command", 0, &[]),
    place(ROOTS, 1, &["blob"]),
    place(r"SOFTWARE\Microsoft\Windows Script Host\Settings", 0, &[]),
];
pub const ROOTS: &str = r"SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates";

const FOR_USER: [Place; 7] = [
    place(r"Software\Microsoft\Windows\CurrentVersion\Policies", 3, &[]),
    place(r"Software\Policies", 6, &[]),
    place(r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", 0, &["shell"]),
    place(r"Software\Microsoft\Windows NT\CurrentVersion\Windows", 0, &["load", "run"]),
    place(r"Software\Classes\exefile\shell\open\command", 0, &[]),
    place(r"Software\Classes\ms-settings\shell\open\command", 0, &[]),
    place(r"Environment", 0, &["userinitmprlogonscript"]),
];

/// Everything at one place, under a scope of its own.
fn read_place(out: &mut Reading, root: &Key, name: &str, p: &Place, owner: Option<&str>, area: Area) {
    let scope = format!("{}|{}", owner.unwrap_or(PC), p.path);
    let (mut found, mut refused, mut room) = (vec![], vec![], MAX_BYTES);
    let path = format!(r"{name}\{}", p.path);
    match root.at(p.path) {
        Ok(Some(k)) => read_key(&mut found, &mut refused, &k, &path, p.depth, p, &mut room),
        Ok(None) => {}
        Err(_) => refused.push(path),
    }
    for path in refused {
        out.refuse(format!("{}|{}", owner.unwrap_or(PC), path.to_lowercase()), area, &path, &scope, owner);
    }
    for (path, value, kind, data) in found {
        let what = match value.as_str() {
            "" => "(default)",
            _ if p.path == ROOTS => "Trusted root certificate",
            v => v,
        };
        let item = Item {
            area,
            what: short(what),
            place: path.clone(),
            value: Some(shown(area, &path, &value, kind, &data)),
            mark: mark(&[&kind.to_le_bytes()[..], &data].concat()),
            scope: scope.clone(),
            owner: owner.map(Into::into),
            hint: Hint::Value(Written { name: value.clone(), kind, size: data.len() as u32 }),
        };
        out.items.insert(format!("{}|{}|{}", owner.unwrap_or(PC), path.to_lowercase(), value.to_lowercase()), item);
    }
    out.scopes.insert(scope);
}

/// A value as its row shows it.
pub fn shown(area: Area, path: &str, value: &str, kind: u32, data: &[u8]) -> String {
    match (kind, commands(area, path, value)) {
        (1 | 2, Some(',')) => short(&full_text(data).split(',').map(program_of).filter(|c| !c.is_empty()).collect::<Vec<_>>().join(", ")),
        (1 | 2, Some(_)) => program_of(&full_text(data)),
        _ => value_text(value, kind, data),
    }
}

/// Whether the value is a command, whose arguments are not kept, or several with this between them.
fn commands(area: Area, path: &str, value: &str) -> Option<char> {
    let (path, value) = (path.to_lowercase(), value.to_lowercase());
    match value.as_str() {
        "userinit" | "shell" if path.ends_with(r"\winlogon") => Some(','),
        "taskman" | "vmapplet" | "debugger" | "monitorprocess" | "userinitmprlogonscript" | "load" | "run" => Some('\0'),
        _ => (area == Area::Startup || path.ends_with(r"\command") || path.ends_with(r"\explorer\run")).then_some('\0'),
    }
}

fn full_text(data: &[u8]) -> String {
    let units: Vec<u16> = data.as_chunks::<2>().0.iter().map(|u| u16::from_le_bytes(*u)).take_while(|u| *u != 0).collect();
    String::from_utf16_lossy(&units)
}

/// What can't be read is named in `refused`, so that it costs itself and not everything around it.
fn read_key(out: &mut Vec<(String, String, u32, Vec<u8>)>, refused: &mut Vec<String>, k: &Key, path: &str, depth: u8, p: &Place, room: &mut usize) {
    let Ok(values) = k.values(p.only, room) else { return refused.push(path.into()) };
    if out.len() + values.len() > MAX_VALUES {
        return refused.push(path.into());
    }
    out.extend(values.into_iter().map(|(name, kind, data)| (path.to_string(), name, kind, data)));
    if depth == 0 {
        return;
    }
    let Ok(keys) = k.keys() else { return refused.push(path.into()) };
    for name in keys {
        let path = format!(r"{path}\{name}");
        match k.at(&name) {
            Ok(Some(below)) => read_key(out, refused, &below, &path, depth - 1, p, room),
            Ok(None) => {} // Gone since it was listed.
            Err(_) => refused.push(path),
        }
    }
}

fn machine() -> Key {
    Key::root(HKEY_LOCAL_MACHINE)
}

fn settings() -> Option<Reading> {
    let (pc, mut out) = (machine(), Reading::default());
    for p in &FOR_PC {
        read_place(&mut out, &pc, "HKLM", p, None, Area::Registry);
    }
    for (sid, k) in users() {
        for p in &FOR_USER {
            read_place(&mut out, &k, "HKCU", p, Some(&sid), Area::Registry);
        }
    }
    hosts(&mut out);
    Some(out)
}

/// The file that sends names to other addresses. It is written in place, so no folder tells about it.
fn hosts(out: &mut Reading) {
    let path = windows_folder().join(r"System32\drivers\etc\hosts");
    let text = match std::fs::File::open(&path).map(|f| f.take(1 << 20)) {
        Ok(mut f) => {
            let mut b = vec![];
            if f.read_to_end(&mut b).is_err() {
                return;
            }
            String::from_utf8_lossy(&b).into_owned()
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(_) => return,
    };
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
    let value = if lines.is_empty() { "No entries".into() } else { short(&lines.join("; ")) };
    out.scopes.insert("hosts".into());
    out.items.insert("hosts".into(), Item {
        area: Area::Files,
        what: "hosts".into(),
        place: path.to_string_lossy().into_owned(),
        value: Some(value),
        mark: mark(lines.join("\n").as_bytes()),
        scope: "hosts".into(),
        owner: None,
        hint: Hint::File,
    });
}

fn windows_folder() -> PathBuf {
    std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from)
}

// ---- Startup ----

const RUN: [Place; 4] = [
    place(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", 0, &[]),
    place(r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", 0, &[]),
    place(r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", 0, &[]),
    place(r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", 0, &[]),
];

fn startup(user: Option<&User>) -> Option<Reading> {
    let (pc, mut out) = (machine(), Reading::default());
    for p in &RUN {
        read_place(&mut out, &pc, "HKLM", p, None, Area::Startup);
    }
    for (sid, k) in users() {
        for p in &RUN[..2] {
            read_place(&mut out, &k, "HKCU", p, Some(&sid), Area::Startup);
        }
    }
    startup_folder(&mut out, &common_startup(), None);
    if let Some(u) = user {
        // As the user: a link put in its place must not show what the user may not see.
        as_user(u, || startup_folder(&mut out, &u.home.join(r"AppData\Roaming").join(STARTUP), Some(&u.sid)));
    }
    Some(out)
}

const STARTUP: &str = r"Microsoft\Windows\Start Menu\Programs\Startup";

/// The startup folder of everyone who uses the PC.
pub fn common_startup() -> PathBuf {
    std::env::var_os("ProgramData").map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from).join(STARTUP)
}

fn startup_folder(out: &mut Reading, path: &Path, owner: Option<&str>) {
    let scope = format!("{}|folder", owner.unwrap_or(PC));
    let files = match std::fs::read_dir(path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            out.scopes.insert(scope);
            return;
        }
        Err(_) => return,
    };
    let mut items = vec![];
    for f in files.take(MAX_VALUES) {
        let Ok(f) = f else { return };
        let Ok(m) = f.metadata() else { continue };
        let (name, place) = (f.file_name().to_string_lossy().into_owned(), f.path().to_string_lossy().into_owned());
        if name.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }
        items.push((place.to_lowercase(), Item {
            area: Area::Startup,
            what: short(&name),
            place,
            value: None,
            mark: mark(&[m.file_size().to_le_bytes(), m.last_write_time().to_le_bytes()].concat()),
            scope: scope.clone(),
            owner: owner.map(Into::into),
            hint: Hint::File,
        }));
    }
    out.items.extend(items);
    out.scopes.insert(scope);
}

/// What a file of a task said, by path, and when the file was written.
type TaskCache = HashMap<PathBuf, (u64, Option<String>)>;

fn tasks(cache: &mut TaskCache) -> Option<Reading> {
    let root = windows_folder().join(r"System32\Tasks");
    let name_of = |p: &Path| p.strip_prefix(&root).unwrap_or(p).to_string_lossy().into_owned();
    let (mut folders, mut files, mut refused) = (vec![root.clone()], vec![], vec![]);
    while let Some(d) = folders.pop() {
        let all = match std::fs::read_dir(&d) {
            Ok(all) => all,
            Err(_) if d == root => return None,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                refused.push(name_of(&d));
                continue;
            }
        };
        for f in all {
            let f = f.ok()?;
            let Ok(m) = f.metadata() else { continue }; // It comes with the list, so the file is gone.
            match (m.is_dir(), m.file_attributes() & REPARSE) {
                (true, 0) => folders.push(f.path()),
                (false, 0) if files.len() < MAX_TASKS => files.push((f.path(), m.last_write_time())),
                _ => {}
            }
        }
    }
    let (mut next, mut out) = (TaskCache::new(), Reading { scopes: [PC.to_string()].into(), ..Default::default() });
    for (path, written) in files {
        let command = match cache.remove(&path) {
            Some((at, c)) if at == written => c,
            _ => {
                let mut b = vec![];
                match std::fs::File::open(&path).and_then(|f| f.take(1 << 20).read_to_end(&mut b)) {
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(_) => {
                        refused.push(name_of(&path));
                        continue;
                    }
                }
                let text = if b.starts_with(&[0xff, 0xfe]) { full_text(&b[2..]) } else { String::from_utf8_lossy(&b).into_owned() };
                // The arguments count as a change, although they are not kept.
                task_command(&text).map(|c| format!("{c}\n{:x}", mark(text.split("<Actions").nth(1).unwrap_or_default().as_bytes())))
            }
        };
        let name = name_of(&path);
        let value = command.as_ref().and_then(|c| c.split('\n').next()).map(Into::into);
        out.items.insert(name.to_lowercase(), Item {
            area: Area::Startup,
            what: short(name.rsplit('\\').next().unwrap_or(&name)),
            place: format!(r"Task Scheduler\{name}"),
            value,
            mark: mark(command.as_deref().unwrap_or_default().as_bytes()),
            scope: PC.into(),
            owner: None,
            hint: Hint::None,
        });
        next.insert(path, (written, command));
    }
    for name in refused {
        out.refuse(name.to_lowercase(), Area::Startup, &format!(r"Task Scheduler\{name}"), PC, None);
    }
    *cache = next;
    Some(out)
}

// ---- Services ----

pub const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";

fn services() -> Option<Reading> {
    let titles: HashMap<String, String> = list_services(SERVICE_STATE_ALL).ok()?.into_iter().map(|(_, (name, title))| (name.to_lowercase(), title)).collect();
    let all = machine().at(SERVICES).ok()??;
    let mut out = Reading { scopes: [PC.to_string()].into(), ..Default::default() };
    for name in all.keys().ok()? {
        let mut room = MAX_BYTES;
        let read = all.at(&name).and_then(|k| k.map(|k| k.some(&["type", "start", "imagepath", "objectname"], &mut room).map(|v| (k, v))).transpose());
        let Ok(read) = read else {
            out.refuse(name.to_lowercase(), Area::Services, &format!(r"HKLM\{SERVICES}\{name}"), PC, None);
            continue;
        };
        let Some((k, v)) = read else { continue };
        // Without a type it only holds settings. 0x80 is the copy of a service that each user gets at sign-in.
        let Some(kind) = number_of(&v, "Type").filter(|t| t & 0x80 == 0) else { continue };
        let driver = kind & 0xb != 0;
        let raw = v.get("imagepath").map(|(_, d)| full_text(d)).unwrap_or_default();
        let start = match number_of(&v, "Start") {
            Some(0 | 1) => "starts with Windows",
            Some(2) => "starts automatically",
            Some(3) => "starts when needed",
            Some(4) => "turned off",
            _ => "start unknown",
        };
        let account = text_of(&v, "ObjectName").filter(|_| !driver);
        let dll = k.at("Parameters").ok().flatten().and_then(|p| p.some(&["servicedll"], &mut room).ok()).and_then(|p| text_of(&p, "ServiceDll"));
        let program = dll.clone().unwrap_or_else(|| program_of(&raw));
        let parts = [driver.then(|| "Driver".to_string()), Some(program).filter(|p| !p.is_empty()), Some(start.into()), account.clone().map(|a| format!("runs as {a}"))];
        out.items.insert(name.to_lowercase(), Item {
            area: Area::Services,
            what: short(titles.get(&name.to_lowercase()).unwrap_or(&name)),
            place: format!(r"HKLM\{SERVICES}\{name}"),
            value: Some(parts.into_iter().flatten().collect::<Vec<_>>().join(", ")),
            mark: mark(format!("{raw}\n{start}\n{account:?}\n{dll:?}\n{kind}").as_bytes()),
            scope: PC.into(),
            owner: None,
            hint: Hint::None,
        });
    }
    Some(out)
}

/// Those that run now, out of `known`: the copies for each user come and go with every sign-in.
fn running(known: &Reading) -> Option<Reading> {
    let mut out = Reading { scopes: [PC.to_string()].into(), ..Default::default() };
    for (_, (name, title)) in list_services(SERVICE_ACTIVE).ok()? {
        let key = name.to_lowercase();
        if let Some(i) = known.items.get(&key) {
            out.items.insert(key, Item { what: short(&title), value: None, mark: 0, ..i.clone() });
        }
    }
    Some(out)
}

// ---- Programs ----

fn programs() -> Option<Reading> {
    const UNINSTALL: &str = r"Microsoft\Windows\CurrentVersion\Uninstall";
    let (pc, mut out) = (machine(), Reading::default());
    for path in [format!(r"SOFTWARE\{UNINSTALL}"), format!(r"SOFTWARE\WOW6432Node\{UNINSTALL}")] {
        read_programs(&mut out, &pc, "HKLM", &path, None);
    }
    for (sid, k) in users() {
        read_programs(&mut out, &k, "HKCU", &format!(r"Software\{UNINSTALL}"), Some(&sid));
    }
    Some(out)
}

fn read_programs(out: &mut Reading, root: &Key, name: &str, path: &str, owner: Option<&str>) {
    let scope = format!("{}|{path}", owner.unwrap_or(PC));
    const WANTED: [&str; 5] = ["displayname", "displayversion", "publisher", "systemcomponent", "parentkeyname"];
    let refuse = |out: &mut Reading, key: &str| {
        let place = format!(r"{name}\{path}{key}");
        out.refuse(format!("{}|{}", owner.unwrap_or(PC), place.to_lowercase()), Area::Programs, &place, &scope, owner);
    };
    let all = root.at(path).and_then(|k| k.map(|k| k.keys().map(|names| (k, names))).transpose());
    let (all, keys) = match all {
        Ok(Some((k, names))) => (Some(k), names),
        Ok(None) => (None, vec![]),
        Err(_) => {
            refuse(out, "");
            (None, vec![])
        }
    };
    for (all, key) in all.iter().flat_map(|a| keys.iter().map(move |k| (a, k))) {
        let v = match all.at(key).and_then(|k| k.map(|k| k.some(&WANTED, &mut (1 << 20))).transpose()) {
            Ok(Some(v)) => v,
            Ok(None) => continue,
            Err(_) => {
                refuse(out, &format!(r"\{key}"));
                continue;
            }
        };
        // Parts of Windows, parts of other programs, and updates are not listed in Settings either.
        if number_of(&v, "SystemComponent") == Some(1) || text_of(&v, "ParentKeyName").is_some() {
            continue;
        }
        let Some(title) = text_of(&v, "DisplayName") else { continue };
        let about = [text_of(&v, "DisplayVersion").map(|n| format!("Version {n}")), text_of(&v, "Publisher")].into_iter().flatten().collect::<Vec<_>>().join(", ");
        let value = if v.contains_key("displayversion") { "DisplayVersion" } else { "DisplayName" };
        let hint = v.get(&value.to_lowercase()).map_or(Hint::None, |(kind, d)| Hint::Value(Written { name: value.into(), kind: *kind, size: d.len() as u32 }));
        let place = format!(r"{name}\{path}\{key}");
        out.items.insert(format!("{}|{}", owner.unwrap_or(PC), place.to_lowercase()), Item {
            area: Area::Programs,
            mark: mark(format!("{title}\n{about}").as_bytes()),
            what: title,
            place,
            value: Some(about).filter(|a| !a.is_empty()),
            scope: scope.clone(),
            owner: owner.map(Into::into),
            hint,
        });
    }
    out.scopes.insert(scope);
}

// ---- Devices ----

fn devices() -> Option<Reading> {
    let mut out = Reading { scopes: [PC.to_string()].into(), ..Default::default() };
    for bus in ["USB", "USBSTOR", "SCSI", "SD"] {
        let (filter, mut n) = (HSTRING::from(bus), 0);
        let flags = CM_GETIDLIST_FILTER_ENUMERATOR | CM_GETIDLIST_FILTER_PRESENT;
        // SAFETY: the list goes into a buffer of the size Windows asked for, which carries its own length.
        let ids = unsafe {
            if CM_Get_Device_ID_List_SizeW(&mut n, &filter, flags) != CR_SUCCESS {
                continue; // No device was ever on this bus.
            }
            // One may be plugged in between the two calls.
            let mut b = vec![0u16; n as usize + 1_024];
            if CM_Get_Device_ID_ListW(&filter, &mut b, flags) != CR_SUCCESS {
                return None;
            }
            b
        };
        for id in ids.split(|u| *u == 0).filter(|s| !s.is_empty()) {
            let id = String::from_utf16_lossy(id);
            let mut node = 0;
            // SAFETY: `node` is a live local.
            if unsafe { CM_Locate_DevNodeW(&mut node, &HSTRING::from(id.as_str()), CM_LOCATE_DEVNODE_NORMAL) } != CR_SUCCESS {
                continue;
            }
            let about = |p| device_text(node, p);
            if !is_device(&id, &about(CM_DRP_SERVICE).unwrap_or_default()) {
                continue;
            }
            let what = about(CM_DRP_FRIENDLYNAME).or_else(|| about(CM_DRP_DEVICEDESC)).unwrap_or_else(|| "A device without a name".into());
            out.items.insert(id.to_lowercase(), Item { area: Area::Usb, what, place: id, value: about(CM_DRP_MFG).filter(|m| !m.starts_with('(')), mark: 0, scope: PC.into(), owner: None, hint: Hint::None });
        }
    }
    Some(out)
}

fn device_text(node: u32, property: u32) -> Option<String> {
    let mut b = [0u16; 512];
    let mut n = size_of_val(&b) as u32;
    // SAFETY: the buffer is as large as Windows is told.
    let r = unsafe { CM_Get_DevNode_Registry_PropertyW(node, property, None, Some(b.as_mut_ptr().cast()), &mut n, 0) };
    (r == CR_SUCCESS).then(|| short(&String::from_utf16_lossy(b.split(|u| *u == 0).next().unwrap_or_default()))).filter(|s| !s.is_empty())
}

/// Drives that can be unplugged, such as `E:`. An external disk calls itself fixed, so its bus is asked for.
fn removable_drives() -> Vec<String> {
    // SAFETY: takes no pointers.
    let all = unsafe { GetLogicalDrives() };
    (0..26u8).filter(|i| all >> i & 1 == 1).map(|i| format!("{}:", (b'A' + i) as char)).filter(|d| {
        // SAFETY: the text lives through the call.
        match unsafe { GetDriveTypeW(&HSTRING::from(format!(r"{d}\"))) } {
            2 => true,
            3 => on_usb(d).unwrap_or(false),
            _ => false,
        }
    }).collect()
}

fn on_usb(drive: &str) -> Option<bool> {
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let query = STORAGE_PROPERTY_QUERY { PropertyId: StorageDeviceProperty, QueryType: PropertyStandardQuery, ..Default::default() };
    let (mut b, mut n) = ([0u64; 128], 0);
    // SAFETY: opened without any access, which is enough to ask. Both buffers are as large as Windows is told,
    // and the answer is aligned for the descriptor it starts with.
    unsafe {
        let h = Owned::new(CreateFileW(&HSTRING::from(format!(r"\\.\{drive}")), 0, share, None, OPEN_EXISTING, FILE_FLAGS_AND_ATTRIBUTES(0), None).ok()?);
        let query = Some((&raw const query).cast::<c_void>());
        DeviceIoControl(*h, IOCTL_STORAGE_QUERY_PROPERTY, query, size_of::<STORAGE_PROPERTY_QUERY>() as u32, Some(b.as_mut_ptr().cast()), size_of_val(&b) as u32, Some(&mut n), None).ok()?;
        (n as usize >= size_of::<STORAGE_DEVICE_DESCRIPTOR>()).then(|| (*b.as_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR>()).BusType == BusTypeUsb)
    }
}

// ---- The user at the PC, and their folders ----

pub struct User {
    pub sid: String,
    home: PathBuf,
    pub token: Owned<HANDLE>,
}

pub fn user() -> Option<User> {
    // SAFETY: the token is closed once, by `Owned`.
    let token = unsafe {
        let mut t = Owned::new(HANDLE::default());
        WTSQueryUserToken(console_session(), &mut *t).ok()?;
        t
    };
    let sid = user_of(*token).ok()?;
    let home = profiles().into_iter().find(|(s, _)| *s == sid)?.1;
    Some(User { sid, home: home.into(), token })
}

/// The SID of the user at the PC.
pub fn viewer() -> Option<String> {
    // SAFETY: as in `user`.
    unsafe {
        let mut t = Owned::new(HANDLE::default());
        WTSQueryUserToken(console_session(), &mut *t).ok()?;
        user_of(*t).ok()
    }
}

/// Runs `f` with the rights of the user, who may have put a link where their folder was.
pub fn as_user<T>(u: &User, f: impl FnOnce() -> T) -> Option<T> {
    struct Back;
    impl Drop for Back {
        fn drop(&mut self) {
            // SAFETY: takes nothing. Going on with the wrong rights is the one thing that must not happen.
            if unsafe { RevertToSelf() }.is_err() {
                std::process::abort();
            }
        }
    }
    // SAFETY: the token is open.
    unsafe { ImpersonateLoggedOnUser(*u.token) }.ok()?;
    let _back = Back;
    Some(f())
}

/// The SID and folder of everyone who has signed in to this PC.
fn profiles() -> Vec<(String, String)> {
    let Ok(Some(all)) = Key::open(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList") else { return vec![] };
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let home = |sid: &str| Some(text_of(&all.at(sid).ok()??.some(&["profileimagepath"], &mut (1 << 16)).ok()?, "ProfileImagePath")?.replace("%SystemDrive%", &drive));
    all.keys().unwrap_or_default().into_iter().filter(|s| s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-1-")).filter_map(|sid| Some((sid.clone(), home(&sid)?))).collect()
}

/// Desktop, Documents and so on, wherever the user keeps them. Folders on a server are left out.
fn personal_folders(sid: &str, home: &str) -> Vec<String> {
    const NAMES: [(&str, &str); 6] = [
        ("Desktop", "Desktop"),
        ("Personal", "Documents"),
        ("{374DE290-123F-4565-9164-39C4925E467B}", "Downloads"),
        ("My Pictures", "Pictures"),
        ("My Video", "Videos"),
        ("My Music", "Music"),
    ];
    let key = format!(r"{}\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders", sid);
    let values = Key::open(HKEY_USERS, &key).ok().flatten().and_then(|k| k.some(&[], &mut (1 << 20)).ok()).unwrap_or_default();
    without_nested(NAMES.iter().map(|(name, usual)| match text_of(&values, name) {
        Some(p) => replace_start(&p, "%USERPROFILE%", home),
        None => format!(r"{home}\{usual}"),
    }).collect())
}

fn replace_start(p: &str, name: &str, with: &str) -> String {
    match p.get(..name.len()) {
        Some(start) if start.eq_ignore_ascii_case(name) => format!("{with}{}", &p[name.len()..]),
        _ => p.into(),
    }
}

/// Folders on a local drive, without those inside another one. A whole drive is not a personal folder.
fn without_nested(all: Vec<String>) -> Vec<String> {
    let local = |p: &String| p.as_bytes().get(1..3) == Some(br":\") && p.len() > 3 && !p.contains('%');
    let all: Vec<String> = all.iter().map(|p| p.trim_end_matches('\\').to_string()).filter(local).collect();
    let mut out: Vec<String> = vec![];
    for (i, p) in all.iter().enumerate() {
        let inside = |q: &String| path_key(p).starts_with(&format!(r"{}\", path_key(q)));
        if !all.iter().any(inside) && !all[..i].iter().any(|q| path_key(q) == path_key(p)) {
            out.push(p.clone());
        }
    }
    out
}

/// One folder and everything below it. Windows writes into `buf` at any time until the request is cancelled.
struct Folder {
    path: String,
    dir: Owned<HANDLE>,
    done: Box<OVERLAPPED>,
    _event: Owned<HANDLE>,
    buf: Vec<u32>,
    waiting: bool,
}

enum Told {
    Changes(Vec<(u32, String)>),
    /// More happened than the buffer holds.
    TooMuch,
}

impl Folder {
    fn open(u: &User, path: &str) -> Option<Self> {
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED;
        // SAFETY: both handles are closed once, by `Owned`.
        let (dir, event) = unsafe {
            let dir = as_user(u, || {
                // A letter may stand for a server, which could be slow or away.
                let local = GetDriveTypeW(&HSTRING::from(format!(r"{}\", path.get(..2)?))) == 3;
                local.then(|| CreateFileW(&HSTRING::from(path), FILE_LIST_DIRECTORY.0, share, None, OPEN_EXISTING, flags, None).ok())?
            })??;
            (Owned::new(dir), Owned::new(CreateEventW(None, true, false, PCWSTR::null()).ok()?))
        };
        let done = Box::new(OVERLAPPED { hEvent: *event, ..Default::default() });
        let mut f = Self { path: path.into(), dir, done, _event: event, buf: vec![0; FOLDER_BUFFER / 4], waiting: false };
        f.ask().then_some(f)
    }

    fn ask(&mut self) -> bool {
        let what = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE;
        // SAFETY: `buf` and `done` stay where they are until the request is over, which Drop waits for.
        self.waiting = unsafe { ReadDirectoryChangesW(*self.dir, self.buf.as_mut_ptr().cast(), (self.buf.len() * 4) as u32, true, what, None, Some(&mut *self.done), None) }.is_ok();
        self.waiting
    }

    /// `Err` when the folder is gone or its drive was taken out.
    fn read(&mut self) -> Result<Vec<Told>, ()> {
        let mut out = vec![];
        for _ in 0..16 {
            let mut n = 0;
            // SAFETY: the request was made with this `done`.
            match unsafe { GetOverlappedResult(*self.dir, &*self.done, &mut n, false) } {
                Ok(()) => {}
                Err(e) if e.code() == ERROR_IO_INCOMPLETE.to_hresult() => return Ok(out),
                Err(e) if e.code() == ERROR_NOTIFY_ENUM_DIR.to_hresult() => n = 0,
                Err(_) => {
                    self.waiting = false;
                    return Err(());
                }
            }
            self.waiting = false;
            // SAFETY: Windows has written `n` bytes and is done with the buffer.
            let bytes = unsafe { std::slice::from_raw_parts(self.buf.as_ptr().cast::<u8>(), (n as usize).min(self.buf.len() * 4)) };
            out.push(if n == 0 { Told::TooMuch } else { Told::Changes(notifications(bytes)) });
            if !self.ask() {
                return Err(());
            }
        }
        Ok(out)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        if self.waiting {
            let mut n = 0;
            // SAFETY: waits until Windows no longer writes to the buffer.
            unsafe {
                let _ = CancelIoEx(*self.dir, Some(&*self.done));
                let _ = GetOverlappedResult(*self.dir, &*self.done, &mut n, true);
            }
        }
    }
}

// ---- Sign-ins ----

struct SecurityLog {
    from: EVT_HANDLE,
    _signal: Owned<HANDLE>,
}

impl SecurityLog {
    fn open() -> Option<Self> {
        let query = w!("<QueryList><Query Id='0' Path='Security'>\
            <Select>*[System[(EventID=4625 or EventID=4720 or EventID=4722 or EventID=4723 or EventID=4724 or EventID=4725 or EventID=4726 or EventID=4732 or EventID=4733 or EventID=1102)]]</Select>\
            <Select>*[System[(EventID=4624)] and EventData[Data[@Name='LogonType']=2 or Data[@Name='LogonType']=7 or Data[@Name='LogonType']=10 or Data[@Name='LogonType']=11 or Data[@Name='LogonType']=12 or Data[@Name='LogonType']=13]]</Select>\
            </Query></QueryList>");
        // SAFETY: the event outlives the subscription, which Drop closes first.
        unsafe {
            let signal = Owned::new(CreateEventW(None, true, true, PCWSTR::null()).ok()?);
            let from = EvtSubscribe(None, Some(*signal), PCWSTR::null(), query, None, None, None, EvtSubscribeToFutureEvents.0).ok()?;
            Some(Self { from, _signal: signal })
        }
    }

    /// False when the log is gone, as after Windows started it again.
    fn read(&self) -> (Vec<String>, bool) {
        let mut out = vec![];
        loop {
            let (mut events, mut n) = ([0isize; 16], 0);
            // SAFETY: Windows fills in `n` handles, each closed once below.
            unsafe {
                if let Err(e) = EvtNext(self.from, &mut events, 0, 0, &mut n) {
                    // The last of these also only says that nothing new is there.
                    let nothing = [ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, ERROR_INVALID_OPERATION];
                    return (out, nothing.iter().any(|n| e.code() == n.to_hresult()));
                }
                for e in &events[..n as usize] {
                    out.extend(xml(EVT_HANDLE(*e)));
                    let _ = EvtClose(EVT_HANDLE(*e));
                }
            }
            if n == 0 || out.len() > 1_000 {
                return (out, true);
            }
        }
    }
}

impl Drop for SecurityLog {
    fn drop(&mut self) {
        // SAFETY: opened in `open` and closed once.
        let _ = unsafe { EvtClose(self.from) };
    }
}

/// # Safety
/// `e` is an open event.
unsafe fn xml(e: EVT_HANDLE) -> Option<String> {
    let (mut b, mut used, mut count) = (vec![0u16; 8_192], 0, 0);
    for _ in 0..2 {
        match EvtRender(None, e, EvtRenderEventXml.0, (b.len() * 2) as u32, Some(b.as_mut_ptr().cast()), &mut used, &mut count) {
            Ok(()) => return Some(String::from_utf16_lossy(b.split(|u| *u == 0).next().unwrap_or_default())),
            Err(_) if used as usize > b.len() * 2 && used < 1 << 20 => b.resize(used as usize / 2 + 1, 0),
            Err(_) => return None,
        }
    }
    None
}

fn account_name(sid: &str) -> Option<String> {
    let (mut name, mut domain) = ([0u16; 257], [0u16; 257]);
    let (mut n, mut d, mut kind) = (name.len() as u32, domain.len() as u32, SID_NAME_USE::default());
    // SAFETY: the buffers are as large as Windows is told, and the SID is freed once.
    unsafe {
        let mut p = PSID::default();
        ConvertStringSidToSidW(&HSTRING::from(sid), &mut p).ok()?;
        let r = LookupAccountSidW(PCWSTR::null(), p, Some(PWSTR(name.as_mut_ptr())), &mut n, Some(PWSTR(domain.as_mut_ptr())), &mut d, &mut kind);
        LocalFree(Some(HLOCAL(p.0)));
        r.ok()?;
    }
    Some(String::from_utf16_lossy(name.get(..n as usize)?))
}

// ---- Programs behind changes ----

/// Names of processes, also of those that ended since.
struct Names {
    ids: Arc<Identity>,
    /// Since when a process id has belonged to the program at a path.
    started: HashMap<u32, (i64, String)>,
    by_path: HashMap<String, String>,
}

impl Names {
    fn actor(&mut self, pid: u32, at_ms: i64) -> Actor {
        let path = match self.ids.process(pid, at_ms) {
            Some(p) => p.path.clone(),
            None => match self.started.get(&pid).filter(|s| s.0 <= at_ms) {
                Some(s) => s.1.clone(),
                None => return Actor::Ended,
            },
        };
        if path == SYSTEM {
            return Actor::Program { name: "Windows kernel".into(), path };
        }
        if file_stem(&path).eq_ignore_ascii_case("svchost") {
            let name = host_name(&self.ids.services(pid)).map_or_else(|| "A Windows service".to_string(), short);
            return Actor::Program { name, path };
        }
        if self.by_path.len() >= MAX_NAMES {
            self.by_path.clear();
        }
        let name = self.by_path.entry(path.clone()).or_insert_with(|| {
            // A server that does not answer would hold up everything else.
            let said = if path.starts_with(r"\\") { None } else { claims(&path) };
            short(&said.and_then(|c| c.description.or(c.product)).unwrap_or_else(|| file_stem(&path)))
        });
        Actor::Program { name: name.clone(), path }
    }

    fn start(&mut self, pid: u32, at_ms: i64, nt: &str) {
        if self.started.len() >= MAX_NAMES {
            let oldest = self.started.values().map(|s| s.0).min().unwrap_or(0);
            self.started.retain(|_, s| s.0 > oldest.max(at_ms - 600_000));
        }
        self.started.insert(pid, (at_ms, self.ids.from_nt(nt)));
    }
}

// ---- All of it ----

/// Something read again and again, and compared with the last time.
struct Source {
    name: &'static str,
    every: Duration,
    next: Instant,
    known: Reading,
    /// Scopes seen since watching began. What differs in others happened before.
    met: BTreeSet<String>,
    /// Devices and running services always differ after a restart, which says nothing.
    lasting: bool,
}

/// Something of Windows that may be away for a while, such as at the start.
struct Away {
    since: Option<Instant>,
    told: bool,
    retry: Instant,
}

impl Away {
    fn new(now: Instant) -> Self {
        Self { since: None, told: false, retry: now }
    }

    fn try_now(&mut self, now: Instant) -> bool {
        let due = now >= self.retry;
        if due {
            self.retry = now + RETRY;
        }
        due
    }

    /// True once each time, when it has been away for long enough to say so.
    fn worth_telling(&mut self, here: bool, now: Instant) -> bool {
        if here {
            (self.since, self.told) = (None, false);
            return false;
        }
        let long = now.duration_since(*self.since.get_or_insert(now)) >= AWAY;
        long && !std::mem::replace(&mut self.told, true)
    }
}

struct Running {
    names: Names,
    traces: Traces,
    trail: Option<Trail>,
    trail_away: Away,
    log: Option<SecurityLog>,
    log_away: Away,
    sources: Vec<Source>,
    tasks: TaskCache,
    user: Option<User>,
    folders: Vec<Folder>,
    drives: Vec<String>,
    /// The letters in use, one bit each. Asking costs nothing, so a new drive is followed at once.
    letters: u32,
    homes: Vec<(String, String)>,
    /// When the user, the drives and the folders are looked up again.
    around: Instant,
    settler: Settler,
    /// Found, and waiting for the name of the program.
    waiting: VecDeque<(Instant, Seen, Hint)>,
    /// How things are, held back as long as the changes that led there: what is saved is not found again.
    unsaved: VecDeque<(Instant, &'static str, Vec<u8>)>,
    signed: HashMap<(Action, String), i64>,
}

// SAFETY: the handles in it are not tied to a thread, and the buffers they write to are on the heap.
unsafe impl Send for Running {}

pub struct Pc {
    ids: Arc<Identity>,
    on: Option<Box<Running>>,
}

impl Pc {
    pub fn new(ids: Arc<Identity>) -> Self {
        Self { ids, on: None }
    }
}

impl Changes for Pc {
    fn start(&mut self, mut known: HashMap<String, Vec<u8>>) {
        let now = Instant::now();
        let mut source = |name, secs, lasting| {
            let known = known.remove(name).and_then(|b| postcard::from_bytes(&b).ok()).unwrap_or_default();
            Source { name, every: Duration::from_secs(secs), next: now, known, met: BTreeSet::new(), lasting }
        };
        let sources = vec![
            source("services", 10, true),
            source("running", 5, false),
            source("registry", 2, true),
            source("startup", 3, true),
            source("tasks", 20, true),
            source("programs", 5, true),
            source("devices", 3, false),
        ];
        self.on = Some(Box::new(Running {
            names: Names { ids: self.ids.clone(), started: HashMap::new(), by_path: HashMap::new() },
            traces: Traces::default(),
            trail: None,
            trail_away: Away::new(now),
            log: None,
            log_away: Away::new(now),
            sources,
            tasks: HashMap::new(),
            user: None,
            folders: vec![],
            drives: vec![],
            letters: 0,
            homes: vec![],
            around: now,
            settler: Settler::default(),
            waiting: VecDeque::new(),
            unsaved: VecDeque::new(),
            signed: HashMap::new(),
        }));
    }

    fn stop(&mut self) {
        self.on = None;
    }

    fn look(&mut self) -> Look {
        self.on.as_mut().map(|r| r.look()).unwrap_or_default()
    }
}

/// When a file was put in the Recycle Bin and its path there, by the path it had.
type Bin = HashMap<String, (i64, String)>;

/// The text of a row for a part that is not shown.
const UNSEEN: &str = "Something changed in it that is not shown here";

impl Running {
    fn look(&mut self) -> Look {
        let (now, at) = (Instant::now(), now_ms());
        let mut out = Look::default();
        // SAFETY: takes no pointers.
        let letters = unsafe { GetLogicalDrives() };
        if now >= self.around || letters != self.letters {
            self.letters = letters;
            self.around = now + Duration::from_secs(3);
            self.look_around();
        }
        self.follow_programs(now, at, &mut out);
        self.read_folders(at, &mut out);
        self.read_sources(now, at);
        self.read_log(now, at, &mut out);
        let files = self.settler.settled(at);
        let bin = if files.iter().any(|p| p.event == FileEvent::Removed) { self.bin() } else { HashMap::new() };
        for p in files {
            out.seen.extend(self.file(p, &bin));
        }
        if std::mem::take(&mut self.settler.missed) > 0 {
            out.seen.push(Seen::new(at, Area::Files, Action::Missed, "More files changed at once than OrcaWire can follow", ""));
        }
        while self.waiting.front().is_some_and(|w| now >= w.0) {
            let Some((_, mut s, hint)) = self.waiting.pop_front() else { break };
            s.actor = match &hint {
                _ if s.action == Action::Missed => Actor::NotReported,
                Hint::None => Actor::NotReported,
                // Nothing was listening yet.
                _ if s.earlier => Actor::Unknown,
                Hint::Value(w) => self.traces.value(s.at_ms, &s.place, w, s.action == Action::Removed),
                Hint::File => self.traces.file(s.at_ms, &[s.place.to_lowercase()]),
            };
            out.seen.push(s);
        }
        while self.unsaved.front().is_some_and(|u| now >= u.0) {
            out.known.extend(self.unsaved.pop_front().map(|(_, name, b)| (name, b)));
        }
        self.traces.forget(at);
        out
    }

    /// Who is at the PC, which folders are theirs, and which drives can be unplugged.
    fn look_around(&mut self) {
        let user = user();
        let same = match (&user, &self.user) {
            (Some(a), Some(b)) => a.sid == b.sid,
            (None, None) => true,
            _ => false,
        };
        self.homes = profiles();
        // Folders moved elsewhere are as private as those left at home.
        let loaded: BTreeSet<String> = users().into_iter().map(|u| u.0).collect();
        let moved = self.homes.iter().filter(|h| loaded.contains(&h.0)).flat_map(|(sid, home)| personal_folders(sid, home).into_iter().map(|f| (sid.clone(), f)));
        let moved: Vec<_> = moved.collect();
        self.homes.extend(moved);
        if !same {
            self.folders.clear();
        }
        self.drives = removable_drives();
        if let Some(u) = &user {
            // A folder that is held open would keep its drive from being removed safely. Those are followed like the drive.
            let fixed = |p: &String| !self.drives.iter().any(|d| path_key(p).starts_with(&path_key(d)));
            let want: Vec<String> = personal_folders(&u.sid, &u.home.to_string_lossy()).into_iter().filter(fixed).collect();
            self.folders.retain(|f| want.contains(&f.path));
            for p in want {
                if !self.folders.iter().any(|f| f.path == p) {
                    self.folders.extend(Folder::open(u, &p));
                }
            }
        }
        self.user = user;
        if let Some(t) = &self.trail {
            let places = self.folders.iter().map(|f| f.path.as_str()).chain(self.drives.iter().map(String::as_str));
            t.follow(places.filter_map(crate::identity::dos_to_nt).map(|p| format!(r"{}\", p.to_lowercase().trim_end_matches('\\'))).collect());
        }
    }

    fn follow_programs(&mut self, now: Instant, at: i64, out: &mut Look) {
        if !self.trail.as_ref().is_some_and(Trail::is_running) && self.trail_away.try_now(now) {
            // The old session has to be gone before one with the same name can start.
            self.trail = None;
            self.trail = Trail::start().ok();
            self.around = now;
        }
        if self.trail_away.worth_telling(self.trail.as_ref().is_some_and(Trail::is_running), now) {
            out.seen.push(Seen::new(at, Area::Files, Action::Missed, "Windows doesn't tell OrcaWire which program does what at the moment. Until it does, files on USB drives and new programs are missing too", ""));
        }
        let Some(t) = &mut self.trail else { return };
        let (events, lost) = t.drain();
        if lost > 0 {
            self.traces.lose(at);
            out.seen.push(Seen::new(at, Area::Files, Action::Missed, "Windows reported more at once than OrcaWire can take in. Programs may be missing from some rows", ""));
        }
        // First, as what a program does can come in before its start.
        for e in &events {
            if let What::Started(nt) = &e.what {
                self.names.start(e.pid, e.at_ms, nt);
            }
        }
        for trail::Event { at_ms, pid, what } in events {
            let (nt, file) = match &what {
                What::Made(p) => (p, Some(FileEvent::Added)),
                What::Deleted(p) => (p, Some(FileEvent::Removed)),
                What::Moved(p) => (p, Some(FileEvent::Moved)),
                What::Started(_) => continue,
                What::Set { key, name, kind, size } => {
                    let key = Some(key.to_lowercase()).filter(|k| !k.is_empty());
                    let deed = Deed::Set { key, name: name.to_lowercase(), kind: *kind, size: *size };
                    self.traces.add(Touch { at_ms, deed, actor: self.names.actor(pid, at_ms) });
                    continue;
                }
                What::Unset { key, name } => {
                    let key = Some(key.to_lowercase()).filter(|k| !k.is_empty());
                    self.traces.add(Touch { at_ms, deed: Deed::Unset { key, name: name.to_lowercase() }, actor: self.names.actor(pid, at_ms) });
                    continue;
                }
            };
            let Some(path) = self.names.ids.on_drive(nt).map(long_path) else { continue };
            let lower = path.to_lowercase();
            let deed = match &what {
                What::Made(_) => Deed::Made(lower.clone()),
                What::Deleted(_) => Deed::Deleted(lower.clone()),
                _ => Deed::Moved(lower.clone()),
            };
            self.traces.add(Touch { at_ms, deed, actor: self.names.actor(pid, at_ms) });
            // Personal folders tell for themselves, and more.
            let personal = self.folders.iter().any(|f| lower.starts_with(&format!(r"{}\", f.path.to_lowercase())));
            let drive = self.drives.iter().find(|d| lower.starts_with(&d.to_lowercase()));
            if let Some(event) = file.filter(|_| !personal && !is_workshop(&path) && !lower.contains(r"\start menu\programs\startup\")) {
                let owner = match drive {
                    // A drive that can be unplugged belongs to whoever is at the PC. Nobody has an empty SID.
                    Some(_) => Some(self.user.as_ref().map_or("", |u| &u.sid)),
                    None => self.homes.iter().find(|h| lower.starts_with(&format!(r"{}\", h.1.to_lowercase()))).map(|h| h.0.as_str()),
                };
                if drive.is_some() || is_program(&path) {
                    let root = path.get(..2).unwrap_or_default().to_string();
                    self.settler.add(at_ms, &path, event, &root, owner);
                }
            }
        }
    }

    fn read_folders(&mut self, at: i64, out: &mut Look) {
        let Some(sid) = self.user.as_ref().map(|u| u.sid.clone()) else { return };
        let settler = &mut self.settler;
        self.folders.retain_mut(|f| {
            let Ok(told) = f.read() else { return false };
            for t in told {
                let Told::Changes(all) = t else {
                    let s = Seen::new(at, Area::Files, Action::Missed, "More files changed at once than Windows can report", &f.path);
                    out.seen.push(Seen { owner: Some(sid.clone()), ..s });
                    continue;
                };
                let mut from = None;
                for (action, name) in all {
                    let path = format!(r"{}\{name}", f.path);
                    let event = match action {
                        1 => FileEvent::Added,
                        2 => FileEvent::Removed,
                        3 => FileEvent::Changed,
                        4 => {
                            from = Some(path);
                            continue;
                        }
                        5 => from.take().map_or(FileEvent::Added, FileEvent::Renamed),
                        _ => continue,
                    };
                    settler.add(at, &path, event, &f.path, Some(&sid));
                }
            }
            true
        });
    }

    /// A file that has settled, if it really is as it was reported.
    fn file(&mut self, p: Pending, bin: &Bin) -> Option<Seen> {
        let there = std::fs::symlink_metadata(&p.path).ok();
        // Copied and pulled out: what was reported is then all there is to go by.
        let unplugged = there.is_none() && p.path.get(..2).is_some_and(|d| !Path::new(&format!(r"{d}\")).exists());
        let (action, before) = match p.event {
            FileEvent::Added if there.is_some() || unplugged => (Action::Added, None),
            // A folder changes with every file in it.
            FileEvent::Changed if there.as_ref().is_some_and(|m| m.is_file()) => (Action::Changed, None),
            // Windows names only where it is now.
            FileEvent::Moved if there.is_some() || unplugged => (Action::Renamed, None),
            FileEvent::Renamed(from) if there.is_some() || unplugged => (Action::Renamed, Some(from)),
            FileEvent::Removed | FileEvent::Moved if there.is_none() => (Action::Removed, None),
            _ => return None,
        };
        let name = p.path.rsplit('\\').next().unwrap_or_default();
        let mut s = Seen { before, owner: p.owner, root: p.root, ..Seen::new(p.at_ms, Area::Files, action, name, &p.path) };
        s.actor = self.traces.file(p.at_ms, &p.names);
        if let (Action::Removed, Some(sid)) = (action, &s.owner) {
            let mine = format!(r"\$recycle.bin\{}\$r", sid.to_lowercase());
            if let Some((_, b)) = bin.get(&path_key(&p.path)).filter(|(at, b)| (at - p.at_ms).abs() < 6_000 && b.contains(&mine)) {
                s.action = Action::Recycled;
                s.actor = self.traces.file(p.at_ms, &[b.to_string()]);
            }
        }
        Some(s)
    }

    /// What was put in the Recycle Bin lately, each note read once however many files were deleted.
    fn bin(&self) -> Bin {
        self.traces.recycled().filter_map(|(at, b)| Some((path_key(&note_of(b)?), (at, b.to_string())))).collect()
    }

    fn read_sources(&mut self, now: Instant, at: i64) {
        for i in 0..self.sources.len() {
            if now < self.sources[i].next {
                continue;
            }
            self.sources[i].next = now + self.sources[i].every;
            let name = self.sources[i].name;
            let read = match name {
                "services" => services(),
                "running" => running(&self.sources[0].known),
                "registry" => settings(),
                "startup" => startup(self.user.as_ref()),
                "tasks" => tasks(&mut self.tasks),
                "programs" => programs(),
                _ => devices(),
            };
            let Some(read) = read else { continue };
            let s = &mut self.sources[i];
            let scopes = read.scopes.clone();
            let (changes, save) = compare(&mut s.known, read);
            if save && s.lasting {
                self.unsaved.extend(postcard::to_stdvec(&s.known).ok().map(|b| (now + WAIT_FOR_NAMES, name, b)));
            }
            for (action, item, before) in changes {
                let action = match (name, action) {
                    ("running", Action::Added) => Action::Started,
                    ("running", Action::Removed) => Action::Stopped,
                    (_, a) => a,
                };
                let after = if action == Action::Removed { None } else { item.value };
                let hidden = action == Action::Changed && before == after;
                let seen = Seen {
                    before: before.filter(|_| !hidden),
                    after: if hidden { Some(UNSEEN.into()) } else { after },
                    earlier: !s.met.contains(&item.scope),
                    owner: item.owner,
                    ..Seen::new(at, item.area, action, &item.what, &item.place)
                };
                self.waiting.push_back((now + WAIT_FOR_NAMES, seen, item.hint));
            }
            s.met.extend(scopes);
        }
    }

    fn read_log(&mut self, now: Instant, at: i64, out: &mut Look) {
        if self.log.is_none() && self.log_away.try_now(now) {
            self.log = SecurityLog::open();
        }
        if self.log_away.worth_telling(self.log.is_some(), now) {
            out.seen.push(Seen::new(at, Area::Accounts, Action::Missed, "Windows doesn't let OrcaWire read the security log at the moment. Until it does, sign-ins are missing", ""));
        }
        let Some(log) = &self.log else { return };
        let (events, well) = log.read();
        if !well {
            self.log = None;
        }
        for x in events {
            let Some(mut s) = sign_in(&x, at) else { continue };
            // An administrator signs in twice each time: once with and once without the rights.
            if matches!(s.action, Action::SignedIn | Action::Unlocked) {
                let before = self.signed.insert((s.action, s.what.clone()), at);
                if before.is_some_and(|b| (at - b).abs() < 5_000) {
                    continue;
                }
            }
            if s.what.starts_with("S-1-") {
                s.what = account_name(&s.what).unwrap_or(s.what);
            }
            out.seen.push(s);
        }
        if self.signed.len() > 1_000 {
            self.signed.clear();
        }
    }
}

/// With full names instead of short ones such as `BENJAM~1`, which would hide whose folder it is.
fn long_path(path: String) -> String {
    let Some((folder, name)) = path.rsplit_once('\\').filter(|(f, _)| f.contains('~')) else { return path };
    let mut b = vec![0u16; 32_768];
    // SAFETY: the buffer carries its own length.
    let n = unsafe { GetLongPathNameW(&HSTRING::from(folder), Some(&mut b)) } as usize;
    if n == 0 || n >= b.len() { path } else { format!(r"{}\{name}", String::from_utf16_lossy(&b[..n])) }
}

/// Where a file in the Recycle Bin came from. Windows writes that next to it, as `$I` and the same name.
fn note_of(recycled: &str) -> Option<String> {
    let (folder, name) = recycled.rsplit_once('\\')?;
    let note = format!(r"{folder}\$i{}", name.strip_prefix("$r")?);
    let mut b = vec![];
    // The link itself, if it is one: users own this folder.
    let f = std::fs::OpenOptions::new().read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0).open(note).ok()?;
    if f.metadata().ok()?.file_attributes() & REPARSE != 0 {
        return None;
    }
    f.take(4_096).read_to_end(&mut b).ok()?;
    recycled_from(&b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::TempDir;

    struct TestKey(String);
    impl TestKey {
        fn new(tag: &str) -> Self {
            Self(format!(r"Software\OrcaWireTest-{}-{tag}", std::process::id()))
        }
        fn set(&self, sub: &str, name: &str, kind: REG_VALUE_TYPE, data: &[u8]) {
            unsafe {
                let mut k = Owned::new(HKEY::default());
                RegCreateKeyW(HKEY_CURRENT_USER, &HSTRING::from(format!(r"{}\{sub}", self.0)), &mut *k).ok().unwrap();
                RegSetValueExW(*k, &HSTRING::from(name), None, kind, Some(data)).ok().unwrap();
            }
        }
    }
    impl Drop for TestKey {
        fn drop(&mut self) {
            let _ = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, &HSTRING::from(self.0.as_str())) };
        }
    }
    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn a_place_in_the_registry_is_read_and_its_changes_found() {
        let t = TestKey::new("place");
        t.set("", "Agent", REG_SZ, &wide(r#""C:\a b\agent.exe" --key=1"#));
        t.set(r"Deep\Er", "On", REG_DWORD, &[1, 0, 0, 0]);
        t.set(r"Deep\Er\Too", "Far", REG_DWORD, &[1, 0, 0, 0]);
        t.set("", "Big", REG_BINARY, &vec![1; 10_000]);
        let root = Key::root(HKEY_CURRENT_USER);
        let path: &'static str = t.0.clone().leak();
        let read = |area| {
            let mut out = Reading::default();
            read_place(&mut out, &root, "HKCU", &place(path, 2, &[]), Some("S-1"), area);
            out
        };
        let mut known = read(Area::Registry);
        let whats: Vec<_> = known.items.values().map(|i| (i.what.as_str(), i.place.strip_prefix(&format!(r"HKCU\{path}")).unwrap())).collect();
        assert_eq!(whats, [("On", r"\Deep\Er"), ("Agent", ""), ("Big", "")], "{known:?}");
        assert!(known.items.values().all(|i| i.owner.as_deref() == Some("S-1")));
        t.set(r"Deep\Er", "On", REG_DWORD, &[0, 0, 0, 0]);
        let (out, _) = compare(&mut known, read(Area::Registry));
        assert_eq!((out.len(), out[0].0, out[0].1.value.as_deref(), out[0].2.as_deref()), (1, Action::Changed, Some("0"), Some("1")));
        assert_eq!(out[0].1.hint, Hint::Value(Written { name: "On".into(), kind: 4, size: 4 }));
        let run = read(Area::Startup);
        assert_eq!(run.items.values().find(|i| i.what == "Agent").unwrap().value.as_deref(), Some(r"C:\a b\agent.exe (with arguments)"), "no arguments are kept");
        // A key that isn't there has no values, which is known. That is not the same as one that can't be read.
        let mut out = Reading::default();
        read_place(&mut out, &root, "HKCU", &place(r"Software\OrcaWireTest-none", 0, &[]), None, Area::Registry);
        assert_eq!((out.scopes.len(), out.items.len()), (1, 0));
    }

    #[test]
    fn commands_lose_their_arguments_and_lists_keep_every_program() {
        let t = TestKey::new("commands");
        t.set(r"Winlogon", "Userinit", REG_SZ, &wide(r"C:\w\userinit.exe,C:\evil.exe --key=1,"));
        t.set(r"shell\command", "", REG_SZ, &wide(r#""C:\a.exe" --key=1"#));
        t.set(r"Explorer\Run", "1", REG_SZ, &wide(r"psexec -p secret c:\a.exe"));
        t.set("Other", "Text", REG_SZ, &wide("a b"));
        let (root, path): (_, &'static str) = (Key::root(HKEY_CURRENT_USER), t.0.clone().leak());
        let mut out = Reading::default();
        read_place(&mut out, &root, "HKCU", &place(path, 3, &[]), None, Area::Registry);
        let mut all: Vec<_> = out.items.values().filter_map(|i| i.value.as_deref()).collect();
        all.sort();
        assert_eq!(all, [r"C:\a.exe (with arguments)", r"C:\w\userinit.exe, C:\evil.exe (with arguments)", "a b", "psexec (with arguments)"]);
    }

    #[test]
    fn a_key_filled_with_data_is_refused_instead_of_kept() {
        let t = TestKey::new("full");
        t.set("Full", "x", REG_BINARY, &vec![1; 3_000]);
        t.set("Small", "y", REG_BINARY, &[1]);
        let k = Key::open(HKEY_CURRENT_USER, &t.0).unwrap().unwrap();
        let (mut found, mut refused) = (vec![], vec![]);
        read_key(&mut found, &mut refused, &k, "k", 1, &place("", 1, &[]), &mut 2_000);
        assert_eq!((found.len(), refused), (1, vec![r"k\Full".to_string()]));
    }

    #[test]
    fn something_away_is_said_once_and_after_a_while() {
        let start = Instant::now();
        let mut a = Away::new(start);
        assert!(a.try_now(start) && !a.try_now(start) && a.try_now(start + RETRY));
        assert!(!a.worth_telling(false, start) && a.worth_telling(false, start + AWAY) && !a.worth_telling(false, start + AWAY * 2));
        assert!(!a.worth_telling(true, start + AWAY * 2) && !a.worth_telling(false, start + AWAY * 3) && a.worth_telling(false, start + AWAY * 4));
    }

    #[test]
    fn programs_are_listed_like_in_settings() {
        let t = TestKey::new("programs");
        t.set("a", "DisplayName", REG_SZ, &wide("Tool"));
        t.set("a", "DisplayVersion", REG_SZ, &wide("1.2"));
        t.set("a", "Publisher", REG_SZ, &wide("Acme"));
        t.set("b", "DisplayName", REG_SZ, &wide("Hidden part"));
        t.set("b", "SystemComponent", REG_DWORD, &[1, 0, 0, 0]);
        t.set("c", "Publisher", REG_SZ, &wide("Nameless"));
        let root = Key::root(HKEY_CURRENT_USER);
        let mut out = Reading::default();
        read_programs(&mut out, &root, "HKCU", &t.0, None);
        let all: Vec<_> = out.items.values().map(|i| (i.what.as_str(), i.value.as_deref())).collect();
        assert_eq!(all, [("Tool", Some("Version 1.2, Acme"))]);
    }

    #[test]
    fn a_startup_folder_is_read_and_a_missing_one_is_empty() {
        let dir = TempDir::new("startup");
        std::fs::write(dir.0.join("Agent.lnk"), "x").unwrap();
        std::fs::write(dir.0.join("desktop.ini"), "x").unwrap();
        let mut out = Reading::default();
        startup_folder(&mut out, &dir.0, None);
        assert_eq!(out.items.values().map(|i| i.what.as_str()).collect::<Vec<_>>(), ["Agent.lnk"]);
        startup_folder(&mut out, &dir.0.join("none"), Some("S-1"));
        assert_eq!((out.items.len(), out.scopes.len()), (1, 2));
    }

    #[test]
    fn personal_folders_are_local_and_named_once() {
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let all = v(&[r"C:\Users\a\Desktop", r"D:\Docs\", r"\\nas\music", r"d:\docs\Pictures", r"c:\users\A\desktop", r"E:\", r"%X%\y"]);
        assert_eq!(without_nested(all), v(&[r"C:\Users\a\Desktop", r"D:\Docs"]));
        assert_eq!(replace_start(r"%userprofile%\Desktop", "%USERPROFILE%", r"C:\Users\a"), r"C:\Users\a\Desktop");
        assert_eq!(replace_start("é", "%USERPROFILE%", "x"), "é");
    }

    #[test]
    fn a_note_in_the_recycle_bin_is_found_next_to_the_file() {
        let dir = TempDir::new("bin");
        let was = r"C:\d\a.txt";
        let note = [2i64.to_le_bytes().to_vec(), vec![0; 16], (was.len() as u32 + 1).to_le_bytes().to_vec(), wide(was)].concat();
        std::fs::write(dir.0.join("$IABC.txt"), note).unwrap();
        let path = |n: &str| dir.0.join(n).to_string_lossy().to_lowercase();
        assert_eq!(note_of(&path("$RABC.txt")).as_deref(), Some(was));
        assert_eq!(note_of(&path("$RXYZ.txt")), None);
    }

    /// Reads the real PC. Run it on Windows as an administrator, with `--ignored --nocapture`.
    #[test]
    #[ignore]
    fn this_pc() {
        let mut pc = Pc::new(Arc::new(Identity::new()));
        pc.start(HashMap::new());
        println!("first look: {:?}", { let t = Instant::now(); pc.look(); t.elapsed() });
        for s in &pc.on.as_ref().unwrap().sources {
            println!("{}: {} items, {} scopes", s.name, s.known.items.len(), s.known.scopes.len());
        }
        let r = pc.on.as_ref().unwrap();
        println!("folders {:?}, drives {:?}, events {}, log {}", r.folders.iter().map(|f| &f.path).collect::<Vec<_>>(), r.drives, r.trail.is_some(), r.log.is_some());
        let until = Instant::now() + Duration::from_secs(60);
        while Instant::now() < until {
            std::thread::sleep(Duration::from_millis(500));
            for s in pc.look().seen {
                println!("{s:?}");
            }
        }
    }
}
