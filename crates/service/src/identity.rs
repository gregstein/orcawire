//! Who a process is: its file, the services inside it, its display name and its verified signer.
//!
//! These calls read files and ask Windows, so keep them off the ETW and WFP callback threads.
use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::File;
use std::mem::{size_of, zeroed};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use windows::core::{w, GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_MORE_DATA, FILETIME, HANDLE, HWND, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
use windows::Win32::Security::Cryptography::Catalog::*;
use windows::Win32::Security::Cryptography::{CertGetNameStringW, BCRYPT_SHA256_ALGORITHM, CERT_NAME_SIMPLE_DISPLAY_TYPE};
use windows::Win32::Security::WinTrust::*;
use windows::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, GetLogicalDrives, QueryDosDeviceW, VerQueryValueW, FILE_SHARE_DELETE,
    FILE_SHARE_READ,
};
use windows::Win32::System::Services::*;
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, WaitForSingleObject, PROCESS_NAME_NATIVE,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
};

/// The path given to traffic of the Windows kernel, which has no file.
pub const SYSTEM: &str = "System";

/// Exited processes are kept for one to two of these, because their last events arrive late.
const PRUNE_EVERY: Duration = Duration::from_secs(15);
/// Shortest time between two reads of the services or the drives.
const RETRY_AFTER: Duration = Duration::from_secs(2);
const MAX_CACHED: usize = 4096;
const MAX_CLAIM: usize = 200;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    /// DOS path where one exists. Compare with [`path_key`].
    pub path: String,
    /// Unix milliseconds. 0 for the kernel.
    pub created_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileInfo {
    pub name: String,
    pub publisher: Option<String>,
    pub size: u64,
    pub modified_ms: i64,
}

#[derive(Default)]
pub struct Identity {
    processes: Mutex<Processes>,
    services: Mutex<Services>,
    drives: Mutex<Drives>,
    paths: Mutex<HashMap<String, String>>,
    files: Mutex<HashMap<String, FileInfo>>,
}

#[derive(Default)]
struct Processes {
    known: HashMap<u32, Known>,
    pruned: Option<Instant>,
}

struct Known {
    process: Arc<Process>,
    /// Windows does not reuse a PID while a handle to its process is open, so an entry cannot
    /// come to mean another process.
    handle: OwnedHandle,
    exited: bool,
}

/// Short name and display name.
pub type Service = (String, String);

#[derive(Default)]
struct Services {
    by_pid: HashMap<u32, Vec<Service>>,
    read: Option<Instant>,
}

#[derive(Default)]
struct Drives {
    /// NT device name and the drive it is mounted as, such as `\Device\HarddiskVolume3`, `C:`.
    list: Vec<(String, String)>,
    read: Option<Instant>,
}

/// Paths from ETW keep their case and WFP lowercases them. Both give the same key.
pub fn path_key(path: &str) -> String {
    path.to_lowercase()
}

impl Identity {
    pub fn new() -> Identity {
        Identity::default()
    }

    /// The process that had `pid` at `seen_ms`. `None` if it is gone or the PID now belongs to a
    /// process created later.
    pub fn process(&self, pid: u32, seen_ms: i64) -> Option<Arc<Process>> {
        if pid == 0 || pid == 4 {
            return Some(Arc::new(Process { pid, path: SYSTEM.into(), created_ms: 0 }));
        }
        let known = {
            let mut all = lock(&self.processes);
            all.prune();
            all.known.get(&pid).map(|k| k.process.clone())
        };
        let process = match known {
            Some(p) => p,
            None => {
                let (handle, nt, created_ms) = open_process(pid)?;
                let process = Arc::new(Process { pid, path: self.from_nt(&nt), created_ms });
                let entry = Known { process: process.clone(), handle, exited: false };
                lock(&self.processes).known.insert(pid, entry);
                process
            }
        };
        (process.created_ms <= seen_ms).then_some(process)
    }

    /// The services running in a process, sorted. Empty for ordinary processes.
    pub fn services(&self, pid: u32) -> Vec<Service> {
        let mut s = lock(&self.services);
        if s.read.is_none_or(|t| t.elapsed() >= RETRY_AFTER) {
            if let Ok(by_pid) = running_services() {
                s.by_pid = by_pid;
            }
            s.read = Some(Instant::now());
        }
        s.by_pid.get(&pid).cloned().unwrap_or_default()
    }

    /// DOS path in its on-disk case. Paths on a volume without a drive letter stay as they are.
    pub fn from_nt(&self, nt: &str) -> String {
        if nt.eq_ignore_ascii_case(SYSTEM) {
            return SYSTEM.into();
        }
        if let Some(hit) = lock(&self.paths).get(nt) {
            return hit.clone();
        }
        // Not cached: the volume may get a letter later.
        let Some(dos) = self.on_drive(nt) else { return nt.into() };
        // A server that does not answer would hold up everything that waits for this name.
        let path = if dos.starts_with(r"\\") { dos } else { on_disk_case(&dos).unwrap_or(dos) };
        insert_bounded(&mut lock(&self.paths), nt.into(), path.clone());
        path
    }

    /// The path with its drive letter, without touching the file. `None` on a volume that has none.
    pub fn on_drive(&self, nt: &str) -> Option<String> {
        let mut drives = lock(&self.drives);
        let mut dos = nt_to_dos(nt, &drives.list);
        if dos.is_none() && drives.read.is_none_or(|t| t.elapsed() >= RETRY_AFTER) {
            *drives = Drives { list: read_drives(), read: Some(Instant::now()) };
            dos = nt_to_dos(nt, &drives.list);
        }
        dos
    }

    /// Name and signer. Hashes the whole file the first time, which can take seconds for a large one.
    pub fn file(&self, path: &str) -> Option<FileInfo> {
        if path == SYSTEM {
            return Some(FileInfo { name: "Windows kernel".into(), publisher: None, size: 0, modified_ms: 0 });
        }
        // No write sharing: the file cannot change between reading its size and checking its signature.
        let share = (FILE_SHARE_READ | FILE_SHARE_DELETE).0;
        let file = File::options().read(true).share_mode(share).open(path).ok()?;
        let meta = file.metadata().ok()?;
        let (size, modified_ms) = (meta.len(), meta.modified().map_or(0, unix_ms));
        let key = path_key(path);
        if let Some(hit) = lock(&self.files).get(&key) {
            if (hit.size, hit.modified_ms) == (size, modified_ms) {
                return Some(hit.clone());
            }
        }
        let info = FileInfo { name: display_name(path), publisher: signer(path, &file), size, modified_ms };
        insert_bounded(&mut lock(&self.files), key, info.clone());
        Some(info)
    }
}

impl Processes {
    fn prune(&mut self) {
        if self.pruned.is_some_and(|t| t.elapsed() < PRUNE_EVERY) {
            return;
        }
        self.pruned = Some(Instant::now());
        self.known.retain(|_, k| {
            let was_exited = k.exited;
            // SAFETY: the handle is open and has SYNCHRONIZE access. The wait does not block.
            k.exited = unsafe { WaitForSingleObject(HANDLE(k.handle.as_raw_handle()), 0) } == WAIT_OBJECT_0;
            !was_exited
        });
    }
}

fn insert_bounded<V>(map: &mut HashMap<String, V>, key: String, value: V) {
    if map.len() >= MAX_CACHED {
        map.clear();
    }
    map.insert(key, value);
}

fn open_process(pid: u32) -> Option<(OwnedHandle, String, i64)> {
    let mut path = vec![0u16; 32768];
    let mut len = path.len() as u32;
    let [mut created, mut exited, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: the new handle has one owner, and every out pointer is a live local of the stated size.
    unsafe {
        let raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE, false, pid).ok()?;
        let handle = OwnedHandle::from_raw_handle(raw.0);
        QueryFullProcessImageNameW(raw, PROCESS_NAME_NATIVE, PWSTR(path.as_mut_ptr()), &mut len).ok()?;
        GetProcessTimes(raw, &mut created, &mut exited, &mut kernel, &mut user).ok()?;
        Some((handle, String::from_utf16_lossy(path.get(..len as usize)?), filetime_ms(created)))
    }
}

fn filetime_ms(t: FILETIME) -> i64 {
    ticks_ms((t.dwHighDateTime as i64) << 32 | t.dwLowDateTime as i64)
}

/// Windows counts 100 ns steps from 1601.
pub fn ticks_ms(ticks: i64) -> i64 {
    ticks / 10_000 - 11_644_473_600_000
}

fn unix_ms(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

/// Matches whole path components, so `HarddiskVolume1` does not claim `HarddiskVolume10`.
fn nt_to_dos(nt: &str, drives: &[(String, String)]) -> Option<String> {
    let under = |device: &str| {
        let (head, rest) = (nt.get(..device.len())?, nt.get(device.len()..)?);
        (!device.is_empty() && head.eq_ignore_ascii_case(device) && rest.starts_with('\\')).then_some(rest)
    };
    let on_drive = drives.iter().find_map(|(device, drive)| Some(format!("{drive}{}", under(device)?)));
    on_drive.or_else(|| Some(format!(r"\{}", under(r"\Device\Mup")?)))
}

/// `\Device\...` form of a path on a mounted drive. Works for files that no longer exist.
pub fn dos_to_nt(dos: &str) -> Option<String> {
    join_nt(dos, &read_drives())
}

fn join_nt(dos: &str, drives: &[(String, String)]) -> Option<String> {
    if let Some(share) = dos.strip_prefix(r"\\") {
        return (!share.starts_with(['?', '.'])).then(|| format!(r"\Device\Mup\{share}"));
    }
    let (drive, rest) = (dos.get(..2)?, dos.get(2..)?);
    let (device, _) = drives.iter().find(|(_, d)| d.eq_ignore_ascii_case(drive))?;
    rest.starts_with('\\').then(|| format!("{device}{rest}"))
}

fn read_drives() -> Vec<(String, String)> {
    // SAFETY: takes no pointers.
    let mask = unsafe { GetLogicalDrives() };
    let letters = (0..26u8).filter(|i| mask & (1 << i) != 0).map(|i| format!("{}:", (b'A' + i) as char));
    letters
        .filter_map(|drive| {
            let mut target = [0u16; 1024];
            // SAFETY: the name is NUL-terminated and the buffer carries its own length.
            let n = unsafe { QueryDosDeviceW(PCWSTR(wide(&drive).as_ptr()), Some(&mut target)) };
            let device = until_nul(&target[..n as usize]);
            // `subst` drives point at another drive (`\??\`) and never appear in NT paths.
            device.starts_with(r"\Device\").then_some((device, drive))
        })
        .collect()
}

/// Only the case may differ. A link must not turn one app into another.
fn on_disk_case(path: &str) -> Option<String> {
    let real = Path::new(path).canonicalize().ok()?.into_os_string().into_string().ok()?;
    let real = match real.strip_prefix(r"\\?\UNC\") {
        Some(share) => format!(r"\\{share}"),
        None => real.strip_prefix(r"\\?\").unwrap_or(&real).to_owned(),
    };
    (path_key(&real) == path_key(path)).then_some(real)
}

struct ServiceManager(SC_HANDLE);

impl Drop for ServiceManager {
    fn drop(&mut self) {
        // SAFETY: opened in `running_services` and closed once.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

fn running_services() -> windows::core::Result<HashMap<u32, Vec<Service>>> {
    let mut found: HashMap<u32, Vec<Service>> = HashMap::new();
    for (pid, service) in list_services(SERVICE_ACTIVE)? {
        found.entry(pid).or_default().push(service);
    }
    found.values_mut().for_each(|names| names.sort());
    Ok(found)
}

/// With the process each runs in, 0 when it does not run.
pub fn list_services(state: ENUM_SERVICE_STATE) -> windows::core::Result<Vec<(u32, Service)>> {
    // SAFETY: opens the local manager with the right to list services and nothing else.
    let manager = ServiceManager(unsafe { OpenSCManagerW(None, None, SC_MANAGER_ENUMERATE_SERVICE) }?);
    let mut found = vec![];
    let mut buffer = vec![0u64; 32 << 10]; // 256 KiB, the most the call accepts, aligned for its records
    let mut resume = 0;
    loop {
        let (mut needed, mut count) = (0, 0);
        // SAFETY: the byte view covers `buffer` exactly.
        let bytes = unsafe { std::slice::from_raw_parts_mut(buffer.as_mut_ptr().cast::<u8>(), buffer.len() * 8) };
        // SAFETY: all out pointers are live locals.
        let r = unsafe {
            let (info, kind) = (SC_ENUM_PROCESS_INFO, SERVICE_WIN32);
            EnumServicesStatusExW(manager.0, info, kind, state, Some(bytes), &mut needed, &mut count, Some(&mut resume), None)
        };
        let more = matches!(&r, Err(e) if e.code() == ERROR_MORE_DATA.to_hresult());
        if !more {
            r?;
        }
        // SAFETY: Windows wrote `count` records, whose names point into the same buffer.
        let rows = unsafe {
            std::slice::from_raw_parts(buffer.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(), count as usize)
        };
        for row in rows {
            // SAFETY: as above, and names are NUL-terminated.
            if let (Ok(name), Ok(title)) = unsafe { (row.lpServiceName.to_string(), row.lpDisplayName.to_string()) } {
                found.push((row.ServiceStatusProcess.dwProcessId, (name, title)));
            }
        }
        if !more || count == 0 {
            break;
        }
    }
    Ok(found)
}

fn display_name(path: &str) -> String {
    claims(path).and_then(|c| c.description.or(c.product)).unwrap_or_else(|| file_stem(path))
}

pub fn file_stem(path: &str) -> String {
    Path::new(path).file_stem().map_or(path.into(), |s| printable(&s.to_string_lossy()))
}

/// What the file says about itself. Anyone can write anything here, so it proves nothing.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Claims {
    pub description: Option<String>,
    pub company: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
}

pub fn claims(path: &str) -> Option<Claims> {
    let path = wide(path);
    let path = PCWSTR(path.as_ptr());
    // SAFETY: `path` is NUL-terminated and `block` has the size Windows asked for. u32 alignment
    // is what VerQueryValueW needs.
    let block = unsafe {
        let size = GetFileVersionInfoSizeW(path, None);
        if size == 0 {
            return None;
        }
        let mut block = vec![0u32; (size as usize).div_ceil(4)];
        GetFileVersionInfoW(path, None, size, block.as_mut_ptr().cast()).ok()?;
        block
    };
    let query = |key: &str, unit: usize| -> Option<&[u8]> {
        let (mut at, mut len) = (std::ptr::null_mut(), 0u32);
        // SAFETY: `block` is a version resource. The result is used only if it lies inside it.
        let ok = unsafe { VerQueryValueW(block.as_ptr().cast(), PCWSTR(wide(key).as_ptr()), &mut at, &mut len) };
        let start = (at as usize).checked_sub(block.as_ptr() as usize)?;
        // SAFETY: a byte view of the whole block.
        let all = unsafe { std::slice::from_raw_parts(block.as_ptr().cast::<u8>(), block.len() * 4) };
        ok.as_bool().then(|| all.get(start..start.checked_add(len as usize * unit)?)).flatten()
    };
    let translations = query(r"\VarFileInfo\Translation", 1).unwrap_or_default();
    let listed = translations.as_chunks::<4>().0.iter();
    let listed = listed.map(|t| (u16::from_le_bytes([t[0], t[1]]), u16::from_le_bytes([t[2], t[3]])));
    // Many files list no language, or one they have no text for. These are the usual ones.
    let languages: Vec<_> = listed.chain([(0x0409, 0x04B0), (0x0409, 0x04E4), (0, 0x04B0)]).collect();
    let field = |field: &str| {
        languages.iter().find_map(|(language, codepage)| {
            let text = query(&format!(r"\StringFileInfo\{language:04x}{codepage:04x}\{field}"), 2)?;
            let units: Vec<u16> = text.as_chunks::<2>().0.iter().map(|u| u16::from_le_bytes(*u)).collect();
            Some(printable(&until_nul(&units))).filter(|t| !t.is_empty())
        })
    };
    Some(Claims {
        description: field("FileDescription"),
        company: field("CompanyName"),
        product: field("ProductName"),
        version: field("FileVersion").or_else(|| field("ProductVersion")),
    })
}

/// One short line. Characters that reorder or hide text could make a name read as another one.
fn printable(text: &str) -> String {
    let hidden = |c: char| matches!(c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}');
    let shown: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).filter(|c| !hidden(*c)).take(MAX_CLAIM).collect();
    shown.trim().to_owned()
}

/// The signature inside the file, else one from the catalogues Windows keeps for its own files.
fn signer(path: &str, file: &File) -> Option<String> {
    let path = wide(path);
    let handle = HANDLE(file.as_raw_handle());
    embedded_signer(&path, handle)
        .or_else(|| catalogue_signer(&path, handle, BCRYPT_SHA256_ALGORITHM))
        .or_else(|| catalogue_signer(&path, handle, w!("SHA1")))
}

fn embedded_signer(path: &[u16], file: HANDLE) -> Option<String> {
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(path.as_ptr()),
        hFile: file,
        pgKnownSubject: std::ptr::null_mut(),
    };
    Verification::run(WTD_CHOICE_FILE, WINTRUST_DATA_0 { pFile: &mut info }).signer()
}

/// One WinVerifyTrust call. Its state is closed whatever the outcome.
struct Verification {
    data: WINTRUST_DATA,
    status: i32,
}

impl Verification {
    /// What `subject` points to must stay alive until the result is dropped.
    fn run(choice: WINTRUST_DATA_UNION_CHOICE, subject: WINTRUST_DATA_0) -> Verification {
        // SAFETY: all zeroes is valid for this C struct.
        let mut data: WINTRUST_DATA = unsafe { zeroed() };
        data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = choice;
        data.Anonymous = subject;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        // No network: nothing is fetched, and revocation is therefore not checked.
        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE | WTD_DISABLE_MD2_MD4;
        let mut v = Verification { data, status: -1 };
        v.status = v.call();
        v
    }

    fn call(&mut self) -> i32 {
        let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let data = (&raw mut self.data).cast::<c_void>();
        // SAFETY: `data` is initialised. INVALID_HANDLE_VALUE as the window means no window.
        unsafe { WinVerifyTrust(HWND(INVALID_HANDLE_VALUE.0), &mut action, data) }
    }

    fn signer(&self) -> Option<String> {
        if self.status != 0 {
            return None;
        }
        // SAFETY: the state is open until Drop. Each pointer is checked before use, and the first
        // certificate of a signer's chain is the signer's own.
        unsafe {
            let provider = WTHelperProvDataFromStateData(self.data.hWVTStateData);
            if provider.is_null() {
                return None;
            }
            let signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0).as_ref()?;
            if signer.csCertChain == 0 {
                return None;
            }
            let cert = signer.pasCertChain.as_ref()?.pCert;
            if cert.is_null() {
                return None;
            }
            let mut name = [0u16; 512];
            CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut name));
            Some(until_nul(&name)).filter(|n| !n.is_empty())
        }
    }
}

impl Drop for Verification {
    fn drop(&mut self) {
        self.data.dwStateAction = WTD_STATEACTION_CLOSE;
        self.call();
    }
}

struct CatalogueAdmin(isize);

impl Drop for CatalogueAdmin {
    fn drop(&mut self) {
        // SAFETY: acquired in `catalogue_signer` and released once.
        let _ = unsafe { CryptCATAdminReleaseContext(self.0, 0) };
    }
}

struct Catalogue<'a>(&'a CatalogueAdmin, isize);

impl Drop for Catalogue<'_> {
    fn drop(&mut self) {
        // SAFETY: came from the same admin context, which the borrow keeps open.
        let _ = unsafe { CryptCATAdminReleaseCatalogContext(self.0 .0, self.1, 0) };
    }
}

fn catalogue_signer(path: &[u16], file: HANDLE, algorithm: PCWSTR) -> Option<String> {
    let mut admin = 0;
    // SAFETY: `admin` receives a context that CatalogueAdmin releases.
    unsafe { CryptCATAdminAcquireContext2(&mut admin, None, algorithm, None, None) }.ok()?;
    let admin = CatalogueAdmin(admin);
    let mut hash = [0u8; 64];
    let mut len = hash.len() as u32;
    // SAFETY: `len` states the size of `hash`, and `file` is open for reading.
    unsafe { CryptCATAdminCalcHashFromFileHandle2(admin.0, file, &mut len, Some(hash.as_mut_ptr()), None) }.ok()?;
    let hash = hash.get_mut(..len as usize)?;
    // SAFETY: the context is valid and the hash carries its own length.
    let found = unsafe { CryptCATAdminEnumCatalogFromHash(admin.0, hash, None, None) };
    if found == 0 {
        return None;
    }
    let catalogue = Catalogue(&admin, found);
    let mut about = CATALOG_INFO { cbStruct: size_of::<CATALOG_INFO>() as u32, wszCatalogFile: [0; 260] };
    // SAFETY: `about` states its own size.
    unsafe { CryptCATCatalogInfoFromContext(catalogue.1, &mut about, 0) }.ok()?;
    let tag = wide(&hash.iter().map(|b| format!("{b:02X}")).collect::<String>());
    let mut info = WINTRUST_CATALOG_INFO {
        cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
        dwCatalogVersion: 0,
        pcwszCatalogFilePath: PCWSTR(about.wszCatalogFile.as_ptr()),
        pcwszMemberTag: PCWSTR(tag.as_ptr()),
        pcwszMemberFilePath: PCWSTR(path.as_ptr()),
        hMemberFile: file,
        pbCalculatedFileHash: hash.as_mut_ptr(),
        cbCalculatedFileHash: len,
        pcCatalogContext: std::ptr::null_mut(),
        hCatAdmin: admin.0,
    };
    Verification::run(WTD_CHOICE_CATALOG, WINTRUST_DATA_0 { pCatalog: &mut info }).signer()
}

pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn until_nul(units: &[u16]) -> String {
    String::from_utf16_lossy(units.split(|u| *u == 0).next().unwrap_or_default())
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drives() -> Vec<(String, String)> {
        [("1", "C:"), ("10", "D:")].map(|(n, d)| (format!(r"\Device\HarddiskVolume{n}"), d.into())).to_vec()
    }

    fn now() -> i64 {
        unix_ms(SystemTime::now())
    }

    #[test]
    fn volumes_match_on_a_component_boundary() {
        let dos = |nt: &str| nt_to_dos(nt, &drives());
        assert_eq!(dos(r"\Device\HarddiskVolume1\a\b.exe").as_deref(), Some(r"C:\a\b.exe"));
        assert_eq!(dos(r"\device\harddiskvolume10\b.exe").as_deref(), Some(r"D:\b.exe"));
        assert_eq!(dos(r"\Device\HarddiskVolume100\b.exe"), None);
        assert_eq!(dos(r"\Device\HarddiskVolume1"), None);
        assert_eq!(dos(r"\Device\Mup\nas\tools\x.exe").as_deref(), Some(r"\\nas\tools\x.exe"));
        assert_eq!(dos(""), None);
        assert_eq!(dos("é"), None);
    }

    #[test]
    fn dos_paths_map_back() {
        for dos in [r"C:\a\b.exe", r"D:\é.exe", r"\\nas\tools\x.exe"] {
            let nt = join_nt(dos, &drives()).unwrap();
            assert_eq!(nt_to_dos(&nt, &drives()).as_deref(), Some(dos));
        }
        for bad in ["", "C", "C:", "C:x.exe", r"Z:\x.exe", r"\\?\C:\x.exe", "é"] {
            assert_eq!(join_nt(bad, &drives()), None, "{bad}");
        }
    }

    #[test]
    fn filetime_epoch() {
        let t = 116_444_736_000_000_000u64 + 15_000;
        assert_eq!(filetime_ms(FILETIME { dwLowDateTime: t as u32, dwHighDateTime: (t >> 32) as u32 }), 1);
    }

    #[test]
    fn finds_this_process_and_rejects_a_reused_pid() {
        let id = Identity::new();
        let me = id.process(std::process::id(), now()).unwrap();
        assert_eq!(path_key(&me.path), path_key(std::env::current_exe().unwrap().to_str().unwrap()));
        assert!(id.process(std::process::id(), me.created_ms - 1).is_none());
        assert_eq!(id.process(4, 0).unwrap().path, SYSTEM);
        assert!(id.process(3, now()).is_none());
    }

    #[test]
    fn exited_process_survives_one_prune() {
        let id = Identity::new();
        let mut child = std::process::Command::new("cmd").arg("/c").arg("set /p x=").stdin(std::process::Stdio::piped()).spawn().unwrap();
        let pid = child.id();
        let path = id.process(pid, now()).unwrap().path.clone();
        drop(child.stdin.take());
        child.wait().unwrap();
        assert_eq!(id.process(pid, now()).unwrap().path, path);
        let mut all = lock(&id.processes);
        for left in [1, 0] {
            all.pruned = None;
            all.prune();
            assert_eq!(all.known.len(), left);
        }
    }

    #[test]
    fn restores_case_from_a_wfp_path() {
        let id = Identity::new();
        let exe = std::env::current_exe().unwrap().canonicalize().unwrap();
        let exe = exe.to_str().unwrap().trim_start_matches(r"\\?\").to_owned();
        let nt = dos_to_nt(&exe).unwrap().to_lowercase();
        assert_eq!(id.from_nt(&nt), exe);
    }

    #[test]
    fn services_live_in_svchost() {
        let id = Identity::new();
        let all = running_services().unwrap();
        let (pid, names) = all.iter().find(|(_, n)| n.iter().any(|n| n.0.eq_ignore_ascii_case("Dnscache"))).unwrap();
        assert_eq!(&id.services(*pid), names);
        assert!(names.iter().all(|(_, title)| !title.is_empty()));
        assert!(id.services(std::process::id()).is_empty());
    }

    #[test]
    fn names_and_signers_of_windows_files() {
        let id = Identity::new();
        let root = std::env::var("SystemRoot").unwrap();
        // Signed inside the file, and through a catalogue.
        for file in ["explorer.exe", r"System32\cmd.exe"] {
            let info = id.file(&format!(r"{root}\{file}")).unwrap();
            assert!(info.publisher.as_deref().unwrap_or("").starts_with("Microsoft"), "{file}: {info:?}");
            assert!(info.name.starts_with("Windows"), "{info:?}");
        }
    }

    #[test]
    fn a_name_cannot_hide_or_reorder_text() {
        assert_eq!(printable(" Good\u{202e}exe.\u{200b}pp\r\nx\0 "), "Goodexe.pp  x");
        assert_eq!(printable(&"é".repeat(5000)).chars().count(), MAX_CLAIM);
    }

    #[test]
    fn unsigned_file_has_no_publisher_and_a_change_is_noticed() {
        let id = Identity::new();
        let path = std::env::temp_dir().join(format!("orcawire-identity-{}.exe", std::process::id()));
        std::fs::write(&path, b"MZ not really").unwrap();
        let text = path.to_str().unwrap();
        let first = id.file(text).unwrap();
        assert_eq!((first.publisher.as_deref(), first.size), (None, 13));
        assert!(first.name.starts_with("orcawire-identity-"));
        std::fs::write(&path, b"MZ something longer").unwrap();
        assert_eq!(id.file(text).unwrap().size, 19);
        std::fs::remove_file(&path).unwrap();
        assert!(id.file(text).is_none());
    }

    #[test]
    fn tampered_signed_file_loses_its_publisher() {
        let root = std::env::var("SystemRoot").unwrap();
        let mut bytes = std::fs::read(format!(r"{root}\explorer.exe")).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        let path = std::env::temp_dir().join(format!("orcawire-tampered-{}.exe", std::process::id()));
        std::fs::write(&path, bytes).unwrap();
        let info = Identity::new().file(path.to_str().unwrap()).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(info.publisher, None);
        assert_eq!(info.name, "Windows Explorer");
    }
}
