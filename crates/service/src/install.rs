//! Puts OrcaWire on the PC and takes it off again, and takes over from Weir, its earlier name. Every
//! step that changes something records how to undo it, and a failed step undoes all of them. File
//! work is real in tests, against temporary folders; the service, registry, Start menu and firewall
//! go through `Host`, which tests replace.
use crate::store::Store;
use orcawire_proto::setup::{Done, Failure, Reason};
use sha2::{Digest, Sha256};
use std::fmt::Display;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows::core::{w, Interface, Owned, GUID, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::*;
use windows::Win32::Security::Authorization::*;
use windows::Win32::Security::*;
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::Com::*;
use windows::Win32::System::Registry::*;
use windows::Win32::System::Services::*;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::*;

/// The names a version goes by on the PC.
#[derive(Debug, PartialEq)]
pub struct Product {
    pub name: &'static str,
    /// `wfp` names this service as the owner of the persistent filters.
    pub service: &'static str,
    app_exe: &'static str,
    service_exe: &'static str,
    database: &'static str,
    uninstall_key: &'static str,
    links: [&'static str; 2],
    /// Name of the entry that opens the window's program at sign-in. Weir had none.
    sign_in: Option<&'static str>,
}

pub const ORCAWIRE: Product = Product {
    name: "OrcaWire",
    service: "orcawire-service",
    app_exe: "orcawire.exe",
    service_exe: "orcawire-service.exe",
    database: "orcawire.db",
    uninstall_key: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\OrcaWire",
    links: ["OrcaWire.lnk", "OrcaWire - restore internet access.lnk"],
    sign_in: Some("OrcaWire"),
};
/// The same program under its earlier name. Its firewall provider and sublayer have the same ids.
pub const WEIR: Product = Product {
    name: "Weir",
    service: "weir-service",
    app_exe: "weir.exe",
    service_exe: "weir-service.exe",
    database: "weir.db",
    uninstall_key: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Weir",
    links: ["Weir.lnk", "Weir - restore internet access.lnk"],
    sign_in: None,
};

/// What Windows opens at sign-in, for every user. Each one can turn it off in OrcaWire's settings.
const RUN: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
/// Present after an install: the service must start in Monitor whatever an older database says.
pub const MONITOR_MARK: &str = "start-in-monitor";
/// Present while a copy of Weir's data has not been put to use yet. After a power cut Weir runs on and
/// its rules change, so the next install has to copy them again.
const IMPORT_MARK: &str = "import-unfinished";
/// Weir's data after a takeover, in OrcaWire's data folder. The Unix time it was put there follows, so
/// no backup ever takes the place of another.
const BACKUP: &str = "weir-backup-";
const BACKUP_KEEP: i64 = 30 * 86_400;
/// SYSTEM and Administrators own the data; nobody else can read which hosts were visited.
const DATA_SDDL: &str = "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
/// How long a stopped service may take to let go of its files and filters.
/// How long Windows waits before it starts the service again, in milliseconds. Short, because until then nothing is
/// held back.
const RESTARTS: [u32; 3] = [1_000, 1_000, 5_000];
const SETTLE: Duration = if cfg!(test) { Duration::from_millis(300) } else { Duration::from_secs(10) };

/// What went wrong, and the Windows error behind it where there is one.
#[derive(Debug)]
pub struct Fault {
    text: String,
    windows: u16,
}
pub type Res<T = ()> = Result<T, Fault>;

impl From<String> for Fault {
    fn from(text: String) -> Self {
        Self { text, windows: 0 }
    }
}
impl From<Fault> for String {
    fn from(f: Fault) -> Self {
        f.text
    }
}

trait Code: Display {
    fn windows(&self) -> u16;
}
impl Code for io::Error {
    fn windows(&self) -> u16 {
        self.raw_os_error().and_then(|c| c.try_into().ok()).unwrap_or(0)
    }
}
impl Code for windows::core::Error {
    fn windows(&self) -> u16 {
        // Only codes that are a Win32 error in disguise; others mean nothing without their prefix.
        let c = self.code().0 as u32;
        if c >> 16 == 0x8007 { c as u16 } else { 0 }
    }
}
fn fault<E: Code>(what: impl Display) -> impl FnOnce(E) -> Fault {
    move |e| Fault { windows: e.windows(), text: format!("{what}: {e}.") }
}

trait Because<T> {
    fn because(self, r: Reason) -> Result<T, (Reason, Fault)>;
}
impl<T> Because<T> for Res<T> {
    fn because(self, r: Reason) -> Result<T, (Reason, Fault)> {
        self.map_err(|f| (r, f))
    }
}

pub struct Layout {
    pub product: &'static Product,
    pub program: PathBuf,
    pub data: PathBuf,
    pub start_menu: PathBuf,
    pub data_sddl: String,
    pub trusted_owner: fn(PSID) -> bool,
}

impl Layout {
    /// From the system's folder list. The environment is not used: whoever started an elevated
    /// installer controls its variables.
    pub fn of(product: &'static Product) -> Res<Self> {
        Ok(Self {
            product,
            program: known_folder(&FOLDERID_ProgramFiles)?.join(product.name),
            data: known_folder(&FOLDERID_ProgramData)?.join(product.name),
            start_menu: known_folder(&FOLDERID_CommonPrograms)?,
            data_sddl: DATA_SDDL.into(),
            trusted_owner: |s| unsafe {
                IsWellKnownSid(s, WinBuiltinAdministratorsSid).as_bool() || IsWellKnownSid(s, WinLocalSystemSid).as_bool()
            },
        })
    }
    pub fn database(&self) -> PathBuf {
        self.data.join(self.product.database)
    }
    pub fn app_exe(&self) -> PathBuf {
        self.program.join(self.product.app_exe)
    }
    /// Quoted, or "C:\Program.exe" would be tried first.
    fn sign_in_command(&self) -> String {
        format!("\"{}\" --tray", self.app_exe().display())
    }
    fn service_exe(&self) -> PathBuf {
        self.program.join(self.product.service_exe)
    }
    fn links(&self) -> [PathBuf; 2] {
        self.product.links.map(|n| self.start_menu.join(n))
    }
}

pub struct Link<'a> {
    pub at: &'a Path,
    pub target: &'a Path,
    pub args: &'a str,
    pub icon: &'a Path,
    pub elevated: bool,
}

/// Everything that changes the PC. The file work has one real version, which tests only make fail.
pub trait Host {
    fn elevated(&self) -> bool;
    /// `None` when Windows does not know the service.
    fn service_running(&self, p: &'static Product) -> Res<Option<bool>>;
    /// Creates the service or points the existing one at the installed program. Without `auto` a new
    /// one does not start with Windows yet, and an existing one keeps its way of starting.
    fn put_service(&self, l: &Layout, auto: bool) -> Res;
    fn start_with_windows(&self, p: &'static Product) -> Res;
    /// Returns once it runs and has kept running for a moment.
    fn start_service(&self, p: &'static Product) -> Res;
    /// Returns once it has stopped; a stopped or missing service is fine.
    fn stop_service(&self, p: &'static Product) -> Res;
    fn delete_service(&self, p: &'static Product) -> Res;
    fn put_link(&self, link: &Link) -> Res;
    fn has_uninstall_entry(&self, p: &'static Product) -> bool;
    fn put_uninstall_entry(&self, l: &Layout, size_kb: u32) -> Res;
    fn delete_uninstall_entry(&self, p: &'static Product) -> Res;
    /// The command in the sign-in entry of this name.
    fn sign_in(&self, name: &str) -> Option<String>;
    /// Writes that entry, or removes it.
    fn set_sign_in(&self, name: &'static str, command: Option<&str>) -> Res;
    /// Names `p`'s service as the owner of the lasting blocks, which stay in force. Both services
    /// must be stopped.
    fn hand_filters_to(&self, p: &'static Product) -> Res;
    /// For files in use: removed when Windows restarts.
    fn delete_at_restart(&self, path: &Path) -> Res;

    fn make_data_dir(&self, l: &Layout) -> Res<bool> {
        prepare_data_dir(l)
    }
    fn make_dir(&self, p: &Path) -> io::Result<()> {
        fs::create_dir(p)
    }
    fn copy(&self, from: &mut File, to: &Path) -> io::Result<()> {
        copy_checked(from, to)
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)
    }
    fn write_empty(&self, p: &Path) -> io::Result<()> {
        fs::write(p, "")
    }
    fn settle_database(&self, p: &Path) -> Res {
        settle_database(p)
    }
}

enum Undo {
    StartService(&'static Product),
    StopService(&'static Product),
    DeleteService(&'static Product),
    DeleteEntry(&'static Product),
    SignIn(&'static str, Option<String>),
    HandFilters(&'static Product),
    RemoveFile(PathBuf),
    RemoveDir(PathBuf),
    /// Put the previous version back.
    Restore { old: PathBuf, at: PathBuf },
}

/// A failed install: `text` for whoever ran it by hand, `failure` for the interface.
#[derive(Debug)]
pub struct Failed {
    pub failure: Failure,
    pub text: String,
}

/// `source` holds the two programs, normally the folder this one runs from. `old` is where Weir
/// would be. If it is there, OrcaWire takes over its rules and history, and removes it once OrcaWire
/// runs. Until that moment a failure puts Weir back.
pub fn install(l: &Layout, old: &Layout, host: &dyn Host, source: &Path) -> Result<Done, Failed> {
    let fail = |(reason, f): (Reason, Fault), undone, after: &str| Failed { failure: Failure { reason, windows: f.windows, undone }, text: format!("{}{after}", f.text) };
    if !host.elevated() {
        return Err(fail((Reason::Rights, "Installing needs administrator rights.".to_string().into()), true, ""));
    }
    let mut undo = vec![];
    match install_steps(l, old, host, source, &mut undo) {
        Ok(took) => {
            for f in took.leftovers {
                if fs::remove_file(&f).is_err() {
                    let _ = host.delete_at_restart(&f);
                }
            }
            // OrcaWire runs now, so whatever goes wrong from here is reported and not undone.
            let Some(old_data) = took.over else { return Ok(Done::Clean) };
            let stopped = host.stop_service(old.product);
            // First, so that a power cut finds one firewall. The uninstall entry goes last: a next run
            // knows by it that Weir's data may still be there.
            let deleted = host.delete_service(old.product);
            let backup = if old_data == OldData::Copied { keep_backup(l, old, host) } else { Ok(()) };
            let mut problems: Vec<String> = [stopped, deleted, backup].into_iter().filter_map(Result::err).map(String::from).collect();
            problems.extend(remove(old, host, false));
            if !problems.is_empty() {
                eprintln!("{}", problems.join(" "));
                return Ok(Done::OldLeftBehind);
            }
            Ok(if old_data == OldData::Kept { Done::OldDataKept } else { Done::Clean })
        }
        Err(why) => {
            let stuck: Vec<String> = undo.into_iter().rev().filter_map(|u| revert(u, host).err()).map(String::from).collect();
            Err(if stuck.is_empty() {
                fail(why, true, " Everything was put back as it was.")
            } else {
                fail(why, false, &format!(" Some changes could not be undone: {}", stuck.join(" ")))
            })
        }
    }
}

struct Installed {
    /// Replaced programs, renamed out of the way.
    leftovers: Vec<PathBuf>,
    /// Set when Weir was there.
    over: Option<OldData>,
}

#[derive(PartialEq)]
enum OldData {
    /// Copied, or there was none.
    Copied,
    Kept,
}

fn install_steps(l: &Layout, old: &Layout, host: &dyn Host, source: &Path, undo: &mut Vec<Undo>) -> Result<Installed, (Reason, Fault)> {
    let mut leftovers = vec![];
    // Opened first and kept open without write sharing, so they cannot change during the copy.
    let mut files = vec![];
    for name in [l.product.app_exe, l.product.service_exe] {
        let from = source.join(name);
        let f = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ.0).open(&from).map_err(fault(format!("{} cannot be read", from.display()))).because(Reason::Source)?;
        files.push((name, f));
    }

    let before = host.service_running(l.product).because(Reason::Other)?;
    let old_service = host.service_running(old.product).because(Reason::Other)?;
    // A folder alone proves nothing: any user can make one in ProgramData.
    let replacing = old_service.is_some() || host.has_uninstall_entry(old.product);
    for (p, running, reason) in [(l.product, before, Reason::Stop), (old.product, old_service, Reason::StopOld)] {
        if running == Some(true) {
            undo.push(Undo::StartService(p));
        }
        if running.is_some() {
            host.stop_service(p).because(reason)?;
        }
    }

    if host.make_data_dir(l).because(Reason::DataFolder)? {
        undo.push(Undo::RemoveDir(l.data.clone()));
    }
    let over = if replacing { Some(take_data(l, old, host, undo).because(Reason::OldData)?) } else { None };

    match host.make_dir(&l.program) {
        Ok(()) => undo.push(Undo::RemoveDir(l.program.clone())),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(fault(format!("{} cannot be created", l.program.display()))(e)).because(Reason::Program),
    }
    refuse_reparse(&l.program).because(Reason::Program)?;

    let mut size = 0;
    for &mut (name, ref mut f) in &mut files {
        let at = l.program.join(name);
        size += f.metadata().map_or(0, |m| m.len());
        // Repairing from the installed copy: there is nothing to copy.
        if fs::canonicalize(source.join(name)).ok().is_some_and(|s| fs::canonicalize(&at).is_ok_and(|a| a == s)) {
            continue;
        }
        let fresh = at.with_extension("new");
        let _ = fs::remove_file(&fresh);
        undo.push(Undo::RemoveFile(fresh.clone()));
        host.copy(f, &fresh).map_err(fault(format!("{name} could not be copied"))).because(Reason::Program)?;
        if at.exists() {
            // A running program can be renamed but not replaced.
            let aside = aside(&at);
            undo.push(Undo::Restore { old: aside.clone(), at: at.clone() });
            host.rename(&at, &aside).map_err(fault(format!("The previous {name} is in the way"))).because(Reason::Program)?;
            leftovers.push(aside);
        }
        undo.push(Undo::RemoveFile(at.clone()));
        host.rename(&fresh, &at).map_err(fault(format!("{name} could not be put in place"))).because(Reason::Program)?;
    }

    let mark = l.data.join(MONITOR_MARK);
    if !mark.exists() {
        undo.push(Undo::RemoveFile(mark.clone()));
    }
    host.write_empty(&mark).map_err(fault("The data folder is not writable")).because(Reason::DataFolder)?;

    if before.is_none() {
        undo.push(Undo::DeleteService(l.product));
    }
    // Not with Windows while Weir does: after a power cut both would run, each removing the other's blocks.
    host.put_service(l, !replacing).because(Reason::Register)?;

    let (app, service) = (l.app_exe(), l.service_exe());
    let [app_link, recover_link] = l.links();
    for link in [
        Link { at: &app_link, target: &app, args: "", icon: &app, elevated: false },
        Link { at: &recover_link, target: &service, args: "--recover", icon: &app, elevated: true },
    ] {
        if !link.at.exists() {
            undo.push(Undo::RemoveFile(link.at.into()));
        }
        host.put_link(&link).because(Reason::StartMenu)?;
    }

    if !host.has_uninstall_entry(l.product) {
        undo.push(Undo::DeleteEntry(l.product));
    }
    host.put_uninstall_entry(l, (size / 1024) as u32).because(Reason::UninstallEntry)?;

    if replacing {
        // Windows disables lasting filters at its next start when the service they name is gone, so
        // they have to name OrcaWire's before Weir's is removed.
        undo.push(Undo::HandFilters(old.product));
        host.hand_filters_to(l.product).because(Reason::Filters)?;
    }

    undo.push(Undo::StopService(l.product));
    host.start_service(l.product).because(Reason::Start)?;
    // After the start: until then a power cut leaves nothing that opens without its service.
    if let Some(name) = l.product.sign_in {
        undo.push(Undo::SignIn(name, host.sign_in(name)));
        host.set_sign_in(name, Some(&l.sign_in_command())).because(Reason::SignIn)?;
    }
    if replacing {
        // From here on these are OrcaWire's rules, never to be copied over again.
        match fs::remove_file(l.data.join(IMPORT_MARK)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(fault("The copy of Weir's rules could not be finished")(e)).because(Reason::OldData),
            _ => {}
        }
        host.start_with_windows(l.product).because(Reason::Register)?;
    }
    Ok(Installed { leftovers, over })
}

/// Where a program in use is moved: a name no later install puts a new program at.
fn aside(at: &Path) -> PathBuf {
    at.with_extension(format!("old-{}", std::process::id()))
}

fn revert(u: Undo, host: &dyn Host) -> Res {
    let gone = |r: io::Result<()>, p: &Path| match r {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(fault(p.display())(e)),
        _ => Ok(()),
    };
    match u {
        Undo::StartService(p) => host.start_service(p),
        Undo::StopService(p) => host.stop_service(p),
        Undo::DeleteService(p) => host.delete_service(p),
        Undo::DeleteEntry(p) => host.delete_uninstall_entry(p),
        Undo::SignIn(name, before) => host.set_sign_in(name, before.as_deref()),
        Undo::HandFilters(p) => host.hand_filters_to(p),
        Undo::RemoveFile(p) => gone(fs::remove_file(&p), &p),
        // Only folders this run created.
        Undo::RemoveDir(p) => gone(fs::remove_dir_all(&p), &p),
        // Not there: it was never moved.
        Undo::Restore { old, at } => gone(fs::rename(&old, &at), &at),
    }
}

// ---- Weir's data ----

/// The database, its log of recent changes, and the index of that log.
fn database_files(db: &Path) -> [PathBuf; 3] {
    ["", "-wal", "-shm"].map(|end| {
        let mut p = db.as_os_str().to_owned();
        p.push(end);
        p.into()
    })
}

/// Copies Weir's database unless OrcaWire has its own. Weir's files are only read. The copy gets its
/// final name when it is whole and has been checked, so a power cut cannot leave half of one.
fn take_data(l: &Layout, old: &Layout, host: &dyn Host, undo: &mut Vec<Undo>) -> Res<OldData> {
    if fs::symlink_metadata(&old.data).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
        return Ok(OldData::Copied);
    }
    check_data_dir(old)?;
    let [from, from_log, _] = database_files(&old.database());
    // Both are held open before either is read: nothing can write to one after the other was copied.
    let Some(mut db) = open_unused(&from)? else { return Ok(OldData::Copied) };
    let log = open_unused(&from_log)?;
    let mark = l.data.join(IMPORT_MARK);
    if !mark.exists() {
        if l.database().exists() {
            return Ok(OldData::Kept);
        }
        undo.push(Undo::RemoveFile(mark.clone()));
        host.write_empty(&mark).map_err(fault("The data folder is not writable"))?;
    }

    let part = database_files(&l.data.join("import.db"));
    let own = database_files(&l.database());
    for p in part.iter().chain(&own) {
        // Left by a run that was cut short. SQLite would replay a stray log into the new file.
        match fs::remove_file(p) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(fault(p.display())(e)),
            _ => undo.push(Undo::RemoveFile(p.clone())),
        }
    }
    let failed = || fault("Weir's rules and history could not be copied");
    host.copy(&mut db, &part[0]).map_err(failed())?;
    if let Some(mut log) = log {
        host.copy(&mut log, &part[1]).map_err(failed())?;
    }
    host.settle_database(&part[0])?;
    host.rename(&part[0], &own[0]).map_err(failed())?;
    Ok(OldData::Copied)
}

/// Opens a file for reading once nobody has it open for writing. `None` if there is no such file.
fn open_unused(p: &Path) -> Res<Option<File>> {
    let until = Instant::now() + SETTLE;
    loop {
        match OpenOptions::new().read(true).share_mode(FILE_SHARE_READ.0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0).open(p) {
            Ok(f) => {
                let m = f.metadata().map_err(fault(p.display()))?;
                if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
                    return Err(format!("{} is a link. Remove it and try again.", p.display()).into());
                }
                return Ok(Some(f));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION.0 as i32) && Instant::now() < until => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(fault(format!("{} cannot be read", p.display()))(e)),
        }
    }
}

/// Checks a copied database, brings it up to date and moves its log into the file, so the file is
/// complete by itself. Whatever the service could not read has to show here, while Weir can still be
/// put back.
fn settle_database(p: &Path) -> Res {
    let bad = |e: &dyn Display| Fault::from(format!("Weir's rules and history could not be read: {e}."));
    let db = rusqlite::Connection::open(p).map_err(|e| bad(&e))?;
    let state: String = db.query_row("PRAGMA quick_check(1)", [], |r| r.get(0)).map_err(|e| bad(&e))?;
    if state != "ok" {
        return Err(bad(&state));
    }
    db.close().map_err(|(_, e)| bad(&e))?;
    let store = Store::open(p).map_err(|e| bad(&e))?;
    store.load().map_err(|e| bad(&e))?;
    let db = store.history.db;
    let journal: String = db.query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0)).map_err(|e| bad(&e))?;
    if journal != "delete" {
        return Err(bad(&"its log could not be merged"));
    }
    db.close().map_err(|(_, e)| bad(&e))
}

/// Moves Weir's data folder into OrcaWire's. If that fails it stays where it is.
fn keep_backup(l: &Layout, old: &Layout, host: &dyn Host) -> Res {
    if fs::symlink_metadata(&old.data).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
        return Ok(());
    }
    refuse_reparse(&old.data)?;
    let to = l.data.join(format!("{BACKUP}{}", unix_now()));
    let until = Instant::now() + SETTLE;
    while let Err(e) = host.rename(&old.data, &to) {
        if Instant::now() >= until {
            return Err(fault(format!("{} could not be moved", old.data.display()))(e));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // A moved folder keeps the access list it had.
    restrict(&to, &Descriptor::parse(&l.data_sddl)?)
}

/// Deletes backups older than 30 days. Run by the service, whose data folder has been checked.
pub fn expire_backups(l: &Layout, now: i64) {
    for f in fs::read_dir(&l.data).into_iter().flatten().flatten() {
        let made = f.file_name().to_str().and_then(|n| n.strip_prefix(BACKUP)?.parse::<i64>().ok());
        if made.is_some_and(|t| now.saturating_sub(t) >= BACKUP_KEEP) && refuse_reparse(&f.path()).is_ok() {
            // What cannot be deleted now is tried again the next day.
            let _ = fs::remove_dir_all(f.path());
        }
    }
}

pub fn unix_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// Notices when Weir is installed again beside OrcaWire, which its old window can do. Changes nothing.
#[derive(Default)]
pub struct Beside {
    seen: bool,
    told: bool,
}

impl Beside {
    /// Call now and then. Returns what to tell the user, once for each time Weir comes back.
    pub fn check(&mut self, host: &dyn Host) -> Option<String> {
        // Not knowing is no news.
        let Ok(state) = host.service_running(&WEIR) else { return None };
        // A stopped one may be on its way out: during a takeover OrcaWire starts before Weir goes.
        let there = state == Some(true) || (state.is_some() && self.seen);
        self.seen = state.is_some();
        self.told &= self.seen;
        if !there || std::mem::replace(&mut self.told, true) {
            return None;
        }
        Some("Weir is installed again beside OrcaWire, and both change the same firewall rules. Uninstall Weir in Windows Settings, Installed apps. OrcaWire then puts its own rules back within a minute.".into())
    }
}

// ---- Removing ----

/// Undoes an install as far as possible: one failed step does not keep the others from running.
/// `remove_filters` removes everything OrcaWire and Weir added to the Windows Filtering Platform.
pub fn uninstall(l: &Layout, old: &Layout, host: &dyn Host, remove_filters: &dyn Fn() -> Result<(), String>) -> Result<(), String> {
    if !host.elevated() {
        return Err("Uninstalling needs administrator rights.".into());
    }
    let mut failed: Vec<String> = recover(host, remove_filters).err().into_iter().collect();
    // Anyone can make a folder called Weir. Only one that an administrator made is Weir's.
    let old_data = check_data_dir(old).is_ok();
    failed.extend(remove(old, host, old_data));
    failed.extend(remove(l, host, true));
    if failed.is_empty() { Ok(()) } else { Err(failed.join(" ")) }
}

/// Emergency exit: stop the service, then remove any filter that is left.
pub fn recover(host: &dyn Host, remove_filters: &dyn Fn() -> Result<(), String>) -> Result<(), String> {
    if !host.elevated() {
        return Err("Restoring access needs administrator rights.".into());
    }
    let stopped = [&ORCAWIRE, &WEIR].map(|p| host.stop_service(p).err().map(String::from));
    let failed: Vec<String> = stopped.into_iter().flatten().chain(remove_filters().err()).collect();
    if failed.is_empty() { Ok(()) } else { Err(failed.join(" ")) }
}

/// After `recover`: the service starts again with Windows, and must not bring back the mode that may
/// have taken the PC offline.
pub fn start_in_monitor(l: &Layout) -> Res {
    if fs::symlink_metadata(&l.data).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
        return Ok(());
    }
    check_data_dir(l)?;
    fs::write(l.data.join(MONITOR_MARK), "").map_err(fault("OrcaWire may block again after a restart, because its data folder is not writable"))
}

/// Removes one product, whose service has been stopped. Returns what could not be done.
fn remove(l: &Layout, host: &dyn Host, data: bool) -> Vec<String> {
    let mut failed: Vec<String> = vec![];
    let mut step = |r: Res| failed.extend(r.err().map(String::from));
    step(host.delete_service(l.product));
    if let Some(name) = l.product.sign_in {
        step(host.set_sign_in(name, None));
    }
    for link in l.links() {
        step(revert(Undo::RemoveFile(link), host));
    }
    if data && fs::symlink_metadata(&l.data).is_ok() {
        step(refuse_reparse(&l.data).and_then(|()| revert(Undo::RemoveDir(l.data.clone()), host)));
    }
    // Only the product's own files. When uninstalling, this program is one of them and cannot delete
    // itself while it runs; an open window is another.
    let mut later = false;
    if refuse_reparse(&l.program).is_ok() {
        for f in fs::read_dir(&l.program).into_iter().flatten().flatten() {
            let name = f.file_name().to_string_lossy().to_lowercase();
            let own = [l.product.app_exe, l.product.service_exe].iter().any(|exe| name.starts_with(exe.trim_end_matches("exe")));
            if own && fs::remove_file(f.path()).is_err() {
                later = true;
                // Out of the way first, or the restart would delete a version installed before it.
                let moved = aside(&f.path());
                let at = if fs::rename(f.path(), &moved).is_ok() { moved } else { f.path() };
                step(host.delete_at_restart(&at));
            }
        }
        if later {
            step(host.delete_at_restart(&l.program));
        } else {
            let _ = fs::remove_dir(&l.program);
        }
    }
    step(host.delete_uninstall_entry(l.product));
    failed
}

/// Copies and hashes, then reads the copy back from disk and compares.
fn copy_checked(from: &mut File, to: &Path) -> io::Result<()> {
    let mut out = OpenOptions::new().write(true).create_new(true).open(to)?;
    let mut hash = Sha256::new();
    let mut buf = vec![0; 256 << 10];
    loop {
        let n = from.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
        out.write_all(&buf[..n])?;
    }
    out.sync_all()?;
    drop(out);
    let mut copy = Sha256::new();
    io::copy(&mut File::open(to)?, &mut copy)?;
    if copy.finalize() != hash.finalize() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "the copy does not match"));
    }
    Ok(())
}

// ---- Data folder ----

/// Creates the folder with its access list in one call, or accepts an existing one only if nobody
/// but an administrator can have made it: any user may create folders in ProgramData. Returns
/// whether it was created.
fn prepare_data_dir(l: &Layout) -> Res<bool> {
    let sd = Descriptor::parse(&l.data_sddl)?;
    let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0 .0, bInheritHandle: false.into() };
    match unsafe { CreateDirectoryW(&HSTRING::from(l.data.as_path()), Some(&sa)) } {
        Ok(()) => Ok(true),
        Err(e) if e.code() == ERROR_ALREADY_EXISTS.to_hresult() => {
            check_data_dir(l)?;
            restrict(&l.data, &sd)?;
            Ok(false)
        }
        Err(e) => Err(fault(format!("{} cannot be created", l.data.display()))(e)),
    }
}

/// Also run by the service at every start.
pub fn check_data_dir(l: &Layout) -> Res {
    let show = l.data.display();
    let dir = OpenOptions::new()
        .access_mode(READ_CONTROL.0 | FILE_READ_ATTRIBUTES.0)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
        .open(&l.data)
        .map_err(fault(format!("{show} cannot be opened")))?;
    let meta = dir.metadata().map_err(fault(&show))?;
    if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err(format!("{show} is a link or a file. Remove it and try again.").into());
    }
    unsafe {
        let (mut owner, mut sd) = (PSID::default(), PSECURITY_DESCRIPTOR::default());
        GetSecurityInfo(HANDLE(dir.as_raw_handle()), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, Some(&mut owner), None, None, None, Some(&mut sd))
            .ok()
            .map_err(fault(&show))?;
        let _free = Descriptor(sd);
        if !(l.trusted_owner)(owner) {
            return Err(format!("{show} was not created by {}. Remove it and try again.", l.product.name).into());
        }
    }
    for f in fs::read_dir(&l.data).map_err(fault(&show))? {
        let f = f.map_err(fault(&show))?;
        // `symlink_metadata` semantics: describes a link, not its target.
        if f.metadata().map_err(fault(&show))?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
            return Err(format!("{} is a link. Remove it and try again.", f.path().display()).into());
        }
    }
    Ok(())
}

fn refuse_reparse(p: &Path) -> Res {
    let m = fs::symlink_metadata(p).map_err(fault(p.display()))?;
    if !m.is_dir() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err(format!("{} is a link or a file. Remove it and try again.", p.display()).into());
    }
    Ok(())
}

struct Descriptor(PSECURITY_DESCRIPTOR);
impl Descriptor {
    fn parse(sddl: &str) -> Res<Self> {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(sddl), SDDL_REVISION_1, &mut sd, None) }.map_err(fault("Access list"))?;
        Ok(Self(sd))
    }
}
impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe { LocalFree(Some(HLOCAL(self.0 .0))) };
    }
}

/// Replaces the access list of an existing folder and everything in it that inherits.
fn restrict(p: &Path, sd: &Descriptor) -> Res {
    unsafe {
        let (mut present, mut defaulted, mut dacl) = (false.into(), false.into(), std::ptr::null_mut());
        GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted).map_err(fault("Access list"))?;
        SetNamedSecurityInfoW(&HSTRING::from(p), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, None, None, Some(dacl), None)
            .ok()
            .map_err(fault(format!("{} cannot be protected", p.display())))
    }
}

fn known_folder(id: &GUID) -> Res<PathBuf> {
    unsafe {
        let p = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).map_err(fault("A system folder is missing"))?;
        let s = p.to_string().map_err(|e| Fault::from(e.to_string()));
        CoTaskMemFree(Some(p.0.cast()));
        s.map(PathBuf::from)
    }
}

// ---- The real host ----

pub struct WindowsHost;

impl WindowsHost {
    /// Takes the right to stop, change or delete the service from everyone. Changes nothing if that is done.
    pub fn lock(&self, l: &Layout) -> Res {
        let s = service(l.product, READ_CONTROL.0 | WRITE_DAC.0)?.ok_or_else(|| "The service is not registered.".to_string())?;
        if access_of(&s) != access_text(Descriptor::parse(SERVICE_LOCKED)?.0) {
            set_access(&s, SERVICE_LOCKED)?;
        }
        Ok(())
    }

    /// Puts back what another program changed in the service's registration or the sign-in entry, and locks the service.
    /// Returns what was wrong, in words for the user. The first start after an install or an update only locks.
    pub fn secure(&self, l: &Layout) -> Res<Vec<&'static str>> {
        let mut changed = vec![];
        let s = service(l.product, SERVICE_QUERY_CONFIG | READ_CONTROL.0)?.ok_or_else(|| "The service is not registered.".to_string())?;
        let command = format!("\"{}\" --service", l.service_exe().display());
        let (start, path, account) = registered(&s).ok_or_else(|| "The service's settings cannot be read.".to_string())?;
        // The service manager answers from memory. What it reads at the next start of Windows is in the registry.
        let as_set = start == SERVICE_AUTO_START && next_start(l.product) == Some(SERVICE_AUTO_START.0) && path.eq_ignore_ascii_case(&command) && account.eq_ignore_ascii_case("LocalSystem");
        if !as_set {
            changed.push("how OrcaWire's service starts");
        }
        if !as_set || restarts(&s) != Some(RESTARTS.to_vec()) {
            // Also sets the delays, which an update may bring.
            self.put_service(l, true)?;
        }
        self.lock(l)?;
        if let Some(name) = l.product.sign_in {
            let want = l.sign_in_command();
            if self.sign_in(name).as_ref() != Some(&want) {
                self.set_sign_in(name, Some(&want))?;
                changed.push("whether OrcaWire opens at sign-in");
            }
        }
        Ok(changed)
    }
}

/// How the registry says the service starts.
fn next_start(p: &Product) -> Option<u32> {
    let key = HSTRING::from(format!(r"SYSTEM\CurrentControlSet\Services\{}", p.service));
    let (mut v, mut n) = (0u32, 4u32);
    // SAFETY: four bytes of a live local, as Windows is told.
    unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, &key, w!("Start"), RRF_RT_REG_DWORD, None, Some((&mut v as *mut u32).cast()), Some(&mut n)) }.ok().ok()?;
    Some(v)
}

/// The delays before Windows starts the service again. `None` when it is not set to.
fn restarts(s: &Service) -> Option<Vec<u32>> {
    let mut buf = vec![0u64; 1024];
    let mut n = 0;
    unsafe {
        let room = std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), buf.len() * 8);
        QueryServiceConfig2W(s.0, SERVICE_CONFIG_FAILURE_ACTIONS, Some(room), &mut n).ok()?;
        let f = &*buf.as_ptr().cast::<SERVICE_FAILURE_ACTIONSW>();
        if f.lpsaActions.is_null() {
            return None;
        }
        let all = std::slice::from_raw_parts(f.lpsaActions, f.cActions as usize);
        all.iter().all(|a| a.Type == SC_ACTION_RESTART).then(|| all.iter().map(|a| a.Delay).collect())
    }
}

struct Service(SC_HANDLE);
impl Drop for Service {
    fn drop(&mut self) {
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

fn manager(access: u32) -> Res<Service> {
    unsafe { OpenSCManagerW(None, None, access) }.map(Service).map_err(fault("The service manager is not available"))
}

fn service(p: &Product, access: u32) -> Res<Option<Service>> {
    let m = manager(SC_MANAGER_CONNECT)?;
    match unsafe { OpenServiceW(m.0, &HSTRING::from(p.service), access) } {
        Ok(s) => Ok(Some(Service(s))),
        Err(e) if e.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => Ok(None),
        Err(e) => Err(fault(format!("The {} service cannot be opened", p.name))(e)),
    }
}

/// What Windows gives a service, less the rights to stop, pause, change or delete it. Administrators and SYSTEM keep the
/// right to change this list, so OrcaWire's own uninstaller and recovery can always get in.
const SERVICE_LOCKED: &str = "D:(A;;CCLCSWRPLOCRRCWD;;;SY)(A;;CCLCSWRPLOCRRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";
/// What Windows gives a new service.
const SERVICE_OPEN: &str = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

fn set_access(s: &Service, sddl: &str) -> Res {
    let sd = Descriptor::parse(sddl)?;
    unsafe { SetServiceObjectSecurity(s.0, DACL_SECURITY_INFORMATION, sd.0) }.map_err(fault("The service could not be protected"))
}

fn access_text(sd: PSECURITY_DESCRIPTOR) -> Option<String> {
    unsafe {
        let mut text = PWSTR::null();
        ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &mut text, None).ok()?;
        let s = text.to_string().ok();
        LocalFree(Some(HLOCAL(text.0.cast())));
        s
    }
}

fn access_of(s: &Service) -> Option<String> {
    let mut buf = vec![0u64; 512];
    let mut n = 0;
    let sd = PSECURITY_DESCRIPTOR(buf.as_mut_ptr().cast());
    unsafe { QueryServiceObjectSecurity(s.0, DACL_SECURITY_INFORMATION.0, Some(sd), (buf.len() * 8) as u32, &mut n) }.ok()?;
    access_text(sd)
}

/// Opens a service whose access list may keep even administrators out.
fn unlocked(p: &Product, access: u32) -> Res<Option<Service>> {
    // The running service locks itself again, so the first try may come too late.
    for _ in 0..3 {
        if let Ok(s) = service(p, access) {
            return Ok(s);
        }
        if let Some(s) = service(p, WRITE_DAC.0)? {
            set_access(&s, SERVICE_OPEN)?;
        }
    }
    service(p, access)
}

/// How the service is registered: start type, command, account.
fn registered(s: &Service) -> Option<(SERVICE_START_TYPE, String, String)> {
    let mut buf = vec![0u64; 1024];
    let mut n = 0;
    unsafe {
        let c = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        QueryServiceConfigW(s.0, Some(c), (buf.len() * 8) as u32, &mut n).ok()?;
        Some(((*c).dwStartType, (*c).lpBinaryPathName.to_string().ok()?, (*c).lpServiceStartName.to_string().ok()?))
    }
}

fn wait_for(p: &Product, s: &Service, want: SERVICE_STATUS_CURRENT_STATE) -> Res {
    let until = Instant::now() + Duration::from_secs(20);
    let mut st = SERVICE_STATUS::default();
    loop {
        unsafe { QueryServiceStatus(s.0, &mut st) }.map_err(fault(format!("The {} service", p.name)))?;
        if st.dwCurrentState == want {
            return Ok(());
        }
        let ended = want == SERVICE_RUNNING && st.dwCurrentState == SERVICE_STOPPED;
        if ended || Instant::now() > until {
            // "Specific" says only that the service has a code of its own, which means nothing here.
            let code = if !ended { ERROR_SERVICE_REQUEST_TIMEOUT.0 } else if st.dwWin32ExitCode == ERROR_SERVICE_SPECIFIC_ERROR.0 { 0 } else { st.dwWin32ExitCode };
            let text = format!("The {} service did not {} (code {code}).", p.name, if want == SERVICE_RUNNING { "start" } else { "stop" });
            return Err(Fault { text, windows: code.try_into().unwrap_or(0) });
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn wide(p: &std::ffi::OsStr) -> Vec<u16> {
    p.encode_wide().chain([0]).collect()
}

impl Host for WindowsHost {
    fn elevated(&self) -> bool {
        unsafe {
            let mut token = Owned::new(HANDLE::default());
            let (mut e, mut n) = (TOKEN_ELEVATION::default(), 0);
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut *token).is_ok()
                && GetTokenInformation(*token, TokenElevation, Some((&mut e as *mut TOKEN_ELEVATION).cast()), size_of_val(&e) as u32, &mut n).is_ok()
                && e.TokenIsElevated != 0
        }
    }

    fn service_running(&self, p: &'static Product) -> Res<Option<bool>> {
        let Some(s) = service(p, SERVICE_QUERY_STATUS)? else { return Ok(None) };
        let mut st = SERVICE_STATUS::default();
        unsafe { QueryServiceStatus(s.0, &mut st) }.map_err(fault(format!("The {} service", p.name)))?;
        Ok(Some(st.dwCurrentState != SERVICE_STOPPED))
    }

    fn put_service(&self, l: &Layout, auto: bool) -> Res {
        // Quoted, or "C:\Program.exe" would be tried first.
        let command = HSTRING::from(format!("\"{}\" --service", l.service_exe().display()));
        let (name, title) = (HSTRING::from(l.product.service), HSTRING::from(format!("{} network monitor", l.product.name)));
        // A list, ended by an empty string.
        let after = w!("BFE\0");
        let no = PCWSTR::null();
        let err = |e: windows::core::Error| fault("The service could not be registered")(e);
        unsafe {
            let s = match unlocked(l.product, SERVICE_ALL_ACCESS)? {
                Some(s) => {
                    let start = if auto { SERVICE_AUTO_START } else { SERVICE_START_TYPE(SERVICE_NO_CHANGE) };
                    ChangeServiceConfigW(s.0, SERVICE_WIN32_OWN_PROCESS, start, SERVICE_ERROR_NORMAL, &command, no, None, after, w!("LocalSystem"), no, &title).map_err(err)?;
                    s
                }
                None => {
                    let m = manager(SC_MANAGER_CREATE_SERVICE)?;
                    let start = if auto { SERVICE_AUTO_START } else { SERVICE_DEMAND_START };
                    Service(CreateServiceW(m.0, &name, &title, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, start, SERVICE_ERROR_NORMAL, &command, no, None, after, no, no).map_err(err)?)
                }
            };
            let mut text = wide("Measures network traffic per app and applies your allow and block rules.".as_ref());
            let d = SERVICE_DESCRIPTIONW { lpDescription: PWSTR(text.as_mut_ptr()) };
            ChangeServiceConfig2W(s.0, SERVICE_CONFIG_DESCRIPTION, Some((&d as *const SERVICE_DESCRIPTIONW).cast())).map_err(err)?;
            // The last delay repeats. A day without failures starts over.
            let mut actions = RESTARTS.map(|ms| SC_ACTION { Type: SC_ACTION_RESTART, Delay: ms });
            let f = SERVICE_FAILURE_ACTIONSW { dwResetPeriod: 86_400, cActions: actions.len() as u32, lpsaActions: actions.as_mut_ptr(), ..Default::default() };
            ChangeServiceConfig2W(s.0, SERVICE_CONFIG_FAILURE_ACTIONS, Some((&f as *const SERVICE_FAILURE_ACTIONSW).cast())).map_err(err)?;
            let flag = SERVICE_FAILURE_ACTIONS_FLAG { fFailureActionsOnNonCrashFailures: true.into() };
            ChangeServiceConfig2W(s.0, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, Some((&flag as *const SERVICE_FAILURE_ACTIONS_FLAG).cast())).map_err(err)
        }
    }

    fn start_with_windows(&self, p: &'static Product) -> Res {
        let s = unlocked(p, SERVICE_CHANGE_CONFIG)?.ok_or_else(|| format!("The {} service is not registered.", p.name))?;
        let no = PCWSTR::null();
        unsafe { ChangeServiceConfigW(s.0, ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE), SERVICE_AUTO_START, SERVICE_ERROR(SERVICE_NO_CHANGE), no, no, None, no, no, no, no) }
            .map_err(fault(format!("The {} service could not be set to start with Windows", p.name)))
    }

    fn start_service(&self, p: &'static Product) -> Res {
        let s = service(p, SERVICE_START | SERVICE_QUERY_STATUS)?.ok_or_else(|| format!("The {} service is not registered.", p.name))?;
        match unsafe { StartServiceW(s.0, None) } {
            Err(e) if e.code() != ERROR_SERVICE_ALREADY_RUNNING.to_hresult() => Err(fault(format!("The {} service could not be started", p.name))(e)),
            _ => {
                wait_for(p, &s, SERVICE_RUNNING)?;
                // It says so before its own threads have done anything. One that fails at once must not
                // count as started: Weir would be removed for it.
                std::thread::sleep(Duration::from_secs(2));
                wait_for(p, &s, SERVICE_RUNNING)
            }
        }
    }

    fn stop_service(&self, p: &'static Product) -> Res {
        let Some(s) = unlocked(p, SERVICE_STOP | SERVICE_QUERY_STATUS)? else { return Ok(()) };
        let mut st = SERVICE_STATUS::default();
        match unsafe { ControlService(s.0, SERVICE_CONTROL_STOP, &mut st) } {
            Err(e) if e.code() == ERROR_SERVICE_NOT_ACTIVE.to_hresult() => Ok(()),
            // Already stopping or still starting: the wait below settles it.
            Err(e) if e.code() != ERROR_SERVICE_CANNOT_ACCEPT_CTRL.to_hresult() => Err(fault(format!("The {} service could not be stopped", p.name))(e)),
            _ => wait_for(p, &s, SERVICE_STOPPED),
        }
    }

    fn delete_service(&self, p: &'static Product) -> Res {
        let Some(s) = unlocked(p, DELETE.0)? else { return Ok(()) };
        match unsafe { DeleteService(s.0) } {
            Err(e) if e.code() != ERROR_SERVICE_MARKED_FOR_DELETE.to_hresult() => Err(fault(format!("The {} service could not be removed", p.name))(e)),
            _ => Ok(()),
        }
    }

    fn put_link(&self, link: &Link) -> Res {
        let make = || -> windows::core::Result<()> {
            unsafe {
                // Failure here means COM is already set up differently, which also works.
                let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
                let l: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
                l.SetPath(&HSTRING::from(link.target))?;
                l.SetArguments(&HSTRING::from(link.args))?;
                l.SetIconLocation(&HSTRING::from(link.icon), 0)?;
                if let Some(dir) = link.target.parent() {
                    l.SetWorkingDirectory(&HSTRING::from(dir))?;
                }
                if link.elevated {
                    let d: IShellLinkDataList = l.cast()?;
                    d.SetFlags(d.GetFlags()? | SLDF_RUNAS_USER.0 as u32)?;
                }
                l.cast::<IPersistFile>()?.Save(&HSTRING::from(link.at), true)
            }
        };
        make().map_err(fault("The Start menu entry could not be written"))
    }

    fn has_uninstall_entry(&self, p: &'static Product) -> bool {
        crate::alerts::reg_string(HKEY_LOCAL_MACHINE, p.uninstall_key, "UninstallString").is_some()
    }

    fn put_uninstall_entry(&self, l: &Layout, size_kb: u32) -> Res {
        let set = |name: &str, kind: REG_VALUE_TYPE, data: &[u8]| unsafe {
            RegSetKeyValueW(HKEY_LOCAL_MACHINE, &HSTRING::from(l.product.uninstall_key), &HSTRING::from(name), kind.0, Some(data.as_ptr().cast()), data.len() as u32)
                .ok()
                .map_err(fault("The uninstall entry could not be written"))
        };
        for (name, value) in [
            ("DisplayName", l.product.name.to_string()),
            ("DisplayVersion", env!("CARGO_PKG_VERSION").into()),
            ("Publisher", l.product.name.into()),
            ("DisplayIcon", l.app_exe().display().to_string()),
            ("InstallLocation", l.program.display().to_string()),
            ("UninstallString", format!("\"{}\" --uninstall", l.service_exe().display())),
        ] {
            let bytes: Vec<u8> = wide(value.as_ref()).iter().flat_map(|c| c.to_le_bytes()).collect();
            set(name, REG_SZ, &bytes)?;
        }
        for (name, value) in [("NoModify", 1), ("NoRepair", 1), ("EstimatedSize", size_kb)] {
            set(name, REG_DWORD, &value.to_le_bytes())?;
        }
        Ok(())
    }

    fn delete_uninstall_entry(&self, p: &'static Product) -> Res {
        match unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, &HSTRING::from(p.uninstall_key)) } {
            ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
            e => Err(fault("The uninstall entry could not be removed")(windows::core::Error::from(e))),
        }
    }

    fn sign_in(&self, name: &str) -> Option<String> {
        crate::alerts::reg_string(HKEY_LOCAL_MACHINE, RUN, name)
    }

    fn set_sign_in(&self, name: &'static str, command: Option<&str>) -> Res {
        let r = unsafe {
            match command {
                Some(c) => {
                    let text = wide(c.as_ref());
                    RegSetKeyValueW(HKEY_LOCAL_MACHINE, &HSTRING::from(RUN), &HSTRING::from(name), REG_SZ.0, Some(text.as_ptr().cast()), (text.len() * 2) as u32)
                }
                None => RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, &HSTRING::from(RUN), &HSTRING::from(name)),
            }
        };
        match r {
            ERROR_FILE_NOT_FOUND if command.is_none() => Ok(()),
            r => r.ok().map_err(fault("Opening at sign-in could not be changed")),
        }
    }

    fn hand_filters_to(&self, p: &'static Product) -> Res {
        // A service that has just stopped can hold filters a moment longer.
        let until = Instant::now() + SETTLE;
        loop {
            match crate::wfp::set_owner(p.service) {
                Err(_) if Instant::now() < until => std::thread::sleep(Duration::from_millis(500)),
                r => return r.map_err(fault("The firewall rules could not be handed over")),
            }
        }
    }

    fn delete_at_restart(&self, path: &Path) -> Res {
        unsafe { MoveFileExW(&HSTRING::from(path), PCWSTR::null(), MOVEFILE_DELAY_UNTIL_REBOOT) }.map_err(fault(format!("{} could not be removed", path.display())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::{TempDir, SCHEMA_1};
    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeMap, BTreeSet};

    #[derive(Clone, Copy, PartialEq)]
    enum Fail {
        Never,
        At(usize),
        /// The power goes: nothing after this step runs, no undoing either.
        PowerCut(usize),
        On(&'static str),
    }

    /// Stands in for Windows, checks what must hold at every moment, and fails once where told.
    struct FakeHost {
        fail: Cell<Fail>,
        /// Fail after the step took effect instead of before.
        late: bool,
        log: RefCell<Vec<&'static str>>,
        /// Known services, and whether each runs.
        services: RefCell<BTreeMap<&'static str, bool>>,
        /// Those that start with Windows.
        auto: RefCell<BTreeSet<&'static str>>,
        entries: RefCell<BTreeSet<&'static str>>,
        sign_ins: RefCell<BTreeMap<&'static str, String>>,
        filters_of: Cell<&'static str>,
        user: bool,
    }
    impl Default for FakeHost {
        fn default() -> Self {
            Self { fail: Cell::new(Fail::Never), late: false, log: RefCell::default(), services: RefCell::default(), auto: RefCell::default(), entries: RefCell::default(), sign_ins: RefCell::default(), filters_of: Cell::new(""), user: false }
        }
    }
    impl FakeHost {
        fn with_weir() -> Self {
            let h = Self::default();
            h.services.borrow_mut().insert(WEIR.service, true);
            h.auto.borrow_mut().insert(WEIR.service);
            h.entries.borrow_mut().insert(WEIR.name);
            h.filters_of.set(WEIR.service);
            h
        }
        fn runs(&self, p: &Product) -> Option<bool> {
            self.services.borrow().get(p.service).copied()
        }
        fn state(&self) -> (BTreeMap<&'static str, bool>, BTreeSet<&'static str>, BTreeSet<&'static str>, BTreeMap<&'static str, String>, &'static str) {
            (self.services.borrow().clone(), self.auto.borrow().clone(), self.entries.borrow().clone(), self.sign_ins.borrow().clone(), self.filters_of.get())
        }
        fn step<T>(&self, name: &'static str, late: bool, act: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
            let n = self.log.borrow().len();
            self.log.borrow_mut().push(name);
            let hit = self.fail.get() == Fail::At(n) || self.fail.get() == Fail::On(name);
            if hit {
                self.fail.set(Fail::Never);
            }
            if hit && !late {
                return Err(io::Error::other(format!("{name} failed")));
            }
            let r = act();
            if self.fail.get() == Fail::PowerCut(n) {
                std::panic::resume_unwind(Box::new("power cut"));
            }
            if hit { Err(io::Error::other(format!("{name} failed"))) } else { r }
        }
        fn act<T>(&self, name: &'static str, act: impl FnOnce() -> T) -> Res {
            self.step(name, self.late, || Ok(act())).map(|_| ()).map_err(fault("Fake"))
        }
    }
    impl Host for FakeHost {
        fn elevated(&self) -> bool {
            !self.user
        }
        fn service_running(&self, p: &'static Product) -> Res<Option<bool>> {
            Ok(self.runs(p))
        }
        fn put_service(&self, l: &Layout, auto: bool) -> Res {
            assert!(l.service_exe().exists());
            self.act("put_service", || {
                self.services.borrow_mut().entry(l.product.service).or_insert(false);
                if auto {
                    self.auto.borrow_mut().insert(l.product.service);
                }
            })
        }
        fn start_with_windows(&self, p: &'static Product) -> Res {
            assert_eq!(self.runs(p), Some(true));
            self.act("auto", || self.auto.borrow_mut().insert(p.service))
        }
        fn start_service(&self, p: &'static Product) -> Res {
            assert!(self.services.borrow().iter().all(|(name, r)| !r || *name == p.service), "two services at once");
            assert!(self.filters_of.get().is_empty() || self.filters_of.get() == p.service, "the blocks belong to a service that is not there");
            self.act("start", || self.services.borrow_mut().insert(p.service, true))
        }
        fn stop_service(&self, p: &'static Product) -> Res {
            self.act("stop", || {
                if let Some(runs) = self.services.borrow_mut().get_mut(p.service) {
                    *runs = false;
                }
            })
        }
        fn delete_service(&self, p: &'static Product) -> Res {
            assert_ne!(self.runs(p), Some(true));
            self.act("delete_service", || {
                self.services.borrow_mut().remove(p.service);
                self.auto.borrow_mut().remove(p.service);
            })
        }
        fn put_link(&self, l: &Link) -> Res {
            self.act("link", || fs::write(l.at, "link").unwrap())
        }
        fn has_uninstall_entry(&self, p: &'static Product) -> bool {
            self.entries.borrow().contains(p.name)
        }
        fn put_uninstall_entry(&self, l: &Layout, _: u32) -> Res {
            self.act("entry", || self.entries.borrow_mut().insert(l.product.name))
        }
        fn delete_uninstall_entry(&self, p: &'static Product) -> Res {
            self.act("delete_entry", || self.entries.borrow_mut().remove(p.name))
        }
        fn sign_in(&self, name: &str) -> Option<String> {
            self.sign_ins.borrow().get(name).cloned()
        }
        fn set_sign_in(&self, name: &'static str, command: Option<&str>) -> Res {
            assert_eq!(name, "OrcaWire");
            self.act("sign_in", || match command {
                Some(c) => self.sign_ins.borrow_mut().insert(name, c.into()),
                None => self.sign_ins.borrow_mut().remove(name),
            })
        }
        fn hand_filters_to(&self, p: &'static Product) -> Res {
            assert!(self.services.borrow().values().all(|r| !r));
            self.act("filters", || self.filters_of.set(p.service))
        }
        fn delete_at_restart(&self, _: &Path) -> Res {
            self.act("later", || ())
        }
        // These either happen or do not, so they only fail early.
        fn make_data_dir(&self, l: &Layout) -> Res<bool> {
            self.step("data_dir", false, || Ok(prepare_data_dir(l))).map_err(fault("Fake"))?
        }
        fn make_dir(&self, p: &Path) -> io::Result<()> {
            self.step("program_dir", false, || fs::create_dir(p))
        }
        fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
            self.step("rename", false, || fs::rename(from, to))
        }
        fn copy(&self, from: &mut File, to: &Path) -> io::Result<()> {
            self.step("copy", self.late, || copy_checked(from, to))
        }
        fn write_empty(&self, p: &Path) -> io::Result<()> {
            self.step("mark", self.late, || fs::write(p, ""))
        }
        fn settle_database(&self, p: &Path) -> Res {
            self.step("settle", self.late, || Ok(settle_database(p))).map_err(fault("Fake"))?
        }
    }

    struct Pc {
        t: TempDir,
        l: Layout,
        old: Layout,
        source: PathBuf,
    }

    fn setup(tag: &str) -> Pc {
        let t = TempDir::new(tag);
        let source = t.0.join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join(ORCAWIRE.app_exe), vec![1; 300_000]).unwrap();
        fs::write(source.join(ORCAWIRE.service_exe), vec![2; 10]).unwrap();
        fs::create_dir(t.0.join("menu")).unwrap();
        let (l, old) = (layout(&t, &ORCAWIRE), layout(&t, &WEIR));
        Pc { t, l, old, source }
    }

    /// Tests are not elevated: the owner is this user.
    fn layout(t: &TempDir, product: &'static Product) -> Layout {
        Layout {
            product,
            program: t.0.join(product.name),
            data: t.0.join(format!("{} data", product.name)),
            start_menu: t.0.join("menu"),
            data_sddl: "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;OW)".into(),
            trusted_owner: |_| true,
        }
    }

    fn backups(l: &Layout) -> Vec<PathBuf> {
        let files = fs::read_dir(&l.data).into_iter().flatten().flatten();
        files.filter(|f| f.file_name().to_str().unwrap().starts_with(BACKUP)).map(|f| f.path()).collect()
    }

    /// As Weir leaves it when it is ended while its newest rule is still in the log.
    fn put_weir(pc: &Pc) {
        fs::create_dir(&pc.old.program).unwrap();
        fs::write(pc.old.app_exe(), "app").unwrap();
        fs::write(pc.old.service_exe(), "service").unwrap();
        fs::create_dir(&pc.old.data).unwrap();
        for link in pc.old.links() {
            fs::write(link, "link").unwrap();
        }
        let live = pc.t.0.join("live.db");
        let db = rusqlite::Connection::open(&live).unwrap();
        db.execute_batch(&format!("PRAGMA journal_mode=WAL; {SCHEMA_1} PRAGMA user_version=1; INSERT INTO rule VALUES('first',2,NULL,NULL,0); PRAGMA wal_checkpoint(TRUNCATE); INSERT INTO rule VALUES('last',2,NULL,NULL,0);")).unwrap();
        for (from, to) in database_files(&live).iter().zip(database_files(&pc.old.database())) {
            fs::copy(from, to).unwrap();
        }
        db.close().unwrap();
        fs::remove_file(live).unwrap();
        assert!(fs::metadata(&database_files(&pc.old.database())[1]).unwrap().len() > 0);
    }

    fn rules(l: &Layout) -> Vec<String> {
        let db = rusqlite::Connection::open(l.database()).unwrap();
        let mut q = db.prepare("SELECT k FROM rule").unwrap();
        let rows = q.query_map([], |r| r.get(0)).unwrap();
        rows.map(Result::unwrap).collect()
    }

    fn tree(p: &Path) -> Vec<(String, Vec<u8>)> {
        let mut out = vec![];
        for f in fs::read_dir(p).into_iter().flatten().flatten() {
            let name = f.path().display().to_string();
            if f.path().is_dir() {
                out.push((name, vec![]));
                out.extend(tree(&f.path()));
            } else {
                out.push((name, fs::read(f.path()).unwrap()));
            }
        }
        out.sort();
        out
    }

    fn put(pc: &Pc, h: &FakeHost) -> Result<Done, Failed> {
        install(&pc.l, &pc.old, h, &pc.source)
    }

    #[test]
    fn install_then_uninstall_leaves_nothing() {
        let pc = setup("cycle");
        let before = tree(&pc.t.0);
        let h = FakeHost::default();
        assert_eq!(put(&pc, &h).unwrap(), Done::Clean);
        assert_eq!(h.runs(&ORCAWIRE), Some(true));
        assert!(h.has_uninstall_entry(&ORCAWIRE));
        assert_eq!(fs::read(pc.l.app_exe()).unwrap(), vec![1; 300_000]);
        assert!(pc.l.data.join(MONITOR_MARK).exists() && pc.l.links().iter().all(|p| p.exists()));
        assert_eq!(fs::read_dir(&pc.l.program).unwrap().count(), 2);
        let command = format!("\"{}\" --tray", pc.l.app_exe().display());
        assert_eq!(h.sign_in("OrcaWire").as_ref(), Some(&command));
        let cleared = Cell::new(false);
        uninstall(&pc.l, &pc.old, &h, &|| {
            assert_ne!(h.runs(&ORCAWIRE), Some(true));
            cleared.set(true);
            Ok(())
        })
        .unwrap();
        assert!(cleared.get() && h.runs(&ORCAWIRE).is_none() && !h.has_uninstall_entry(&ORCAWIRE) && h.sign_ins.borrow().is_empty());
        assert_eq!(tree(&pc.t.0), before);
    }

    /// Fails each step in turn, before and after it took effect. `prepare` sets up the PC.
    fn fail_everywhere(tag: &str, prepare: impl Fn(&Pc) -> FakeHost, after_start: impl Fn(&Pc, &FakeHost, Done)) {
        for late in [false, true] {
            let mut undone = 0;
            for n in 0.. {
                let pc = setup(tag);
                let h = FakeHost { late, ..prepare(&pc) };
                h.log.borrow_mut().clear();
                let before = (tree(&pc.t.0), h.state());
                h.fail.set(Fail::At(n));
                let r = put(&pc, &h);
                if h.fail.get() != Fail::Never {
                    after_start(&pc, &h, r.unwrap());
                    assert!(undone > 8, "only {undone} steps were tried");
                    break;
                }
                let step = h.log.borrow()[n];
                match r {
                    Ok(done) => after_start(&pc, &h, done),
                    Err(f) => {
                        undone += 1;
                        assert!(f.failure.undone && f.text.contains("put back"), "{step}: {}", f.text);
                        assert!((tree(&pc.t.0), h.state()) == before, "{step} (late: {late}) left something behind");
                    }
                }
            }
        }
    }

    #[test]
    fn any_failed_step_rolls_back_a_first_install() {
        fail_everywhere("first", |_| FakeHost::default(), |_, h, done| {
            assert_eq!((h.runs(&ORCAWIRE), done), (Some(true), Done::Clean));
        });
    }

    #[test]
    fn a_failed_upgrade_restores_and_restarts_the_old_version() {
        let prepare = |pc: &Pc| {
            let h = FakeHost::default();
            put(pc, &h).unwrap();
            fs::write(pc.l.database(), "history").unwrap();
            fs::remove_file(pc.l.data.join(MONITOR_MARK)).unwrap();
            fs::write(pc.source.join(ORCAWIRE.service_exe), "new").unwrap();
            h.sign_ins.borrow_mut().insert("OrcaWire", "damaged".into()); // Repaired, or put back as found.
            h
        };
        fail_everywhere("upgrade", prepare, |pc, h, done| {
            assert_eq!((h.runs(&ORCAWIRE), done), (Some(true), Done::Clean));
            assert_eq!(fs::read(pc.l.service_exe()).unwrap(), b"new");
            assert_eq!(h.sign_in("OrcaWire"), Some(pc.l.sign_in_command()));
            assert_eq!(fs::read(pc.l.database()).unwrap(), b"history");
            assert_eq!(fs::read_dir(&pc.l.program).unwrap().count(), 2);
        });
    }

    #[test]
    fn a_failed_takeover_puts_weir_back_and_a_finished_one_keeps_its_rules() {
        for data_dir_exists in [false, true] {
            let prepare = |pc: &Pc| {
                put_weir(pc);
                if data_dir_exists {
                    fs::create_dir(&pc.l.data).unwrap();
                }
                FakeHost::with_weir()
            };
            fail_everywhere("takeover", prepare, |pc, h, done| {
                assert_eq!((h.runs(&ORCAWIRE), h.filters_of.get()), (Some(true), ORCAWIRE.service));
                assert_ne!(h.runs(&WEIR), Some(true));
                assert_eq!(rules(&pc.l), ["first", "last"]);
                assert!(pc.l.data.join(MONITOR_MARK).exists());
                assert_eq!(fs::read_dir(&pc.l.data).unwrap().count(), 3, "the database, the mark and the backup");
                assert_eq!(rules(&Layout { data: backups(&pc.l).remove(0), ..layout(&pc.t, &WEIR) }), ["first", "last"]);
                if done == Done::Clean {
                    assert!(h.runs(&WEIR).is_none() && !h.has_uninstall_entry(&WEIR));
                    let mut left: Vec<_> = fs::read_dir(&pc.t.0).unwrap().map(|f| f.unwrap().file_name().into_string().unwrap()).collect();
                    left.sort();
                    assert_eq!(left, ["OrcaWire", "OrcaWire data", "menu", "source"]);
                    assert_eq!(fs::read_dir(&pc.l.start_menu).unwrap().count(), 2);
                } else {
                    assert_eq!(done, Done::OldLeftBehind);
                }
            });
        }
    }

    #[test]
    fn a_power_cut_during_a_takeover_leaves_one_firewall_and_the_next_try_has_the_newest_rules() {
        let mut cuts = 0;
        for n in 0.. {
            let pc = setup("power");
            put_weir(&pc);
            let h = FakeHost::with_weir();
            h.fail.set(Fail::PowerCut(n));
            let cut = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| put(&pc, &h))).is_err();
            h.fail.set(Fail::Never);
            if !cut {
                break;
            }
            cuts += 1;
            let step = h.log.borrow()[n];
            // Windows starts again.
            let auto = h.auto.borrow().clone();
            h.services.borrow_mut().iter_mut().for_each(|(name, runs)| *runs = auto.contains(name));
            let over = auto.contains(ORCAWIRE.service);
            assert!(over || auto.contains(WEIR.service), "nothing starts after {step}");
            // Between these two both do, for as long as it takes to tell Windows.
            assert!(auto.len() == 1 || ["auto", "stop"].contains(&step), "both start after {step}");
            if over {
                assert_eq!(rules(&pc.l), ["first", "last"], "{step}");
                assert!(!pc.l.data.join(IMPORT_MARK).exists());
            } else {
                rusqlite::Connection::open(pc.old.database()).unwrap().execute("INSERT INTO rule VALUES('newer',2,NULL,NULL,0)", []).unwrap();
            }
            put(&pc, &h).unwrap();
            assert_eq!(h.runs(&ORCAWIRE), Some(true));
            assert_eq!((h.auto.borrow().len(), h.runs(&WEIR), h.filters_of.get()), (1, None, ORCAWIRE.service));
            assert_eq!(rules(&pc.l).contains(&"newer".to_string()), !over, "{step}");
        }
        assert!(cuts > 12, "only {cuts} steps");
    }

    #[test]
    fn a_failed_second_takeover_leaves_the_service_starting_with_windows() {
        let pc = setup("again");
        put_weir(&pc);
        let h = FakeHost::with_weir();
        h.fail.set(Fail::On("delete_service"));
        assert_eq!(put(&pc, &h).unwrap(), Done::OldLeftBehind);
        h.fail.set(Fail::On("link"));
        h.entries.borrow_mut().insert(WEIR.name);
        put(&pc, &h).unwrap_err();
        assert!(h.auto.borrow().contains(ORCAWIRE.service) && h.runs(&ORCAWIRE) == Some(true));
    }

    #[test]
    fn rules_the_service_could_not_read_stop_the_takeover() {
        let pc = setup("unreadable");
        put_weir(&pc);
        rusqlite::Connection::open(pc.old.database()).unwrap().execute("UPDATE rule SET rule=9", []).unwrap();
        let h = FakeHost::with_weir();
        let f = put(&pc, &h).unwrap_err();
        assert!(f.failure.reason == Reason::OldData && f.failure.undone, "{}", f.text);
        assert!(pc.old.database().exists() && !pc.l.data.exists() && h.runs(&WEIR) == Some(true));
    }

    #[test]
    fn after_restoring_access_the_next_start_only_watches() {
        let pc = setup("calm");
        start_in_monitor(&pc.l).unwrap();
        assert!(!pc.l.data.exists());
        fs::create_dir(&pc.l.data).unwrap();
        start_in_monitor(&pc.l).unwrap();
        assert!(pc.l.data.join(MONITOR_MARK).exists());
        assert!(start_in_monitor(&Layout { trusted_owner: |_| false, ..pc.l }).is_err());
    }

    #[test]
    fn a_failed_takeover_does_not_start_a_weir_that_was_stopped() {
        let pc = setup("idle");
        put_weir(&pc);
        let h = FakeHost::with_weir();
        h.services.borrow_mut().insert(WEIR.service, false);
        h.fail.set(Fail::On("link"));
        let f = put(&pc, &h).unwrap_err().failure;
        assert_eq!((f.reason, f.undone, h.runs(&WEIR)), (Reason::StartMenu, true, Some(false)));
    }

    #[test]
    fn weir_data_that_cannot_be_moved_stays_and_does_not_stop_the_takeover() {
        let pc = setup("stuck");
        put_weir(&pc);
        let held = File::open(pc.old.database()).unwrap();
        let h = FakeHost::with_weir();
        assert_eq!(put(&pc, &h).unwrap(), Done::OldLeftBehind);
        drop(held);
        assert_eq!((h.runs(&ORCAWIRE), h.runs(&WEIR)), (Some(true), None));
        assert_eq!((rules(&pc.l), rules(&pc.old)), (vec!["first".into(), "last".into()], vec!["first".into(), "last".into()]));
        assert!(backups(&pc.l).is_empty());
    }

    #[test]
    fn a_backup_outlives_a_second_takeover_and_goes_after_30_days_or_with_orcawire() {
        let pc = setup("backup");
        put_weir(&pc);
        let h = FakeHost::with_weir();
        assert_eq!(put(&pc, &h).unwrap(), Done::Clean);
        let first = backups(&pc.l).remove(0);
        let good = tree(&first);
        // The old window installs Weir again, which starts empty.
        fs::create_dir(&pc.old.data).unwrap();
        fs::write(pc.old.database(), "").unwrap();
        h.services.borrow_mut().insert(WEIR.service, false);
        assert_eq!(put(&pc, &h).unwrap(), Done::OldDataKept);
        assert!(tree(&first) == good && rules(&pc.l) == ["first", "last"]);
        // The same once OrcaWire's own database is gone, so the empty one is copied and backed up too.
        fs::remove_file(pc.l.database()).unwrap();
        h.services.borrow_mut().insert(WEIR.service, false);
        h.services.borrow_mut().insert(ORCAWIRE.service, false);
        while unix_now().to_string() <= first.file_name().unwrap().to_str().unwrap()[BACKUP.len()..].to_string() {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(put(&pc, &h).unwrap(), Done::Clean);
        assert!(tree(&first) == good && backups(&pc.l).len() == 2);

        fs::create_dir(pc.l.data.join("weir-backup-notes")).unwrap();
        let made: i64 = first.file_name().unwrap().to_str().unwrap()[BACKUP.len()..].parse().unwrap();
        for early in [0, made - 5, made + BACKUP_KEEP - 1] {
            expire_backups(&pc.l, early);
            assert_eq!(backups(&pc.l).len(), 3);
        }
        expire_backups(&pc.l, made + BACKUP_KEEP);
        assert!(!first.exists());
        expire_backups(&pc.l, i64::MAX);
        assert_eq!(backups(&pc.l), [pc.l.data.join("weir-backup-notes")]);
        assert_eq!(rules(&pc.l).len(), 0);
        uninstall(&pc.l, &pc.old, &h, &|| Ok(())).unwrap();
        assert!(!pc.l.data.exists() && !pc.old.data.exists());
    }

    #[test]
    fn weir_beside_orcawire_is_reported_once_each_time_and_never_touched() {
        let h = FakeHost::default();
        let mut b = Beside::default();
        let set = |state: Option<bool>| match state {
            Some(runs) => drop(h.services.borrow_mut().insert(WEIR.service, runs)),
            None => drop(h.services.borrow_mut().remove(WEIR.service)),
        };
        // The end of a takeover: stopped, then gone.
        for (state, told) in [
            (Some(false), false), (None, false), (None, false),
            (Some(true), true), (Some(true), false), (Some(false), false), (None, false),
            (Some(false), false), (Some(false), true), (Some(true), false),
        ] {
            set(state);
            assert_eq!(b.check(&h).is_some(), told, "{state:?}");
            assert_eq!(h.runs(&WEIR), state);
        }
        assert!(h.log.borrow().is_empty());
    }

    #[test]
    fn two_sets_of_rules_are_never_merged_or_lost() {
        let pc = setup("both");
        put_weir(&pc);
        fs::create_dir(&pc.l.data).unwrap();
        fs::write(pc.l.database(), "own").unwrap();
        let h = FakeHost::with_weir();
        assert_eq!(put(&pc, &h).unwrap(), Done::OldDataKept);
        assert_eq!(fs::read(pc.l.database()).unwrap(), b"own");
        assert_eq!(rules(&pc.old), ["first", "last"]);
        assert!(h.runs(&WEIR).is_none() && !pc.old.program.exists());
    }

    #[test]
    fn weir_data_that_is_busy_or_damaged_stops_the_takeover() {
        let pc = setup("bad");
        put_weir(&pc);
        let [db, log, index] = database_files(&pc.old.database());
        let h = FakeHost::with_weir();
        let check = |windows| {
            let before = (tree(&pc.t.0), h.state());
            let f = put(&pc, &h).unwrap_err();
            assert_eq!(f.failure, Failure { reason: Reason::OldData, windows, undone: true }, "{}", f.text);
            before
        };
        for file in [&db, &log] {
            let writer = OpenOptions::new().append(true).open(file).unwrap();
            check(ERROR_SHARING_VIOLATION.0 as u16);
            drop(writer);
        }
        fs::remove_file(log).unwrap();
        fs::remove_file(index).unwrap();
        fs::write(&db, vec![7; 9_000]).unwrap();
        let before = check(0);
        assert!((tree(&pc.t.0), h.state()) == before);
    }

    #[test]
    fn a_folder_called_weir_is_not_weir() {
        let pc = setup("decoy");
        fs::create_dir(&pc.old.data).unwrap();
        fs::write(pc.old.database(), "planted").unwrap();
        let h = FakeHost::default();
        assert_eq!(put(&pc, &h).unwrap(), Done::Clean);
        assert!(!pc.l.database().exists() && pc.old.database().exists());
        let distrusted = Layout { trusted_owner: |_| false, ..pc.old };
        uninstall(&pc.l, &distrusted, &h, &|| Ok(())).unwrap();
        assert!(distrusted.database().exists() && !pc.l.data.exists());
    }

    #[test]
    fn weir_data_another_user_made_is_refused() {
        let mut pc = setup("stranger");
        put_weir(&pc);
        pc.old.trusted_owner = |_| false;
        let h = FakeHost::with_weir();
        let before = tree(&pc.t.0);
        let f = put(&pc, &h).unwrap_err();
        assert!(f.failure.reason == Reason::OldData && f.text.contains("not created by Weir"), "{}", f.text);
        assert!(tree(&pc.t.0) == before && h.runs(&WEIR) == Some(true));
    }

    /// The old window may be open. It is a real running program here.
    #[test]
    fn an_open_weir_window_is_left_running_and_its_file_goes_at_the_next_restart() {
        let pc = setup("window");
        put_weir(&pc);
        fs::copy(r"C:\Windows\System32\cmd.exe", pc.old.app_exe()).unwrap();
        let mut window = std::process::Command::new(pc.old.app_exe()).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null()).spawn().unwrap();
        let h = FakeHost::with_weir();
        let done = put(&pc, &h);
        let alive = window.try_wait().unwrap().is_none();
        let left: Vec<_> = fs::read_dir(&pc.old.program).unwrap().map(|f| f.unwrap().path()).collect();
        window.kill().unwrap();
        window.wait().unwrap();
        assert_eq!(done.unwrap(), Done::Clean);
        assert!(alive);
        assert_eq!(left, [aside(&pc.old.app_exe())]);
        assert_eq!(h.log.borrow().iter().filter(|s| **s == "later").count(), 2);
    }

    #[test]
    fn uninstalling_removes_what_is_left_of_weir() {
        let pc = setup("sweep");
        let before = tree(&pc.t.0);
        let h = FakeHost::default();
        put(&pc, &h).unwrap();
        put_weir(&pc);
        h.services.borrow_mut().insert(WEIR.service, true);
        h.entries.borrow_mut().insert(WEIR.name);
        uninstall(&pc.l, &pc.old, &h, &|| Ok(())).unwrap();
        assert!(h.services.borrow().is_empty() && h.entries.borrow().is_empty());
        assert_eq!(tree(&pc.t.0), before);
    }

    #[test]
    fn missing_rights_or_files_change_nothing() {
        let pc = setup("missing");
        put_weir(&pc);
        let before = tree(&pc.t.0);
        let user = FakeHost { user: true, ..FakeHost::with_weir() };
        assert_eq!(put(&pc, &user).unwrap_err().failure.reason, Reason::Rights);
        assert!(uninstall(&pc.l, &pc.old, &user, &|| Ok(())).is_err() && recover(&user, &|| Ok(())).is_err());
        assert_eq!(tree(&pc.t.0), before);
        fs::remove_file(pc.source.join(ORCAWIRE.service_exe)).unwrap();
        let before = tree(&pc.t.0);
        let h = FakeHost::with_weir();
        let f = put(&pc, &h).unwrap_err().failure;
        assert_eq!((f.reason, f.windows), (Reason::Source, ERROR_FILE_NOT_FOUND.0 as u16));
        assert_eq!(tree(&pc.t.0), before);
        assert!(h.log.borrow().is_empty());
    }

    #[test]
    fn a_planted_data_folder_is_refused() {
        let mut pc = setup("planted");
        let h = FakeHost::default();
        // A junction needs no rights to create, which is what makes it the likely attack.
        let elsewhere = pc.t.0.join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::write(elsewhere.join("keep"), "x").unwrap();
        let made = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&pc.l.data).arg(&elsewhere).output().unwrap();
        assert!(made.status.success());
        assert!(put(&pc, &h).unwrap_err().text.contains("link"));
        uninstall(&pc.l, &pc.old, &h, &|| Ok(())).unwrap_err();
        assert!(elsewhere.join("keep").exists());
        fs::remove_dir(&pc.l.data).unwrap();
        // An ordinary folder that a normal user made first.
        fs::create_dir(&pc.l.data).unwrap();
        pc.l.trusted_owner = |s| unsafe { IsWellKnownSid(s, WinLocalSystemSid).as_bool() };
        assert!(put(&pc, &h).unwrap_err().text.contains("not created by OrcaWire"));
        assert!(pc.l.data.exists() && !pc.l.program.exists());
    }

    #[test]
    fn a_file_in_use_is_left_for_the_next_restart() {
        let pc = setup("busy");
        let h = FakeHost::default();
        put(&pc, &h).unwrap();
        let held = OpenOptions::new().read(true).share_mode(1).open(pc.l.service_exe()).unwrap();
        uninstall(&pc.l, &pc.old, &h, &|| Ok(())).unwrap();
        assert_eq!(h.log.borrow().iter().filter(|s| **s == "later").count(), 2);
        drop(held);
    }

    #[test]
    fn filters_are_removed_even_if_the_service_will_not_stop() {
        let h = FakeHost::with_weir();
        h.fail.set(Fail::On("stop"));
        let cleared = Cell::new(false);
        assert!(recover(&h, &|| { cleared.set(true); Ok(()) }).is_err());
        assert!(cleared.get());
        assert_eq!(h.runs(&WEIR), Some(false));
    }

    /// The real shortcut code, into a temporary folder.
    /// The real service manager, with a service of its own that never starts.
    #[test]
    #[ignore = "needs administrator rights; registers and removes the service orcawire-locktest"]
    fn live_lock_refuses_the_usual_commands_and_is_repaired() {
        static P: Product = Product { name: "OrcaWire lock test", service: "orcawire-locktest", sign_in: None, ..ORCAWIRE };
        let t = TempDir::new("lock");
        let l = Layout { product: &P, program: t.0.clone(), ..Layout::of(&ORCAWIRE).unwrap() };
        struct Remove;
        impl Drop for Remove {
            fn drop(&mut self) {
                WindowsHost.delete_service(&P).unwrap();
            }
        }
        WindowsHost.put_service(&l, true).unwrap();
        let _remove = Remove;
        let sc = |args: &[&str]| std::process::Command::new(r"C:\Windows\System32\sc.exe").args(args).output().unwrap().status.code();
        WindowsHost.lock(&l).unwrap();
        const DENIED: Option<i32> = Some(5);
        assert_eq!(sc(&["stop", P.service]), DENIED);
        assert_eq!(sc(&["config", P.service, "start=", "disabled"]), DENIED);
        assert_eq!(sc(&["failure", P.service, "reset=", "0", "actions=", ""]), DENIED);
        assert_eq!(sc(&["delete", P.service]), DENIED);
        assert_eq!(sc(&["query", P.service]), Some(0));
        assert!(WindowsHost.secure(&l).unwrap().is_empty());
        // Past the lock, straight in the registry.
        let key = HSTRING::from(format!(r"SYSTEM\CurrentControlSet\Services\{}", P.service));
        unsafe { RegSetKeyValueW(HKEY_LOCAL_MACHINE, &key, w!("Start"), REG_DWORD.0, Some((&4u32 as *const u32).cast()), 4) }.ok().unwrap();
        // The service manager keeps its own copy, which is what counts until the next start of Windows.
        let start = || {
            let (mut v, mut n) = (0u32, 4u32);
            unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, &key, w!("Start"), RRF_RT_REG_DWORD, None, Some((&mut v as *mut u32).cast()), Some(&mut n)) }.ok().unwrap();
            v
        };
        assert_eq!(start(), 4);
        assert_eq!(WindowsHost.secure(&l).unwrap(), ["how OrcaWire's service starts"]);
        assert_eq!(start(), 2);
        assert_eq!(sc(&["stop", P.service]), DENIED, "locked again");
        // `_remove` shows that OrcaWire's own way in still works.
    }

    /// A locked service keeps everyone from stopping it, and lets its own uninstaller take the lock off.
    #[test]
    fn the_locked_list_only_leaves_out_what_ends_or_changes_the_service() {
        let of = |sddl: &str| access_text(Descriptor::parse(sddl).unwrap().0).unwrap();
        let (locked, open) = (of(SERVICE_LOCKED), of(SERVICE_OPEN));
        let rights = |list: &str, who: &str| {
            let line = list.split('(').find(|l| l.ends_with(&format!(";;;{who})"))).unwrap().to_string();
            let codes = line.split(';').nth(2).unwrap().to_string();
            codes.as_bytes().chunks(2).map(|c| String::from_utf8(c.to_vec()).unwrap()).collect::<BTreeSet<_>>()
        };
        for who in ["SY", "BA", "IU", "SU"] {
            let have = rights(&locked, who);
            for gone in ["WP", "DT", "DC", "SD"] {
                assert!(!have.contains(gone), "{who} {gone}");
            }
            assert!(have.contains("LC") && have.contains("RC"));
        }
        assert!(rights(&locked, "BA").contains("WD") && rights(&locked, "BA").contains("RP"));
        assert!(["WP", "DT", "DC", "SD"].iter().all(|r| rights(&open, "BA").contains(*r)));
    }

    #[test]
    fn shortcuts_are_written() {
        let pc = setup("links");
        let at = pc.t.0.join("a.lnk");
        let exe = pc.source.join(ORCAWIRE.service_exe);
        WindowsHost.put_link(&Link { at: &at, target: &exe, args: "--recover", icon: &exe, elevated: true }).unwrap();
        let b = fs::read(&at).unwrap();
        let flags = u32::from_le_bytes(b[20..24].try_into().unwrap());
        assert_ne!(flags & SLDF_RUNAS_USER.0 as u32, 0);
    }
}
