//! Undoes changes to the PC when the user asks for it.
//!
//! What to do comes from a row OrcaWire wrote itself. Nothing is touched that no longer is what the row says, and
//! what belongs to a user is done with that user's rights, as they may have put a link in its place.
use crate::changes::{short, Row};
use crate::engine::{Undone, Undoer};
use crate::identity::path_key;
use crate::watch::{as_user, common_startup, shown, user, Key, User, ROOTS, SERVICES};
use orcawire_proto::{service_starts, Area, Change, Fix, How};
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use windows::core::{Owned, BSTR, HSTRING, PCWSTR};
use windows::Win32::Foundation::*;
use windows::Win32::Security::{GetTokenInformation, TokenElevationType, TokenElevationTypeFull, TokenElevationTypeLimited, TOKEN_ELEVATION_TYPE};
use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT};
use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED};
use windows::Win32::System::Registry::*;
use windows::Win32::System::Services::*;
use windows::Win32::System::TaskScheduler::{ITaskService, TaskScheduler};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::UI::Shell::IsUserAnAdmin;

/// How many can be taken back, and how large a file may be for that.
const BACKS: usize = 20;
const MAX_FILE: u64 = 4 << 20;
/// Time for a service to start or stop.
const PATIENCE: Duration = Duration::from_secs(15);

const GONE: &str = "It isn't there any more.";
const DIFFERENT: &str = "It has changed since, so OrcaWire left it alone.";
const DENIED: &str = "Windows didn't allow it.";
const NEEDED: &str = "Windows or OrcaWire needs this service, so OrcaWire leaves it alone.";

/// Without these the firewall, sign-in or the service manager itself would go down.
const NEVER: [&str; 16] = [
    "orcawire-service", "weir-service", "bfe", "mpssvc", "rpcss", "rpceptmapper", "dcomlaunch", "lsm", "samss", "eventlog", "windefend", "wscsvc", "securityhealthservice", "schedule", "profsvc", "power",
];

type Res<T = ()> = Result<T, String>;

fn said(e: windows::core::Error) -> String {
    let code = WIN32_ERROR::from_error(&e).unwrap_or(ERROR_SUCCESS);
    match code {
        ERROR_ACCESS_DENIED => DENIED.into(),
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_SERVICE_DOES_NOT_EXIST | ERROR_KEY_DELETED | ERROR_SERVICE_MARKED_FOR_DELETE => GONE.into(),
        ERROR_SERVICE_DISABLED => "The service is turned off, so it can't start.".into(),
        ERROR_DEPENDENT_SERVICES_RUNNING => "Other services that are running need it.".into(),
        ERROR_INVALID_SERVICE_CONTROL | ERROR_SERVICE_CANNOT_ACCEPT_CTRL => "The service doesn't let itself be stopped.".into(),
        _ => format!("Windows couldn't do it. ({})", e.message().trim_end()),
    }
}

/// How to take one back.
enum Back {
    /// Write this, if what is there now is `now`.
    Value { owner: Option<String>, path: String, name: String, old: (u32, Vec<u8>), now: Option<(u32, Vec<u8>)> },
    File(PathBuf, Vec<u8>),
    Task(String),
    Service { name: String, start: Option<u32>, run: Option<bool> },
}

#[derive(Default)]
pub struct Undo {
    /// With the change and the user who had it undone.
    backs: VecDeque<(i64, String, Back)>,
}

impl Undoer for Undo {
    fn run(&mut self, row: &Row, how: How) -> Res<Undone> {
        let c = &row.change;
        let fix = Change { undone: false, ..c.clone() }.fix().ok_or("This can't be undone.")?;
        if let How::Done(_) = how {
            return if fix.by_window() { Ok(Undone::default()) } else { Err("This can't be undone.".into()) };
        }
        let u = user().ok_or("Nobody is signed in at this PC.")?;
        if !row.shown_to(Some(&u.sid)) || fix.by_window() {
            return Err("This can't be undone.".into());
        }
        if row.owner.is_none() && !administrator(&u) {
            return Err("It concerns everyone who uses this PC. Only an administrator can undo it.".into());
        }
        if how == How::Back {
            let i = self.backs.iter().position(|(id, sid, _)| *id == c.id && *sid == u.sid).ok_or("This can't be taken back any more.")?;
            put_back(&self.backs[i].2, &u)?;
            self.backs.remove(i);
            return Ok(Undone::default());
        }
        if c.undone {
            return Err("It is undone already.".into());
        }
        let (back, note) = undo(c, fix, row.owner.as_deref(), &u)?;
        self.backs.retain(|b| b.0 != c.id);
        self.backs.push_back((c.id, u.sid.clone(), back));
        if self.backs.len() > BACKS {
            self.backs.pop_front();
        }
        Ok(Undone { back: true, note: note.map(Into::into) })
    }
}

/// Also one who works without the rights until Windows asks, which the token alone says.
fn administrator(u: &User) -> bool {
    // SAFETY: takes nothing. It looks at the rights the thread has at the moment.
    split(*u.token) || as_user(u, || unsafe { IsUserAnAdmin() }.as_bool()).unwrap_or(false)
}

/// Whether the token is one of the two an administrator gets at sign-in.
fn split(token: HANDLE) -> bool {
    let (mut kind, mut n) = (TOKEN_ELEVATION_TYPE::default(), 0);
    // SAFETY: fills a local of the size Windows is told.
    unsafe { GetTokenInformation(token, TokenElevationType, Some((&raw mut kind).cast()), size_of_val(&kind) as u32, &mut n) }.is_ok()
        && (kind == TokenElevationTypeFull || kind == TokenElevationTypeLimited)
}

fn undo(c: &Change, fix: Fix, owner: Option<&str>, u: &User) -> Res<(Back, Option<&'static str>)> {
    let service = || c.place.get(..5 + SERVICES.len() + 1).filter(|p| p.eq_ignore_ascii_case(&format!(r"HKLM\{SERVICES}\"))).map(|p| c.place[p.len()..].to_string()).ok_or(GONE);
    let all = |b| Ok((b, None));
    match fix {
        Fix::Value | Fix::Number | Fix::Certificate => {
            let (_, path) = c.place.split_once('\\').ok_or(GONE)?;
            match owner {
                Some(sid) => as_user(u, || value(c, fix, Some(sid), path)).ok_or(DENIED)?.and_then(all),
                None => value(c, fix, None, path).and_then(all),
            }
        }
        Fix::Task => {
            let name = c.place.split_once('\\').ok_or(GONE)?.1;
            if !task(name, false)? {
                return Err("The task is turned off already.".into());
            }
            all(Back::Task(name.into()))
        }
        Fix::StartupFile => startup_file(Path::new(&c.place), &common_startup()).and_then(all),
        Fix::ServiceOff => service_off(&service()?),
        Fix::ServiceStart => {
            let (name, (before, after)) = (service()?, service_starts(c).ok_or(DIFFERENT)?);
            let s = Service::open(&name, SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG)?;
            let (kind, start) = s.config()?;
            if start != after || kind & 0xb != 0 {
                return Err(DIFFERENT.into());
            }
            if before == SERVICE_DISABLED.0 && NEVER.contains(&name.to_lowercase().as_str()) {
                return Err(NEEDED.into());
            }
            s.set_start(before)?;
            all(Back::Service { name, start: Some(after), run: None })
        }
        Fix::StartService | Fix::StopService => {
            let (name, on) = (service()?, fix == Fix::StartService);
            run(&name, on)?;
            all(Back::Service { name, start: None, run: Some(!on) })
        }
        Fix::Recycle | Fix::MoveBack | Fix::Restore => Err("This can't be undone.".into()),
    }
}

fn put_back(b: &Back, u: &User) -> Res {
    match b {
        Back::Value { owner, path, name, old, now } => {
            let write = || {
                let k = match now {
                    Some(_) => open(owner.as_deref(), path)?,
                    None => create(owner.as_deref(), path)?,
                };
                if read(&k, name) != *now {
                    return Err(DIFFERENT.to_string());
                }
                set(&k, name, old)
            };
            if owner.is_some() { as_user(u, write).ok_or(DENIED)? } else { write() }
        }
        Back::File(path, data) => std::fs::OpenOptions::new().write(true).create_new(true).open(path).and_then(|mut f| f.write_all(data)).map_err(|e| said(e.into())),
        Back::Task(name) => task(name, true).map(|_| ()),
        Back::Service { name, start, run: on } => {
            if let Some(start) = start {
                Service::open(name, SERVICE_CHANGE_CONFIG)?.set_start(*start)?;
            }
            on.map_or(Ok(()), |on| run(name, on))
        }
    }
}

// ---- Registry ----

fn at(owner: Option<&str>, path: &str) -> (HKEY, HSTRING) {
    match owner {
        Some(sid) => (HKEY_USERS, HSTRING::from(format!(r"{sid}\{path}"))),
        None => (HKEY_LOCAL_MACHINE, HSTRING::from(path)),
    }
}

fn open(owner: Option<&str>, path: &str) -> Res<Key> {
    let ((root, path), mut k) = (at(owner, path), HKEY::default());
    // SAFETY: `k` is a live local, and `Key` closes it.
    unsafe { RegOpenKeyExW(root, &path, None, KEY_READ | KEY_SET_VALUE, &mut k) }.ok().map_err(said)?;
    Ok(Key::owned(k))
}

fn create(owner: Option<&str>, path: &str) -> Res<Key> {
    let ((root, path), mut k) = (at(owner, path), HKEY::default());
    // SAFETY: as in `open`.
    unsafe { RegCreateKeyExW(root, &path, None, None, REG_OPTION_NON_VOLATILE, KEY_READ | KEY_SET_VALUE, None, &mut k, None) }.ok().map_err(said)?;
    Ok(Key::owned(k))
}

fn set(k: &Key, name: &str, (kind, data): &(u32, Vec<u8>)) -> Res {
    // SAFETY: the data carries its own length.
    unsafe { RegSetValueExW(k.raw(), &HSTRING::from(name), None, REG_VALUE_TYPE(*kind), Some(data)) }.ok().map_err(said)
}

fn read(k: &Key, name: &str) -> Option<(u32, Vec<u8>)> {
    all(k).ok()?.into_iter().find(|v| v.0.eq_ignore_ascii_case(name)).map(|(_, kind, data)| (kind, data))
}

fn all(k: &Key) -> Res<Vec<(String, u32, Vec<u8>)>> {
    k.values(&[], &mut (8 << 20)).map_err(|e| said(e.into()))
}

fn value(c: &Change, fix: Fix, owner: Option<&str>, path: &str) -> Res<Back> {
    let k = open(owner, path)?;
    let back = |name: &str, old, now| Back::Value { owner: owner.map(Into::into), path: path.into(), name: name.into(), old, now };
    if fix == Fix::Certificate {
        // The key is the certificate.
        let known = path.rsplit_once('\\').is_some_and(|(folder, id)| folder.eq_ignore_ascii_case(ROOTS) && id.bytes().all(|b| b.is_ascii_hexdigit()));
        let old = read(&k, "Blob").filter(|_| known && owner.is_none()).ok_or(DIFFERENT)?;
        drop(k);
        // SAFETY: the text lives through the call.
        unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, &HSTRING::from(path)) }.ok().map_err(said)?;
        return Ok(back("Blob", old, None));
    }
    // The row has the name as it is shown, which may leave out what would disguise it.
    let wanted = |name: &str| if name.is_empty() { c.what == "(default)" } else { short(name) == c.what };
    let mut found = all(&k)?.into_iter().filter(|v| wanted(&v.0));
    let (Some((name, kind, data)), None) = (found.next(), found.next()) else { return Err(GONE.into()) };
    let after = c.after.as_deref().unwrap_or_default();
    // Something under this name in startup is what the user wants gone, whatever it runs by now.
    if c.area != Area::Startup && shown(c.area, &c.place, &name, kind, &data) != after {
        return Err(DIFFERENT.into());
    }
    if fix == Fix::Number {
        let before: u32 = c.before.as_deref().and_then(|b| b.parse().ok()).ok_or(DIFFERENT)?;
        if kind != REG_DWORD.0 {
            return Err(DIFFERENT.into());
        }
        let new = (kind, before.to_le_bytes().to_vec());
        set(&k, &name, &new)?;
        return Ok(back(&name, (kind, data), Some(new)));
    }
    // SAFETY: the text lives through the call.
    unsafe { RegDeleteValueW(k.raw(), &HSTRING::from(name.as_str())) }.ok().map_err(said)?;
    Ok(back(&name, (kind, data), None))
}

// ---- Startup ----

/// Only administrators can put something into this folder, so nobody can aim this at another file.
fn startup_file(path: &Path, folder: &Path) -> Res<Back> {
    let key = |p: &Path| path_key(&p.to_string_lossy());
    if path.parent().map(key) != Some(key(folder)) {
        return Err(GONE.into());
    }
    let err = |e: std::io::Error| said(e.into());
    let f = std::fs::OpenOptions::new().read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0).open(path).map_err(err)?;
    let m = f.metadata().map_err(err)?;
    if m.file_attributes() & (FILE_ATTRIBUTE_DIRECTORY.0 | FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 || m.len() > MAX_FILE {
        return Err("It is too large to be put back, so OrcaWire left it alone. Delete it in File Explorer.".into());
    }
    let mut data = vec![];
    f.take(MAX_FILE).read_to_end(&mut data).map_err(err)?;
    std::fs::remove_file(path).map_err(err)?;
    Ok(Back::File(path.into(), data))
}

/// False when it was like that already.
fn task(name: &str, on: bool) -> Res<bool> {
    struct Com;
    impl Drop for Com {
        fn drop(&mut self) {
            // SAFETY: pairs with the call below, on the same thread, after everything made in between is gone.
            unsafe { CoUninitialize() };
        }
    }
    // SAFETY: plain COM calls. What they return is released before `_com`.
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok().map_err(said)?;
        let _com = Com;
        let s: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER).map_err(said)?;
        let none = VARIANT::default();
        s.Connect(&none, &none, &none, &none).map_err(said)?;
        let t = s.GetFolder(&BSTR::from(r"\")).and_then(|f| f.GetTask(&BSTR::from(name))).map_err(said)?;
        if t.Enabled().map_err(said)?.as_bool() == on {
            return Ok(false);
        }
        t.SetEnabled(if on { VARIANT_TRUE } else { VARIANT_FALSE }).map_err(said)?;
    }
    Ok(true)
}

// ---- Services ----

struct Service(Owned<SC_HANDLE>);

impl Service {
    fn open(name: &str, access: u32) -> Res<Self> {
        // SAFETY: both handles are closed once, by `Owned`.
        unsafe {
            let m = Owned::new(OpenSCManagerW(None, None, SC_MANAGER_CONNECT).map_err(said)?);
            OpenServiceW(*m, &HSTRING::from(name), access).map(|s| Self(Owned::new(s))).map_err(said)
        }
    }

    /// Its type and how it starts.
    fn config(&self) -> Res<(u32, u32)> {
        let (mut b, mut n) = (vec![0u64; 1_024], 0);
        // SAFETY: the buffer is aligned for the record and as large as Windows is told, and is as much as it ever needs.
        unsafe {
            QueryServiceConfigW(*self.0, Some(b.as_mut_ptr().cast()), 8 * b.len() as u32, &mut n).map_err(said)?;
            let c = &*b.as_ptr().cast::<QUERY_SERVICE_CONFIGW>();
            Ok((c.dwServiceType.0, c.dwStartType.0))
        }
    }

    fn set_start(&self, start: u32) -> Res {
        let no = PCWSTR::null();
        // SAFETY: changes the start type and nothing else.
        unsafe { ChangeServiceConfigW(*self.0, ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE), SERVICE_START_TYPE(start), SERVICE_ERROR(SERVICE_NO_CHANGE), no, no, None, no, no, no, no) }.map_err(said)
    }

    fn state(&self) -> Res<SERVICE_STATUS_CURRENT_STATE> {
        let mut s = SERVICE_STATUS::default();
        // SAFETY: fills a struct we own.
        unsafe { QueryServiceStatus(*self.0, &mut s) }.map_err(said)?;
        Ok(s.dwCurrentState)
    }

    fn wait(&self, want: SERVICE_STATUS_CURRENT_STATE) -> Res {
        let until = Instant::now() + PATIENCE;
        while self.state()? != want {
            if Instant::now() > until {
                return Err("The service didn't answer in time.".into());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    }

    fn stop(&self) -> Res {
        let mut s = SERVICE_STATUS::default();
        // SAFETY: fills a struct we own.
        unsafe { ControlService(*self.0, SERVICE_CONTROL_STOP, &mut s) }.map_err(said)?;
        self.wait(SERVICE_STOPPED)
    }
}

fn run(name: &str, on: bool) -> Res {
    if !on && NEVER.contains(&name.to_lowercase().as_str()) {
        return Err(NEEDED.into());
    }
    let s = Service::open(name, SERVICE_QUERY_STATUS | if on { SERVICE_START } else { SERVICE_STOP })?;
    match (s.state()?, on) {
        (SERVICE_STOPPED, false) => Err("The service isn't running any more.".into()),
        (SERVICE_STOPPED, true) => {
            // SAFETY: the handle is open.
            unsafe { StartServiceW(*s.0, None) }.map_err(said)?;
            s.wait(SERVICE_RUNNING)
        }
        (_, true) => Err("The service is running again already.".into()),
        (_, false) => s.stop(),
    }
}

fn service_off(name: &str) -> Res<(Back, Option<&'static str>)> {
    if NEVER.contains(&name.to_lowercase().as_str()) {
        return Err(NEEDED.into());
    }
    let s = Service::open(name, SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG | SERVICE_QUERY_STATUS | SERVICE_STOP)?;
    let (kind, start) = s.config()?;
    // Without a driver a device may not work, or Windows not start.
    if kind & 0xb != 0 {
        return Err("It is a driver, so OrcaWire leaves it alone.".into());
    }
    if start == SERVICE_DISABLED.0 {
        return Err("The service is turned off already.".into());
    }
    s.set_start(SERVICE_DISABLED.0)?;
    let ran = s.state()? != SERVICE_STOPPED;
    let stopped = !ran || s.stop().is_ok();
    let back = Back::Service { name: name.into(), start: Some(start), run: (ran && stopped).then_some(true) };
    Ok((back, (!stopped).then_some("It can't be stopped now, so it runs until you restart your PC.")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::user_of;
    use crate::store::tests::TempDir;
    use orcawire_proto::{Action, Actor};
    use windows::Win32::Security::TOKEN_QUERY;
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// A key of this test, below the user's own.
    struct TestKey(String, String);
    impl TestKey {
        fn new(tag: &str) -> Self {
            let sid = unsafe {
                let mut t = Owned::new(HANDLE::default());
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut *t).unwrap();
                user_of(*t).unwrap()
            };
            let path = format!(r"Software\OrcaWireTest-{}-{tag}", std::process::id());
            create(Some(&sid), &path).unwrap();
            Self(sid, path)
        }
        fn key(&self) -> Key {
            open(Some(&self.0), &self.1).unwrap()
        }
        fn undo(&self, c: &Change) -> Res<Back> {
            value(c, c.fix().unwrap(), Some(&self.0), &self.1)
        }
    }
    impl Drop for TestKey {
        fn drop(&mut self) {
            let _ = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, &HSTRING::from(self.1.as_str())) };
        }
    }

    fn change(area: Area, action: Action, what: &str, place: &str, before: Option<&str>, after: &str) -> Change {
        Change {
            id: 1, first: 0, last: 0, count: 1, area, action, what: what.into(), place: place.into(), before: before.map(Into::into), after: Some(after.into()),
            actor: Actor::Unknown, earlier: false, many: false, undone: false,
        }
    }

    fn text(s: &str) -> (u32, Vec<u8>) {
        (1, s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect())
    }

    /// Takes it back without the rights of a user, which a test does not have to give.
    fn again(b: Back) -> Res {
        let Back::Value { owner, path, name, old, now } = b else { panic!() };
        let k = open(owner.as_deref(), &path)?;
        if read(&k, &name) != now { Err(DIFFERENT.into()) } else { set(&k, &name, &old) }
    }

    #[test]
    fn a_startup_entry_goes_and_comes_back_whole() {
        let t = TestKey::new("run");
        let (ours, other) = (text(r#""C:\a b\agent.exe" --key=1"#), text("other.exe"));
        set(&t.key(), "Agent", &ours).unwrap();
        set(&t.key(), "Other", &other).unwrap();
        let c = change(Area::Startup, Action::Added, "Agent", r"HKCU\Run", None, r"C:\a b\agent.exe (with arguments)");
        let back = t.undo(&c).unwrap();
        assert_eq!((read(&t.key(), "Agent"), read(&t.key(), "Other")), (None, Some(other)));
        assert_eq!(t.undo(&c).err().unwrap(), GONE);
        again(back).unwrap();
        assert_eq!(read(&t.key(), "Agent"), Some(ours));
    }

    #[test]
    fn a_setting_is_changed_only_while_it_is_what_the_row_says() {
        let t = TestKey::new("number");
        let dword = |n: u32| (4, n.to_le_bytes().to_vec());
        set(&t.key(), "EnableLUA", &dword(0)).unwrap();
        let c = change(Area::Registry, Action::Changed, "EnableLUA", r"HKCU\x", Some("1"), "0");
        let back = t.undo(&c).unwrap();
        assert_eq!(read(&t.key(), "EnableLUA"), Some(dword(1)));
        assert_eq!(t.undo(&c).err().unwrap(), DIFFERENT);
        again(back).unwrap();
        assert_eq!(read(&t.key(), "EnableLUA"), Some(dword(0)));
        // The same digits as text are not the same setting.
        set(&t.key(), "EnableLUA", &text("0")).unwrap();
        assert_eq!(t.undo(&c).err().unwrap(), DIFFERENT);
        let added = change(Area::Registry, Action::Added, "(default)", r"HKCU\x", None, "a");
        set(&t.key(), "", &text("b")).unwrap();
        assert_eq!(t.undo(&added).err().unwrap(), DIFFERENT);
        set(&t.key(), "", &text("a")).unwrap();
        t.undo(&added).unwrap();
        assert_eq!(read(&t.key(), ""), None);
        // Outside the place for root certificates nothing counts as one.
        let root = change(Area::Registry, Action::Added, "Trusted root certificate", r"HKCU\SystemCertificates\ROOT\Certificates\AB", None, "");
        set(&t.key(), "Blob", &(3, vec![1])).unwrap();
        assert_eq!((t.undo(&root).err().unwrap(), read(&t.key(), "Blob")), (DIFFERENT.into(), Some((3, vec![1]))));
    }

    #[test]
    fn two_names_that_look_the_same_are_left_alone() {
        let t = TestKey::new("names");
        set(&t.key(), "Agent", &text("a")).unwrap();
        set(&t.key(), "Ag\u{200b}ent", &text("b")).unwrap();
        assert_eq!(t.undo(&change(Area::Startup, Action::Added, "Agent", r"HKCU\Run", None, "a")).err().unwrap(), GONE);
    }

    #[test]
    fn a_startup_file_goes_only_from_its_folder() {
        let (dir, file) = (TempDir::new("undo-startup"), "Kiln.lnk");
        let (folder, path) = (dir.0.join("Startup"), dir.0.join("Startup").join(file));
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(&path, "link").unwrap();
        std::fs::write(dir.0.join(file), "mine").unwrap();
        assert!(startup_file(&dir.0.join(file), &folder).is_err());
        assert!(startup_file(&folder.join("..").join(file), &folder).is_err());
        let Ok(Back::File(p, data)) = startup_file(&path, &folder) else { panic!() };
        assert!((&p, &data[..]) == (&path, b"link") && !path.exists() && dir.0.join(file).exists());
        std::fs::write(&path, vec![0; MAX_FILE as usize + 1]).unwrap();
        assert!(startup_file(&path, &folder).is_err() && path.exists());
    }

    #[test]
    fn an_administrator_is_known_without_the_rights() {
        let groups = std::process::Command::new("whoami.exe").arg("/groups").output().unwrap().stdout;
        let member = String::from_utf8_lossy(&groups).contains("S-1-5-32-544");
        let known = unsafe {
            let mut t = Owned::new(HANDLE::default());
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut *t).unwrap();
            split(*t) || IsUserAnAdmin().as_bool()
        };
        assert_eq!(known, member);
    }

    #[test]
    fn needed_services_are_left_alone() {
        for name in ["BFE", "orcawire-service", "WinDefend"] {
            assert_eq!(run(name, false).unwrap_err(), NEEDED);
            assert_eq!(service_off(name).err().unwrap(), NEEDED);
        }
        assert_eq!(run("no-such-service", true).unwrap_err(), GONE);
    }

    /// Makes a scheduled task of its own, for the year 2099, and deletes it again.
    #[test]
    #[ignore = "makes and deletes a scheduled task"]
    fn live_task_is_turned_off_and_on() {
        let name = format!("OrcaWireTest-{}", std::process::id());
        let run = |args: &[&str]| std::process::Command::new("schtasks.exe").args(args).output().unwrap().status.success();
        assert!(run(&["/create", "/tn", &name, "/tr", "cmd.exe /c exit", "/sc", "monthly", "/f"]));
        let seen = [task(&name, false), task(&name, false), task(&name, true), task("OrcaWireTest-none", false)];
        assert!(run(&["/delete", "/tn", &name, "/f"]));
        assert_eq!(seen, [Ok(true), Ok(false), Ok(true), Err(GONE.into())]);
    }

    /// The whole way as the service goes it, on a value, a file and a service it makes and deletes itself.
    #[test]
    #[ignore = "needs to run as SYSTEM with somebody signed in, and undotest.exe, which is any service, beside this program"]
    fn live_undo_as_the_service() {
        const RUN: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        const NAME: &str = "orcawire-undotest";
        let sid = user().unwrap().sid;
        let own = format!(r"Software\{NAME}");
        let file = common_startup().join(format!("{NAME}.txt"));
        let sc = |args: &[&str]| std::process::Command::new("sc.exe").args(args).output().unwrap().status.success();
        let exe = std::env::current_exe().unwrap().with_file_name("undotest.exe");
        assert!(exe.exists() && !file.exists() && Service::open(NAME, SERVICE_QUERY_STATUS).is_err());
        struct Clean(String, PathBuf);
        impl Drop for Clean {
            fn drop(&mut self) {
                unsafe {
                    let _ = RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, &HSTRING::from(RUN), &HSTRING::from(NAME));
                    let _ = RegDeleteTreeW(HKEY_USERS, &HSTRING::from(self.0.as_str()));
                }
                let _ = std::fs::remove_file(&self.1);
                for a in ["stop", "delete"] {
                    let _ = std::process::Command::new("sc.exe").args([a, NAME]).output();
                }
            }
        }
        let _clean = Clean(format!(r"{sid}\{own}"), file.clone());
        let mut u = Undo::default();
        let mut both = |c: Change, owner: Option<&str>, there: &dyn Fn() -> bool| {
            let mut row = Row { change: c, owner: owner.map(Into::into) };
            let what = format!("{:?}", row.change.fix());
            assert!(there(), "{what}: before");
            assert_eq!(u.run(&row, How::Undo), Ok(Undone { back: true, note: None }), "{what}");
            assert!(!there(), "{what}: undone");
            row.change.undone = true;
            assert_eq!(u.run(&row, How::Back), Ok(Undone::default()), "{what}: back");
            assert!(there(), "{what}: taken back");
            println!("{what}: undone and taken back");
        };
        set(&open(None, RUN).unwrap(), NAME, &text("cmd.exe /c exit")).unwrap();
        let c = change(Area::Startup, Action::Added, NAME, &format!(r"HKLM\{RUN}"), None, "cmd.exe (with arguments)");
        both(c, None, &|| read(&open(None, RUN).unwrap(), NAME).is_some());
        set(&create(Some(&sid), &own).unwrap(), NAME, &text("a")).unwrap();
        let c = change(Area::Registry, Action::Added, NAME, &format!(r"HKCU\{own}"), None, "a");
        both(c.clone(), Some(&sid), &|| read(&open(Some(&sid), &own).unwrap(), NAME).is_some());
        assert!(Undo::default().run(&Row { change: c, owner: Some("S-1-5-21-1".into()) }, How::Undo).is_err(), "somebody else's");
        std::fs::write(&file, "test").unwrap();
        both(change(Area::Startup, Action::Added, NAME, &file.to_string_lossy(), None, ""), None, &|| file.exists());

        let place = format!(r"HKLM\{SERVICES}\{NAME}");
        let state = || Service::open(NAME, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG).map(|s| (s.config().unwrap().1, s.state().unwrap())).unwrap();
        assert!(sc(&["create", NAME, "binPath=", &format!("\"{}\"", exe.display()), "start=", "auto"]) && sc(&["start", NAME]));
        Service::open(NAME, SERVICE_QUERY_STATUS).unwrap().wait(SERVICE_RUNNING).unwrap();
        both(change(Area::Services, Action::Started, NAME, &place, None, ""), None, &|| state() == (2, SERVICE_RUNNING));
        both(change(Area::Services, Action::Added, NAME, &place, None, "undotest.exe, starts automatically"), None, &|| state() == (2, SERVICE_RUNNING));
        run(NAME, false).unwrap();
        both(change(Area::Services, Action::Stopped, NAME, &place, None, ""), None, &|| state() == (2, SERVICE_STOPPED));
        let c = change(Area::Services, Action::Changed, NAME, &place, Some("undotest.exe, turned off"), "undotest.exe, starts automatically");
        both(c, None, &|| state() == (2, SERVICE_STOPPED));
    }
}
