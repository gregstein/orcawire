//! Undoing changes from the Anti-theft list. The service undoes what concerns Windows. Files are moved here, so that
//! it happens with the user's rights and no others.
use crate::{popup, theft::title, tray, OrcaWire};
use gpui::Context;
use orcawire_proto::*;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::UI::Shell::*;

/// What undoing causes is noticed within this time, and is no news to whoever asked for it.
const ECHO: Duration = Duration::from_secs(30);

type Res = Result<(), String>;

// ---- Words ----

/// What the button says. `brief` is for where there is little room.
pub fn label(c: &Change, fix: Fix, brief: bool) -> &'static str {
    match fix {
        Fix::Recycle if c.area == Area::Files && !brief => "Move to Recycle Bin",
        Fix::Value | Fix::Certificate | Fix::StartupFile | Fix::Recycle => "Remove",
        Fix::Number | Fix::ServiceStart => "Change back",
        Fix::Task | Fix::ServiceOff => "Turn off",
        Fix::StartService => "Start again",
        Fix::StopService => "Stop",
        Fix::MoveBack => "Move back",
        Fix::Restore => "Restore",
    }
}

fn done(c: &Change, fix: Fix) -> String {
    let what = &c.what;
    match fix {
        Fix::Value | Fix::StartupFile | Fix::Recycle if c.area == Area::Startup => format!("{what} is removed from startup."),
        Fix::Recycle => format!("{what} is in the Recycle Bin."),
        Fix::Value | Fix::StartupFile | Fix::Certificate => format!("{what} is removed."),
        Fix::Number => format!("{what} is {} again.", c.before.as_deref().unwrap_or_default()),
        Fix::Task | Fix::ServiceOff => format!("{what} is turned off."),
        Fix::ServiceStart => {
            let start = service_starts(c).and_then(|(before, _)| SERVICE_STARTS.iter().find(|s| s.1 == before)).map_or("starts as before", |s| s.0);
            format!("{what} {}{start} again.", if start == "turned off" { "is " } else { "" })
        }
        Fix::StartService => format!("{what} is running again."),
        Fix::StopService => format!("{what} is stopped."),
        Fix::MoveBack => format!("{} is back where it was.", c.before.as_deref().and_then(|p| p.rsplit('\\').next()).unwrap_or(what)),
        Fix::Restore => format!("{what} is restored."),
    }
}

// ---- Files ----

fn wide(p: &Path, ends: usize) -> Vec<u16> {
    std::os::windows::ffi::OsStrExt::encode_wide(p.as_os_str()).chain(std::iter::repeat_n(0, ends)).collect()
}

/// Whether files there go to a Recycle Bin. On other drives Windows deletes them for good.
pub fn has_bin(path: &str) -> bool {
    const FIXED: u32 = 3;
    let Some(drive) = path.get(..3).filter(|d| d.ends_with(r":\")) else { return false };
    // SAFETY: the text is NUL-terminated and lives through the call.
    unsafe { GetDriveTypeW(wide(Path::new(drive), 1).as_ptr()) == FIXED }
}

fn recycle(path: &Path) -> Res {
    if std::fs::symlink_metadata(path).is_err() {
        return Err("It isn't there any more.".into());
    }
    if !has_bin(&path.to_string_lossy()) {
        return Err("This drive has no Recycle Bin, so OrcaWire left the file alone.".into());
    }
    let from = wide(path, 2); // It is a list, which ends with an empty entry.
    // SAFETY: plain struct; the list lives through the call.
    let (code, stopped) = unsafe {
        let mut op: SHFILEOPSTRUCTW = std::mem::zeroed();
        (op.wFunc, op.pFrom) = (FO_DELETE, from.as_ptr());
        // Windows asks before it deletes something for good instead, such as a file too large for the bin.
        op.fFlags = (FOF_ALLOWUNDO | FOF_WANTNUKEWARNING | FOF_SILENT | FOF_NOERRORUI) as u16;
        (SHFileOperationW(&mut op), op.fAnyOperationsAborted != 0)
    };
    match code {
        0 if stopped => Err("It was left where it is.".into()),
        0 => Ok(()),
        0x78 | 5 => Err("Windows didn't allow it. Your account can't change this file.".into()),
        32 => Err("Another program is using it.".into()),
        c => Err(format!("Windows couldn't do it. (Code {c:#x})")),
    }
}

/// Never over another file.
fn rename(from: &Path, to: &Path) -> Res {
    // SAFETY: both texts are NUL-terminated and live through the call.
    if unsafe { MoveFileExW(wide(from, 1).as_ptr(), wide(to, 1).as_ptr(), MOVEFILE_COPY_ALLOWED) } != 0 {
        return Ok(());
    }
    // SAFETY: takes nothing.
    Err(match unsafe { GetLastError() } {
        ERROR_FILE_NOT_FOUND => "It isn't there any more.".into(),
        ERROR_PATH_NOT_FOUND => "The folder it was in isn't there any more.".into(),
        ERROR_ALREADY_EXISTS | ERROR_FILE_EXISTS => "There is another file with its old name.".into(),
        ERROR_ACCESS_DENIED => "Windows didn't allow it. Your account can't change this file.".into(),
        ERROR_SHARING_VIOLATION => "Another program is using it.".into(),
        e => format!("Windows couldn't do it. (Error {e})"),
    })
}

/// Where a file in the Recycle Bin came from, and when it went there.
fn note(b: &[u8]) -> Option<(String, u64)> {
    let number = |at: usize| Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?));
    let text = match number(0)? {
        1 => b.get(24..)?,
        2 => b.get(28..)?,
        _ => return None,
    };
    let units: Vec<u16> = text.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|u| *u != 0).collect();
    Some((String::from_utf16(&units).ok()?, number(16)?))
}

fn restore(path: &Path) -> Res {
    let bin = PathBuf::from(path.to_string_lossy().get(..3).unwrap_or_default()).join("$Recycle.Bin");
    restore_from(&bin, path)
}

/// Of several files from the same place, the last one that went.
fn restore_from(bin: &Path, path: &Path) -> Res {
    let wanted = path.to_string_lossy().to_lowercase();
    // The folders of other users can't be read, and are passed over.
    let folders = std::fs::read_dir(bin).into_iter().flatten().flatten().filter_map(|d| std::fs::read_dir(d.path()).ok());
    let notes = folders.flatten().flatten().filter(|f| f.file_name().to_string_lossy().to_lowercase().starts_with("$i"));
    let found = notes.filter_map(|f| {
        let mut b = vec![];
        std::fs::File::open(f.path()).ok()?.take(70_000).read_to_end(&mut b).ok()?;
        let (from, at) = note(&b)?;
        let name = f.file_name().to_string_lossy().into_owned();
        let file = f.path().with_file_name(format!("$R{}", name.get(2..)?));
        (from.to_lowercase() == wanted && std::fs::symlink_metadata(&file).is_ok()).then(|| (at, file, f.path()))
    });
    let (_, file, note) = found.max_by_key(|f| f.0).ok_or("It isn't in the Recycle Bin any more.")?;
    rename(&file, path)?;
    let _ = std::fs::remove_file(note);
    Ok(())
}

/// The part that belongs to the window. Blocks, so call it from a background thread.
fn files(c: &Change, fix: Fix, back: bool) -> Res {
    let (place, before) = (Path::new(&c.place), Path::new(c.before.as_deref().unwrap_or_default()));
    match (fix, back) {
        (Fix::Recycle, false) | (Fix::Restore, true) => recycle(place),
        (Fix::Recycle, true) | (Fix::Restore, false) => restore(place),
        (Fix::MoveBack, false) => rename(place, before),
        (Fix::MoveBack, true) => rename(before, place),
        _ => Err("This can't be undone.".into()),
    }
}

/// Windows' own list, which uninstalls. Call it from a background thread.
fn installed_apps() {
    let text = |s: &str| wide(Path::new(s), 1);
    // SAFETY: both texts live through the call.
    unsafe { ShellExecuteW(std::ptr::null_mut(), text("open").as_ptr(), text("ms-settings:appsfeatures").as_ptr(), std::ptr::null(), std::ptr::null(), SW_SHOW) };
}
const SW_SHOW: i32 = 5;

// ---- The window ----

/// What is being undone, and how the last ones went.
#[derive(Default)]
pub struct Undoing {
    now: Vec<Change>,
    /// The one that the notice offers to take back.
    last: Option<Change>,
    /// By id, in words, until the same thing happens again.
    said: Vec<(i64, String)>,
    /// Places it touched, in lower case.
    touched: Vec<(Instant, String)>,
}

impl Undoing {
    pub fn busy(&self, id: i64) -> bool {
        self.now.iter().any(|c| c.id == id)
    }

    pub fn said(&self, id: i64) -> Option<&str> {
        self.said.iter().find(|s| s.0 == id).map(|s| s.1.as_str())
    }

    /// Whether a change comes from undoing another one.
    pub fn caused(&self, c: &Change) -> bool {
        let same = |p: &str| self.touched.iter().any(|(at, t)| at.elapsed() < ECHO && *t == p.to_lowercase());
        same(&c.place) || c.before.as_deref().is_some_and(same)
    }

    fn begin(&mut self, c: &Change) {
        self.now.push(c.clone());
        self.said.retain(|s| s.0 != c.id);
        self.touched.retain(|t| t.0.elapsed() < ECHO);
        self.touched.extend([Some(&c.place), c.before.as_ref()].into_iter().flatten().filter(|p| p.contains('\\')).map(|p| (Instant::now(), p.to_lowercase())));
    }

    fn end(&mut self, id: i64, text: String) {
        self.said.push((id, text));
        if self.said.len() > 50 {
            self.said.remove(0);
        }
    }

    /// The service is gone, and no answer will come.
    pub fn stop(&mut self) {
        self.now.clear();
        self.last = None;
    }
}

/// What can be done about a change here and now.
pub fn offer(c: &Change) -> Option<Fix> {
    c.fix().filter(|f| *f != Fix::Recycle || has_bin(&c.place))
}

impl OrcaWire {
    pub fn undo_change(&mut self, c: &Change, cx: &mut Context<Self>) {
        self.act(c, false, cx);
    }

    /// Takes the last one back.
    pub fn redo_change(&mut self, cx: &mut Context<Self>) {
        if let Some(c) = self.undoing.last.take() {
            self.notice = None;
            self.act(&c, true, cx);
        }
    }

    fn act(&mut self, c: &Change, back: bool, cx: &mut Context<Self>) {
        let c = Change { undone: false, ..c.clone() };
        let (Some(fix), id) = (c.fix(), c.id) else { return };
        if self.undoing.busy(id) {
            return;
        }
        self.undoing.begin(&c);
        let how = if back { How::Back } else { How::Undo };
        if self.demo {
            self.on(ToUi::Changed(vec![Change { undone: !back, ..c }]), cx);
            self.undone(id, how, Ok(None), !back, cx);
        } else if fix.by_window() {
            let job = cx.background_executor().spawn(async move { files(&c, fix, back) });
            cx.spawn(async move |this, cx| {
                let result = job.await;
                let _ = this.update(cx, |w, cx| {
                    if result.is_ok() {
                        w.send(ToService::Undo { change: id, how: How::Done(!back) });
                    }
                    w.undone(id, how, result.map(|()| None), !back, cx);
                });
            }).detach();
        } else {
            self.send(ToService::Undo { change: id, how });
        }
        cx.notify();
    }

    /// How it went. What the window did itself is only noted by the service, whose answer then says nothing new.
    pub fn undone(&mut self, id: i64, how: How, result: Result<Option<String>, String>, back: bool, cx: &mut Context<Self>) {
        let Some(i) = self.undoing.now.iter().position(|c| c.id == id).filter(|_| !matches!(how, How::Done(_))) else { return };
        let c = self.undoing.now.remove(i);
        let (text, back) = match (result, how) {
            (Ok(note), How::Undo) => (c.fix().map(|f| done(&c, f)).into_iter().chain(note).collect::<Vec<_>>().join(" "), back),
            (Ok(_), _) => (format!("Taken back. {}.", title(&c)), false),
            (Err(why), _) => (format!("{} wasn't {}. {why}", c.what, if how == How::Undo { "undone" } else { "taken back" }), false),
        };
        self.undoing.end(id, text.clone());
        self.undoing.last = back.then_some(c);
        self.tell(text, back.then_some(crate::Undo::Change), cx);
        self.news.touch();
        cx.notify();
    }

    pub fn open_installed_apps(&mut self, cx: &mut Context<Self>) {
        if !self.demo {
            cx.background_executor().spawn(async { installed_apps() }).detach();
        }
    }

    /// The user is looking at the list already.
    pub fn sees_changes(&self) -> bool {
        self.page == crate::Page::Theft && self.detail.is_none() && tray::visible() && popup::active(tray::main())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::demo_changes;

    struct Folder(PathBuf);
    impl Folder {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!("orcawire-undo-{}-{tag}", std::process::id()));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn noted(path: &Path, at: u64) -> Vec<u8> {
        let name = wide(path, 1);
        let mut b: Vec<u8> = [2u64, 1, at].iter().flat_map(|n| n.to_le_bytes()).collect();
        b.extend((name.len() as u32).to_le_bytes());
        b.extend(name.iter().flat_map(|u| u.to_le_bytes()));
        b
    }

    #[test]
    fn a_file_moves_back_but_never_over_another() {
        let d = Folder::new("move");
        let (a, b) = (d.0.join("a.txt"), d.0.join("b.txt"));
        std::fs::write(&b, "mine").unwrap();
        rename(&b, &a).unwrap();
        assert!(a.exists() && !b.exists());
        std::fs::write(&b, "other").unwrap();
        assert!(rename(&b, &a).unwrap_err().contains("another file"));
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "mine");
        assert!(rename(&d.0.join("c"), &d.0.join("e")).unwrap_err().contains("isn't there"));
    }

    #[test]
    fn the_last_file_from_a_place_is_restored() {
        let d = Folder::new("bin");
        let (bin, mine, path) = (d.0.join("bin"), d.0.join("bin").join("S-1"), d.0.join("Notes.txt"));
        std::fs::create_dir_all(&mine).unwrap();
        for (name, from, at) in [("AA.txt", &path, 5), ("BB.txt", &path, 9), ("CC.txt", &d.0.join("else.txt"), 20)] {
            std::fs::write(mine.join(format!("$I{name}")), noted(from, at)).unwrap();
            std::fs::write(mine.join(format!("$R{name}")), name).unwrap();
        }
        std::fs::write(mine.join("$IZZ.txt"), [1, 2, 3]).unwrap();
        restore_from(&bin, &path).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "BB.txt");
        assert!(!mine.join("$IBB.txt").exists() && mine.join("$RAA.txt").exists());
        assert!(restore_from(&bin, &path).is_err(), "not over the file that is there now");
        assert!(mine.join("$RAA.txt").exists());
        assert!(restore_from(&bin, &d.0.join("never.txt")).unwrap_err().contains("Recycle Bin"));
    }

    /// Puts a file of its own into the Recycle Bin and takes it out again.
    #[test]
    #[ignore = "uses the real Recycle Bin for a moment"]
    fn live_recycle_and_restore() {
        let d = Folder::new("live");
        let f = d.0.join("orcawire-undo-test.txt");
        std::fs::write(&f, "test").unwrap();
        recycle(&f).unwrap();
        assert!(!f.exists());
        restore(&f).unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "test");
    }

    #[test]
    fn words_and_what_undoing_causes() {
        let all = demo_changes(0);
        let of = |what: &str, area| all.iter().find(|c| c.what == what && c.area == area).unwrap();
        let said = |c: &Change| (label(c, c.fix().unwrap(), false), done(c, c.fix().unwrap()));
        assert_eq!(said(of("Kiln Updater", Area::Startup)), ("Remove", "Kiln Updater is removed from startup.".into()));
        assert_eq!(said(of("EnableLUA", Area::Registry)), ("Change back", "EnableLUA is 1 again.".into()));
        assert_eq!(said(of("Print Spooler", Area::Services)), ("Change back", "Print Spooler starts automatically again.".into()));
        assert_eq!(said(of("Report final.docx", Area::Files)), ("Move back", "Report.docx is back where it was.".into()));
        let mut u = Undoing::default();
        let c = of("Report final.docx", Area::Files);
        u.begin(c);
        assert!(u.busy(c.id) && u.caused(c) && !u.caused(of("EnableLUA", Area::Registry)));
        u.stop();
        assert!(!u.busy(c.id));
    }
}
