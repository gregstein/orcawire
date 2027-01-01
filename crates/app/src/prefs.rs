//! What this user's window remembers between runs: `%LOCALAPPDATA%\OrcaWire\ui.txt`, one `key=value`
//! a line. Rules and history belong to the service and are not in here.
use crate::{chrome, model::Sort, popup, theme::Appearance, OrcaWire};
use gpui::{point, px, size, App, Bounds, Context, Pixels, Window};
use std::{io::Read, path::PathBuf, sync::Mutex, time::Duration};
use windows_sys::Win32::Foundation::RECT;
use windows_sys::Win32::Graphics::Gdi::{GetMonitorInfoW, MonitorFromRect, MONITORINFO, MONITOR_DEFAULTTONEAREST};

/// The invisible frame around a window may hang over the edge of its screen by this much.
const FRAME: i32 = 16;

/// Left, top, width and height in physical pixels, which mean the same on every screen.
pub type Rect = [i32; 4];

#[derive(Clone, PartialEq, Debug)]
pub struct Prefs {
    pub appearance: Appearance,
    pub sort: Sort,
    pub window: Option<Rect>,
    pub maximized: bool,
    /// The small graph window: whether it is shown, and its top left corner in physical pixels.
    pub mini: bool,
    /// Windows opens OrcaWire for every user at sign-in. Off, it closes again at once.
    pub sign_in: bool,
    pub mini_at: Option<(i32, i32)>,
    /// Shows changes to the PC as they happen.
    pub news: bool,
}

impl Default for Prefs {
    fn default() -> Self {
        Self { appearance: Appearance::Ocean, sort: Sort::Total, window: None, maximized: false, mini: false, sign_in: true, mini_at: None, news: false }
    }
}

fn file() -> Option<PathBuf> {
    Some(PathBuf::from(std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty())?).join("OrcaWire").join("ui.txt"))
}

impl Prefs {
    /// Called once, before the window opens. Anything missing or unreadable is the default.
    pub fn read() -> Self {
        let mut raw = Vec::new();
        if let Some(f) = file().and_then(|p| std::fs::File::open(p).ok()) {
            let _ = f.take(8_192).read_to_end(&mut raw);
        }
        Self::parse(&String::from_utf8_lossy(&raw))
    }

    fn parse(text: &str) -> Self {
        let mut p = Self::default();
        for (key, v) in text.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.trim(), v.trim())) {
            match key {
                // "windows" was written by default before there was Ocean, so nobody chose it.
                "appearance" => p.appearance = match v { "system" => Appearance::System, "light" => Appearance::Light, "dark" => Appearance::Dark, _ => Appearance::Ocean },
                "sort" => p.sort = match v { "down" => Sort::Down, "up" => Sort::Up, _ => Sort::Total },
                "window" => p.window = numbers(v).filter(|r: &Rect| r[2..].iter().all(|side| (200..=20_000).contains(side))),
                "maximized" => p.maximized = v == "yes",
                "mini" => p.mini = v == "yes",
                "sign_in" => p.sign_in = v != "no",
                "news" => p.news = v == "yes",
                "mini_at" => p.mini_at = numbers(v).map(|[x, y]| (x, y)),
                _ => {}
            }
        }
        p
    }

    fn text(&self) -> String {
        let yes = |on| if on { "yes" } else { "no" };
        let mut s = format!(
            "appearance={}\nsort={}\nmaximized={}\nmini={}\nsign_in={}\nnews={}\n",
            match self.appearance { Appearance::Ocean => "ocean", Appearance::System => "system", Appearance::Light => "light", Appearance::Dark => "dark" },
            match self.sort { Sort::Total => "total", Sort::Down => "down", Sort::Up => "up" },
            yes(self.maximized), yes(self.mini), yes(self.sign_in), yes(self.news),
        );
        if let Some([x, y, w, h]) = self.window {
            s += &format!("window={x},{y},{w},{h}\n");
        }
        if let Some((x, y)) = self.mini_at {
            s += &format!("mini_at={x},{y}\n");
        }
        s
    }
}

/// Exactly `N` whole numbers, none of them absurd.
fn numbers<const N: usize>(v: &str) -> Option<[i32; N]> {
    let all: Vec<i32> = v.split(',').map(|n| n.trim().parse().ok().filter(|n: &i32| n.abs() <= 100_000)).collect::<Option<_>>()?;
    all.try_into().ok()
}

/// Whole file or nothing: a crash halfway leaves the previous one.
fn write(path: PathBuf, text: &str) {
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let fresh = path.with_extension("new");
    // Losing a window position is not worth a message.
    let _ = path.parent().map_or(Ok(()), std::fs::create_dir_all).and_then(|_| std::fs::write(&fresh, text)).and_then(|_| std::fs::rename(&fresh, &path));
}

/// Moves and shrinks a rectangle until it lies inside `area` (left, top, right, bottom).
fn fit([x, y, w, h]: Rect, area: [i32; 4]) -> Rect {
    let along = |at: i32, len: i32, from: i32, to: i32| {
        let len = len.min(to - from);
        (at.clamp(from, to - len), len)
    };
    let ((x, w), (y, h)) = (along(x, w, area[0], area[2]), along(y, h, area[1], area[3]));
    [x, y, w, h]
}

/// The nearest screen now: all of it, and what the taskbar leaves (left, top, right, bottom).
fn screen(r: Rect) -> Option<([i32; 4], [i32; 4])> {
    let at = RECT { left: r[0], top: r[1], right: r[0] + r[2], bottom: r[1] + r[3] };
    // SAFETY: plain structs we own; the nearest monitor always exists, and failure is checked.
    unsafe {
        let mut i: MONITORINFO = std::mem::zeroed();
        i.cbSize = size_of::<MONITORINFO>() as u32;
        let ok = GetMonitorInfoW(MonitorFromRect(&at, MONITOR_DEFAULTTONEAREST), &mut i) != 0;
        ok.then(|| [i.rcMonitor, i.rcWork].map(|m| [m.left, m.top, m.right, m.bottom]).into())
    }
}

/// The same rectangle, moved onto a screen that is there now.
pub fn on_screen(r: Rect) -> Rect {
    screen(r).map_or(r, |(_, work)| fit(r, work))
}

/// The same for the main window, whose saved place counts from the corner of the free area, as
/// Windows does for window placements.
pub fn window_on_screen(r: Rect) -> Rect {
    screen(r).map_or(r, |(all, work)| {
        fit(r, [all[0] - FRAME, all[1], all[0] + work[2] - work[0] + FRAME, all[1] + work[3] - work[1] + FRAME])
    })
}

/// Roughly where GPUI should open the window; `chrome::place` makes it exact.
pub fn bounds(r: Rect, cx: &App) -> Option<Bounds<Pixels>> {
    let (all, _) = screen([0, 0, 1, 1])?; // The primary screen, whose scale GPUI goes by.
    let scale = (all[2] - all[0]) as f32 / f32::from(cx.primary_display()?.bounds().size.width);
    let [x, y, w, h] = r.map(|v| px(v as f32 / scale));
    Some(Bounds::new(point(x, y), size(w, h)))
}

/// The other way round, for a window that opens later.
pub fn rect(b: Bounds<Pixels>, cx: &App) -> Option<Rect> {
    let (all, _) = screen([0, 0, 1, 1])?;
    let scale = (all[2] - all[0]) as f32 / f32::from(cx.primary_display()?.bounds().size.width);
    Some([b.origin.x, b.origin.y, b.size.width, b.size.height].map(|v| (f32::from(v) * scale).round() as i32))
}

impl OrcaWire {
    /// Saves `self.prefs` shortly after the last change. Call it after changing one.
    pub fn keep(&mut self, cx: &mut Context<Self>) {
        (self.prefs.appearance, self.prefs.sort) = (self.appearance, self.sort);
        if self.demo {
            return;
        }
        self.keeping = Some(cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_millis(600)).await;
            let _ = this.update(cx, |w, cx| {
                if let Some(path) = file() {
                    let text = w.prefs.text();
                    cx.background_executor().spawn(async move { write(path, &text) }).detach();
                }
                w.keeping = None;
            });
        }));
    }

    /// The last changes, when OrcaWire ends before they were written. The window is gone by then,
    /// so nothing waits for this small write.
    fn keep_now(&mut self) {
        if let (Some(_), Some(path)) = (self.keeping.take(), file()) {
            write(path, &self.prefs.text());
        }
    }

    /// Puts the window back where it was, unless it stays hidden for now, then follows it.
    pub fn remember_window(&mut self, last: Option<(Rect, bool)>, window: &Window, cx: &mut Context<Self>) {
        let h = chrome::hwnd(window);
        cx.spawn_in(window, async move |this, cx| {
            if let (Some(h), Some((r, maximized))) = (h, last) {
                chrome::place(h, r, maximized);
            }
            let _ = this.update_in(cx, |_, window, cx| cx.observe_window_bounds(window, |w, window, cx| w.window_moved(window, cx)).detach());
        }).detach();
        cx.on_app_quit(|w, _| {
            w.keep_now();
            async {}
        }).detach();
        cx.on_release(|w, _| w.keep_now()).detach();
    }

    fn window_moved(&mut self, window: &Window, cx: &mut Context<Self>) {
        // Before it is first shown, its place says nothing.
        let Some((rect, maximized)) = chrome::hwnd(window).filter(|h| popup::visible(*h as isize)).and_then(chrome::placed) else { return };
        if (self.prefs.window, self.prefs.maximized) != (Some(rect), maximized) {
            (self.prefs.window, self.prefs.maximized) = (Some(rect), maximized);
            self.keep(cx);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_written_is_read_back() {
        let p = Prefs { appearance: Appearance::Dark, sort: Sort::Up, window: Some([-1900, 40, 1080, 740]), maximized: true, mini: true, news: true, sign_in: false, mini_at: Some((12, -8)) };
        assert_eq!(Prefs::parse(&p.text()), p);
        assert_eq!(Prefs::parse(&Prefs::default().text()), Prefs::default());
    }

    #[test]
    fn damage_costs_only_the_damaged_line() {
        let p = Prefs::parse("appearance=dark\r\nwindow=1,2,3\n=\nsort\nmini = yes\nmini_at=99999999999,4\nunknown=1\u{fffd}");
        assert_eq!(p, Prefs { appearance: Appearance::Dark, mini: true, ..Prefs::default() });
        assert_eq!(Prefs::parse("appearance=windows").appearance, Appearance::Ocean);
        assert_eq!(Prefs::parse("window=0,0,0,0").window, None);
        assert_eq!(Prefs::parse("window=0,0,900,2147483648\nsort=sideways"), Prefs::default());
    }

    #[test]
    fn a_save_makes_the_folder_and_replaces_the_file() {
        let dir = std::env::temp_dir().join(format!("orcawire-prefs-{}", std::process::id()));
        let path = dir.join("OrcaWire").join("ui.txt");
        write(path.clone(), "mini=no\nsort=up\n");
        write(path.clone(), "mini=yes\n");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "mini=yes\n");
        assert_eq!(std::fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_window_comes_back_onto_a_screen() {
        let screen = [0, 0, 1920, 1040];
        assert_eq!(fit([100, 80, 1080, 740], screen), [100, 80, 1080, 740]);
        assert_eq!(fit([-1900, 40, 1080, 740], screen), [0, 40, 1080, 740]);
        assert_eq!(fit([1800, 1000, 1080, 740], screen), [840, 300, 1080, 740]);
        assert_eq!(fit([50, 50, 4000, 3000], screen), [0, 0, 1920, 1040]);
        let r = on_screen([90_000, 90_000, 900, 600]);
        assert!(r[0] < 90_000 && r[2] > 0 && r[3] > 0);
    }
}
