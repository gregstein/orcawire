//! Small windows that float above everything and never take the keyboard by themselves: the request
//! alert and the mini graph. GPUI opens them hidden; how they look and where they sit is Win32.
use crate::{chrome, theme::Theme};
use gpui::{bounds, point, px, size, Rgba, TitlebarOptions, Window, WindowBounds, WindowKind, WindowOptions};
use windows_sys::Win32::Foundation::{HWND, POINT, RECT};
use windows_sys::Win32::Graphics::{Dwm::*, Gdi::*};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

#[link(name = "user32")]
extern "system" {
    // Not in the enabled parts of windows-sys, and adding one would rebuild GPUI.
    fn GetDpiForWindow(h: HWND) -> u32;
}

/// Left, top, right, bottom in physical pixels.
type Area = [i32; 4];

/// Always on top, without a frame, a taskbar button or the keyboard.
pub fn options(title: &'static str, w: f32, h: f32) -> WindowOptions {
    WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds(point(px(0.), px(0.)), size(px(w), px(h))))),
        titlebar: Some(TitlebarOptions { title: Some(title.into()), ..Default::default() }),
        kind: WindowKind::PopUp,
        focus: false,
        show: false,
        is_resizable: false,
        is_minimizable: false,
        ..Default::default()
    }
}

pub fn handle(window: &Window) -> isize {
    chrome::hwnd(window).map_or(0, |h| h as isize)
}

/// Call it once, while the window is still hidden.
pub fn dress(h: isize, t: Theme) {
    // SAFETY: our own window, on its own thread; the values are sized as each attribute asks.
    unsafe {
        SetWindowLongPtrW(h as HWND, GWL_STYLE, WS_POPUP as isize);
        SetWindowLongPtrW(h as HWND, GWL_EXSTYLE, GetWindowLongPtrW(h as HWND, GWL_EXSTYLE) | (WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE) as isize);
        let round = DWMWCP_ROUND;
        DwmSetWindowAttribute(h as HWND, DWMWA_WINDOW_CORNER_PREFERENCE as u32, (&raw const round).cast(), 4);
    }
    outline(h, t);
}

/// Windows draws the outline, so it follows the rounded corners exactly.
pub fn outline(h: isize, t: Theme) {
    let c = Rgba::from(t.edge);
    let byte = |v: f32, shift: u32| ((v * 255.).round() as u32) << shift;
    let color = byte(c.r, 0) | byte(c.g, 8) | byte(c.b, 16);
    // SAFETY: as for `dress`.
    unsafe { DwmSetWindowAttribute(h as HWND, DWMWA_BORDER_COLOR as u32, (&raw const color).cast(), 4) };
}

/// Draws at the next opportunity. GPUI looks at windows in the background only a few times a second.
pub fn soon(h: isize) {
    // SAFETY: only marks the window as needing paint.
    unsafe { InvalidateRect(h as HWND, std::ptr::null(), 0) };
}

pub fn scale(h: isize) -> f32 {
    // SAFETY: only reads; a stale handle gives 0.
    unsafe { GetDpiForWindow(h as HWND) }.max(96) as f32 / 96.
}

pub fn visible(h: isize) -> bool {
    // SAFETY: only reads.
    unsafe { IsWindowVisible(h as HWND) != 0 }
}

pub fn active(h: isize) -> bool {
    // SAFETY: only compares handles.
    unsafe { GetForegroundWindow() as isize == h }
}

/// Gives a window the keyboard, because the user asked for it.
pub fn activate(h: isize) {
    // SAFETY: tolerates a stale handle.
    unsafe { SetForegroundWindow(h as HWND) };
}

pub fn cursor() -> (i32, i32) {
    let mut p = POINT { x: 0, y: 0 };
    // SAFETY: fills a struct we own.
    unsafe { GetCursorPos(&mut p) };
    (p.x, p.y)
}

pub fn rect(h: isize) -> Area {
    let mut r = RECT { left: 0, top: 0, right: 0, bottom: 0 };
    // SAFETY: fills a struct we own.
    unsafe { GetWindowRect(h as HWND, &mut r) };
    [r.left, r.top, r.right, r.bottom]
}

/// The screen a window is on, without the taskbar. The main screen if it is on none.
pub fn work_area(h: isize) -> Area {
    // SAFETY: plain structs we own; failure leaves an empty area.
    unsafe {
        let mut i: MONITORINFO = std::mem::zeroed();
        i.cbSize = size_of::<MONITORINFO>() as u32;
        GetMonitorInfoW(MonitorFromWindow(h as HWND, MONITOR_DEFAULTTOPRIMARY), &mut i);
        [i.rcWork.left, i.rcWork.top, i.rcWork.right, i.rcWork.bottom]
    }
}

/// Whether nobody can see the window, or only part of it: hidden, minimized, or not on a screen.
pub fn astray(h: isize) -> bool {
    // SAFETY: only reads.
    !visible(h) || unsafe { IsIconic(h as HWND) } != 0 || !within(rect(h), work_area(h))
}

fn within([l, t, r, b]: Area, screen: Area) -> bool {
    l >= screen[0] && t >= screen[1] && r <= screen[2] && b <= screen[3]
}

/// Moves without resizing or activating. Windows answers at once by calling into GPUI, so this and
/// the functions below must run while the app is not borrowed: from a spawned task.
pub fn shift(h: isize, x: i32, y: i32) {
    // SAFETY: our own window.
    unsafe { SetWindowPos(h as HWND, HWND_TOPMOST, x, y, 0, 0, SWP_NOSIZE | SWP_NOACTIVATE) };
}

/// Puts the window at `to` and shows it, still without activating it.
pub fn show_at(h: isize, to: Area) {
    let [l, t, r, b] = to;
    // SAFETY: our own window.
    unsafe {
        if IsIconic(h as HWND) != 0 {
            ShowWindow(h as HWND, SW_SHOWNOACTIVATE);
        }
        SetWindowPos(h as HWND, HWND_TOPMOST, l, t, r - l, b - t, SWP_NOACTIVATE | SWP_NOCOPYBITS);
        if IsWindowVisible(h as HWND) == 0 {
            ShowWindow(h as HWND, SW_SHOWNOACTIVATE);
        }
        RedrawWindow(h as HWND, std::ptr::null(), std::ptr::null_mut(), RDW_INVALIDATE | RDW_UPDATENOW);
    }
}

/// Where a window of this size (in units) goes at the top right of a screen: beside the edge, and
/// low enough that a maximised window's own buttons stay free. Never taller than the screen.
pub fn top_right([l, t, r, b]: Area, scale: f32, w: f32, h: f32) -> Area {
    let u = |v: f32| (v * scale).round() as i32;
    let right = r - u(16.);
    let top = t + u(48.);
    [(right - u(w)).max(l), top, right, (top + (h * scale).ceil() as i32).min(b - u(16.)).max(top + 1)]
}

/// The same at the bottom right, and above `other` where they would overlap.
pub fn bottom_right([l, t, r, b]: Area, scale: f32, w: f32, h: f32, other: Option<Area>) -> Area {
    let u = |v: f32| (v * scale).round() as i32;
    let (right, tall) = (r - u(16.), (h * scale).ceil() as i32);
    let at = |bottom: i32| [(right - u(w)).max(l), (bottom - tall).max(t), right, bottom];
    let to = at(b - u(16.));
    match other {
        Some(o) if o[0] < to[2] && o[2] > to[0] && o[1] < to[3] && o[3] > to[1] && o[1] - u(8.) - tall >= t => at(o[1] - u(8.)),
        _ => to,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn news_sits_above_the_mini_graph() {
        let screen = [0, 0, 1920, 1040];
        assert_eq!(bottom_right(screen, 1., 380., 160., None), [1524, 864, 1904, 1024]);
        assert_eq!(bottom_right(screen, 1., 380., 160., Some([1684, 952, 1904, 1024])), [1524, 784, 1904, 944]);
        assert_eq!(bottom_right(screen, 1., 380., 160., Some([0, 0, 220, 72])), [1524, 864, 1904, 1024], "it is somewhere else");
        assert_eq!(bottom_right(screen, 1., 380., 160., Some([1684, 20, 1904, 1024])), [1524, 864, 1904, 1024], "no room above");
        assert!(within(bottom_right([0, 0, 1366, 728], 2., 380., 400., None), [0, 0, 1366, 728]));
    }

    #[test]
    fn the_corner_holds_on_any_screen() {
        assert_eq!(top_right([0, 0, 1920, 1040], 1., 400., 360.), [1504, 48, 1904, 408]);
        // A second screen to the left, at 200%.
        assert_eq!(top_right([-3840, 0, 0, 2080], 2., 400., 360.), [-832, 96, -32, 816]);
        // Too tall for a small screen at 200%: it ends above the edge and scrolls inside.
        assert_eq!(top_right([0, 0, 1366, 728], 2., 400., 400.)[3], 696);
        assert_eq!(top_right([0, 0, 600, 728], 2., 400., 300.)[0], 0);
        // Where it is put is never where it would be fetched back from.
        for (area, scale, tall) in [([0, 0, 1920, 1040], 1., 360.), ([-3840, 0, 0, 2080], 2., 360.), ([0, 0, 1366, 728], 2., 400.), ([0, 0, 600, 728], 2., 300.)] {
            assert!(within(top_right(area, scale, 400., tall), area));
        }
        assert!(!within(top_right([0, 0, 2560, 1400], 1., 400., 360.), [0, 0, 1920, 1040]));
    }
}
