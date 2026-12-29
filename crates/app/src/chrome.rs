//! GPUI 0.2.2 cannot move windows on Windows, so the title bar talks to Win32 directly.
use crate::{assets::icon, prefs::Rect, settings::knob, theme::Theme, OrcaWire};
use gpui::{div, AnyElement, prelude::*, px, Div, MouseButton, Window};
use orcawire_proto::Mode;
use windows_sys::Win32::Foundation::{HWND, RECT};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

fn show(window: &Window, cmd: i32) {
    let Some(h) = hwnd(window) else { return };
    // Not ShowWindow: GPUI is busy with this click and would miss the new size.
    // SAFETY: our own window, which is being clicked.
    unsafe { ShowWindowAsync(h, if cmd == SW_MAXIMIZE && IsZoomed(h) != 0 { SW_RESTORE } else { cmd }) };
}

pub fn hwnd(window: &Window) -> Option<HWND> {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    match HasWindowHandle::window_handle(window).ok()?.as_raw() {
        RawWindowHandle::Win32(h) => Some(h.hwnd.get() as HWND),
        _ => None,
    }
}

fn placement(h: HWND) -> Option<WINDOWPLACEMENT> {
    // SAFETY: fills a plain, sized struct we own; a stale handle only fails.
    unsafe {
        let mut p: WINDOWPLACEMENT = std::mem::zeroed();
        p.length = size_of::<WINDOWPLACEMENT>() as u32;
        (GetWindowPlacement(h, &mut p) != 0).then_some(p)
    }
}

/// Where the window is when it isn't maximized, and whether it is. `None` while minimized.
pub fn placed(h: HWND) -> Option<(Rect, bool)> {
    let p = placement(h).filter(|p| p.showCmd != SW_SHOWMINIMIZED as u32)?;
    let r = p.rcNormalPosition;
    Some(([r.left, r.top, r.right - r.left, r.bottom - r.top], p.showCmd == SW_SHOWMAXIMIZED as u32))
}

/// Call this outside GPUI's updates, or it misses the new size.
pub fn place(h: HWND, [x, y, w, height]: Rect, maximized: bool) {
    // Landing on a screen with another scale resizes the window, so it may take a second go.
    for _ in 0..2 {
        let Some(mut p) = placement(h) else { return };
        p.rcNormalPosition = RECT { left: x, top: y, right: x + w, bottom: y + height };
        p.showCmd = if maximized { SW_SHOWMAXIMIZED } else { SW_SHOWNORMAL } as u32;
        // SAFETY: the struct came from GetWindowPlacement.
        unsafe { SetWindowPlacement(h, &p) };
        if placed(h).is_none_or(|(r, _)| r == [x, y, w, height]) {
            return;
        }
    }
}

/// Windows draws the thin frame around the window; it follows the theme, not the Windows setting.
pub fn frame(window: &Window, t: Theme) {
    use windows_sys::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_BORDER_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE};
    let Some(h) = hwnd(window) else { return };
    let (dark, c) = ((t.ground.l < 0.5) as i32, gpui::Rgba::from(t.line));
    let color = [c.r, c.g, c.b].iter().rev().fold(0u32, |n, v| n << 8 | (v * 255.).round() as u32);
    // SAFETY: our own window; both values are four bytes, as the attributes ask.
    unsafe {
        DwmSetWindowAttribute(h, DWMWA_USE_IMMERSIVE_DARK_MODE as u32, (&raw const dark).cast(), 4);
        DwmSetWindowAttribute(h, DWMWA_BORDER_COLOR as u32, (&raw const color).cast(), 4);
    }
}

pub fn drag_area() -> Div {
    div().on_mouse_down(MouseButton::Left, |ev, window, _| {
        if ev.click_count >= 2 {
            return show(window, SW_MAXIMIZE);
        }
        let Some(h) = hwnd(window) else { return };
        // SAFETY: hands the held button to Windows' own move loop.
        unsafe {
            ReleaseCapture();
            PostMessageW(h, WM_SYSCOMMAND, (SC_MOVE | HTCAPTION) as usize, 0);
        }
    })
}

impl OrcaWire {
    /// What holds on every page and is easy to forget, in the title bar for as long as it holds.
    pub fn markers(&self, t: Theme) -> Vec<Div> {
        let mark = |glyph: AnyElement, text: &'static str| div().flex().flex_none().items_center().gap(px(6.)).text_size(px(12.)).child(glyph).child(text);
        let mut all = vec![];
        // On the traffic page the switch itself says so.
        if !self.firewall && self.traffic_open() {
        } else if !self.firewall {
            all.push(mark(knob(false, t).into_any_element(), "Firewall off"));
        } else if self.mode == Mode::BlockAll {
            all.push(mark(icon("prohibit", 14., t.blocked).into_any_element(), "Block all is on").text_color(t.blocked));
        }
        if !self.recording {
            all.push(mark(icon("eye-slash", 14., t.text).into_any_element(), "History off"));
        }
        all
    }
}

/// Caption glyphs come from the font Windows uses for its own title bars.
pub fn controls(t: &Theme) -> Div {
    let (hover, ink, ground) = (t.hover, t.text, t.ground);
    let b = move |id: &'static str, glyph: &'static str| {
        div().id(id).w(px(46.)).h_full().flex().items_center().justify_center().text_size(px(10.)).child(glyph)
            .hover(move |s| if id == "close" { s.bg(ink).text_color(ground) } else { s.bg(hover) }).active(|s| s.opacity(0.7))
    };
    div().flex().flex_none().h_full().font_family("Segoe Fluent Icons")
        .child(b("min", "\u{E921}").on_click(|_, w, _| show(w, SW_MINIMIZE)))
        .child(b("max", "\u{E922}").on_click(|_, w, _| show(w, SW_MAXIMIZE)))
        .child(b("close", "\u{E8BB}").on_click(|_, w, _| if !crate::tray::hide_instead() { crate::link::meant(); w.remove_window() }))
}
