//! App icons, read from their files on background threads and kept as ready-to-draw images.
use gpui::RenderImage;
use image::{Frame, RgbaImage};
use std::sync::Arc;
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::UI::Shell::{SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON};
use windows_sys::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};

/// Slow: touches the disk. Call it from a background thread.
pub fn load(path: &str) -> Option<Arc<RenderImage>> {
    if !std::path::Path::new(path).is_file() {
        return None;
    }
    let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
    // SAFETY: the path is NUL-terminated, the struct is sized, and the icon is destroyed once.
    unsafe {
        let mut info: SHFILEINFOW = std::mem::zeroed();
        if SHGetFileInfoW(wide.as_ptr(), 0, &mut info, size_of::<SHFILEINFOW>() as u32, SHGFI_ICON | SHGFI_LARGEICON) == 0 || info.hIcon.is_null() {
            return None;
        }
        let image = pixels(info.hIcon);
        DestroyIcon(info.hIcon);
        image.map(|i| Arc::new(RenderImage::new(vec![Frame::new(i)])))
    }
}

/// GPUI wants BGRA, which is also what GDI returns, so the channels stay as they are.
unsafe fn pixels(icon: HICON) -> Option<RgbaImage> {
    let mut parts: ICONINFO = std::mem::zeroed();
    if GetIconInfo(icon, &mut parts) == 0 {
        return None;
    }
    let mut bm: BITMAP = std::mem::zeroed();
    let mut out = None;
    if !parts.hbmColor.is_null() && GetObjectW(parts.hbmColor, size_of::<BITMAP>() as i32, (&raw mut bm).cast()) != 0 {
        let (w, h) = (bm.bmWidth, bm.bmHeight);
        if (1..=256).contains(&w) && (1..=256).contains(&h) {
            let mut head: BITMAPINFO = std::mem::zeroed();
            head.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
            head.bmiHeader.biWidth = w;
            head.bmiHeader.biHeight = -h; // Top row first.
            head.bmiHeader.biPlanes = 1;
            head.bmiHeader.biBitCount = 32;
            let mut px = vec![0u8; (w * h * 4) as usize];
            let dc = GetDC(std::ptr::null_mut());
            let rows = GetDIBits(dc, parts.hbmColor, 0, h as u32, px.as_mut_ptr().cast(), &mut head, DIB_RGB_COLORS);
            ReleaseDC(std::ptr::null_mut(), dc);
            if rows == h {
                // Icons from before Windows XP have no alpha channel.
                if px.chunks_exact(4).all(|p| p[3] == 0) {
                    px.chunks_exact_mut(4).for_each(|p| p[3] = 255);
                }
                out = RgbaImage::from_raw(w as u32, h as u32, px);
            }
        }
    }
    DeleteObject(parts.hbmColor);
    DeleteObject(parts.hbmMask);
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_a_windows_icon_and_survives_missing_files() {
        assert!(super::load(r"C:\Windows\explorer.exe").is_some());
        assert!(super::load(r"C:\no\such\file.exe").is_none());
    }
}
