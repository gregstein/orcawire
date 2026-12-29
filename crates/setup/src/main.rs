//! The download: one file that unpacks OrcaWire's two programs to a temporary folder, opens the window, which offers
//! to install, and removes the folder when that window has closed.
#![windows_subsystem = "windows"]
use std::{env, fs, io, path::Path, process::Command, time::{Duration, SystemTime, UNIX_EPOCH}};

const FILES: [(&str, &[u8]); 2] = [
    ("orcawire.exe", include_bytes!(concat!(env!("OUT_DIR"), "/orcawire.exe"))),
    ("orcawire-service.exe", include_bytes!(concat!(env!("OUT_DIR"), "/orcawire-service.exe"))),
];

fn run(dir: &Path) -> io::Result<()> {
    for (name, packed) in FILES {
        io::copy(&mut flate2::read::ZlibDecoder::new(packed), &mut fs::File::create_new(dir.join(name))?)?;
    }
    Command::new(dir.join(FILES[0].0)).args(env::args_os().skip(1)).current_dir(dir).spawn()?.wait()?;
    Ok(())
}

fn main() {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |t| t.as_nanos());
    let dir = env::temp_dir().join(format!("OrcaWire-setup-{stamp}"));
    // create_dir fails if the folder is already there, so nobody can have put files in it.
    let done = fs::create_dir(&dir).and_then(|()| run(&dir));
    // Windows can hold on to a program's file for a moment after it ends.
    for _ in 0..20 {
        if !dir.exists() || fs::remove_dir_all(&dir).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    if let Err(e) = done {
        let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
        let (text, title) = (wide(&format!("OrcaWire could not be unpacked: {e}")), wide("OrcaWire Setup"));
        use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR};
        // SAFETY: both strings end in a zero and outlive the call.
        unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_ICONERROR) };
        std::process::exit(1);
    }
}
