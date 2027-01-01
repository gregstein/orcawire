//! OrcaWire's service. Started by Windows with `--service`; `--install`, `--uninstall` and `--recover`
//! are run elevated, by the interface or from the Start menu.
mod alerts;
mod changes;
mod engine;
mod etw;
mod geo;
mod guard;
mod history;
mod identity;
mod install;
mod origin;
mod pipe;
mod platform;
mod store;
mod trail;
mod undo;
mod watch;
mod wfp;

use engine::{Config, Env, Input, Sink};
use install::{Layout, WindowsHost, ORCAWIRE, WEIR};
use orcawire_proto::setup::{to_exit_code, Failure, Reason};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use windows::core::{HSTRING, PWSTR};
use windows::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_SPECIFIC_ERROR, NO_ERROR};
use windows::Win32::System::LibraryLoader::{SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows::Win32::System::Services::*;

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_default();
    if arg != "--service" {
        // The installer runs elevated from a folder that other programs may write to. What it loads by
        // name must come from Windows, not from there. build.rs does the same for what it links to.
        let _ = unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
    }
    let result = match arg.as_str() {
        "--service" => run_as_service(),
        "--install" => std::process::exit(run_installer() as i32),
        "--uninstall" => places().and_then(|(l, old, _)| install::uninstall(&l, &old, &WindowsHost, &platform::remove_filters)),
        "--recover" => {
            let freed = install::recover(&WindowsHost, &platform::remove_filters);
            freed.and(places().and_then(|(l, ..)| Ok(install::start_in_monitor(&l)?)))
        }
        _ => Err("Usage: orcawire-service --install | --uninstall | --recover".into()),
    };
    if let Err(e) = result {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

fn places() -> Result<(Layout, Layout, PathBuf), String> {
    Ok((Layout::of(&ORCAWIRE)?, Layout::of(&WEIR)?, std::env::current_exe().map_err(|e| e.to_string())?))
}

/// The interface only sees the code this returns; the text is for whoever ran it by hand.
fn run_installer() -> u32 {
    let result = match places() {
        Ok((l, old, exe)) => install::install(&l, &old, &WindowsHost, exe.parent().unwrap_or(&exe)),
        Err(text) => Err(install::Failed { failure: Failure { reason: Reason::Other, windows: 0, undone: true }, text }),
    };
    to_exit_code(result.map_err(|f| {
        eprintln!("{}", f.text);
        f.failure
    }))
}

/// In the data folder while the service runs; holds which start of Windows that was.
const RUNNING_MARK: &str = "running";

static SINK: OnceLock<Sink> = OnceLock::new();

fn run_as_service() -> Result<(), String> {
    let mut name: Vec<u16> = ORCAWIRE.service.encode_utf16().chain([0]).collect();
    let table = [SERVICE_TABLE_ENTRYW { lpServiceName: PWSTR(name.as_mut_ptr()), lpServiceProc: Some(service_main) }, SERVICE_TABLE_ENTRYW::default()];
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }.map_err(|e| format!("Only Windows can start the service: {e}."))
}

unsafe extern "system" fn service_main(_: u32, _: *mut PWSTR) {
    let Ok(h) = RegisterServiceCtrlHandlerExW(&HSTRING::from(ORCAWIRE.service), Some(control), None) else { return };
    let report = |state, failed: bool| {
        let s = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 },
            dwWin32ExitCode: if failed { ERROR_SERVICE_SPECIFIC_ERROR.0 } else { 0 },
            dwServiceSpecificExitCode: failed as u32,
            dwCheckPoint: 0,
            dwWaitHint: 15_000,
        };
        let _ = SetServiceStatus(h, &s);
    };
    report(SERVICE_START_PENDING, false);
    let result = start().map(|engine| {
        report(SERVICE_RUNNING, false);
        let failed = engine.join().is_err();
        if !failed {
            if let Ok(l) = Layout::of(&ORCAWIRE) {
                let _ = std::fs::remove_file(l.data.join(RUNNING_MARK));
            }
        }
        failed
    });
    // A failure code makes Windows apply the restart delays set at install.
    report(SERVICE_STOPPED, result.unwrap_or(true));
}

unsafe extern "system" fn control(code: u32, _: u32, _: *mut std::ffi::c_void, _: *mut std::ffi::c_void) -> u32 {
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(s) = SINK.get() {
                s.stop();
            }
            NO_ERROR.0
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
        _ => ERROR_CALL_NOT_IMPLEMENTED.0,
    }
}

fn start() -> Result<std::thread::JoinHandle<()>, String> {
    let layout = Layout::of(&ORCAWIRE)?;
    install::check_data_dir(&layout)?;
    let (sink, rx) = engine::channel();
    let _ = SINK.set(sink.clone());
    let parts = platform::parts(&sink)?;
    let mark = layout.data.join(install::MONITOR_MARK);
    let cfg_boot = alerts::boot_id();
    let cfg = Config {
        db: layout.database(),
        start_in_monitor: mark.exists(),
        env: Env { boot: cfg_boot, utc_offset: alerts::utc_offset },
        on_stall: || std::process::abort(),
    };
    let engine = engine::start(cfg, sink.clone(), rx, parts);
    let _ = std::fs::remove_file(mark);
    let sink2 = sink.clone();
    let running = layout.data.join(RUNNING_MARK);
    let boot = cfg_boot.to_string();
    // Left by a run that was cut short since Windows started: a crash, or another program ending it.
    if std::fs::read_to_string(&running).is_ok_and(|b| b == boot) {
        sink.send(Input::Tamper("OrcaWire's service was ended by another program, or it stopped working. Windows started it again.".into()));
    }
    let _ = std::fs::write(&running, boot);
    let keeper = guard::Keeper::new(&layout, sink.clone());
    std::thread::spawn({
        let keeper = keeper.clone();
        move || keeper.watch()
    });
    std::thread::spawn(move || {
        let config = || {
            let keeper = keeper.clone();
            pipe::PipeConfig::new(Arc::new(move |session, quiet| keeper.open(session, quiet)))
        };
        while let Err(e) = pipe::serve(config(), sink.clone()) {
            if sink.stopping() || !sink.send(Input::Problem(format!("OrcaWire's window could not connect to its service. Another program may be using the same connection name. If this goes on, restart your PC. ({e})"))) {
                return;
            }
            std::thread::sleep(Duration::from_secs(5));
        }
    });
    let (layout2, sink3) = (Layout::of(&ORCAWIRE)?, sink2.clone());
    std::thread::spawn(move || guard::watch_setup(&layout2, &sink3));
    std::thread::spawn(move || housekeeping(&layout, &sink2));
    Ok(engine)
}

/// Once a minute a look at whether Weir is back, and once a day at old backups.
fn housekeeping(layout: &Layout, sink: &Sink) {
    let mut beside = install::Beside::default();
    for minute in 0u64.. {
        if minute % 1_440 == 0 {
            install::expire_backups(layout, install::unix_now());
        }
        if let Some(text) = beside.check(&WindowsHost) {
            if !sink.send(Input::Problem(text)) {
                return;
            }
        }
        for _ in 0..60 {
            if sink.stopping() {
                return;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}
