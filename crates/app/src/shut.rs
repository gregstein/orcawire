//! Shuts every thread of this program to the user's other programs as it starts.
//!
//! The service locks the process, but Windows gives new threads the user's ordinary access list, and whoever may change
//! what a thread does next needs no way into the process. Changing the list for everything the program makes is not
//! possible: COM and Direct3D open their own objects again by name and would be refused.
use std::ffi::c_void;
use std::sync::atomic::{AtomicPtr, Ordering};
use windows_sys::Win32::Security::{SetKernelObjectSecurity, DACL_SECURITY_INFORMATION};
use windows_sys::Win32::System::Threading::GetCurrentThread;

// Declared here, because turning on another windows-sys feature would rebuild all of GPUI.
#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(text: *const u16, revision: u32, sd: *mut *mut c_void, size: *mut u32) -> i32;
}

/// SYSTEM may do everything. The owner, which is the user, and administrators may wait for the thread and see that it is
/// there. Naming the owner also takes away the right to change this list.
const LIST: &[u8] = b"D:P(A;;GA;;;SY)(A;;0x100800;;;BA)(A;;0x100800;;;OW)\0";
static SD: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

/// Windows calls this when the program starts, before `main`, and on each new thread before that thread's own code.
#[used]
#[unsafe(link_section = ".CRT$XLB")]
static ON_THREAD: unsafe extern "system" fn(*mut c_void, u32, *mut c_void) = on_thread;

// Lets the linker know that the program has such calls to make.
#[used]
static KEEP: &std::ffi::c_int = {
    unsafe extern "C" {
        static _tls_used: std::ffi::c_int;
    }
    // SAFETY: only its address is taken.
    unsafe { &*std::ptr::addr_of!(_tls_used) }
};

unsafe extern "system" fn on_thread(_: *mut c_void, reason: u32, _: *mut c_void) {
    const PROCESS_ATTACH: u32 = 1;
    const THREAD_ATTACH: u32 = 2;
    // No locks, no allocation by Rust and no panics here: Windows is holding its loader's lock.
    unsafe {
        if reason == PROCESS_ATTACH {
            let mut text = [0u16; LIST.len()];
            let mut i = 0;
            while i < LIST.len() {
                text[i] = LIST[i] as u16;
                i += 1;
            }
            let mut sd = std::ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), 1, &mut sd, std::ptr::null_mut()) != 0 {
                SD.store(sd, Ordering::Release);
            }
        }
        let sd = SD.load(Ordering::Acquire);
        if matches!(reason, PROCESS_ATTACH | THREAD_ATTACH) && !sd.is_null() {
            SetKernelObjectSecurity(GetCurrentThread(), DACL_SECURITY_INFORMATION, sd);
        }
    }
}

/// Shuts the threads that Windows started without announcing them, such as the loader's own helpers.
pub fn sweep() {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Threading::{GetCurrentProcessId, OpenThread};
    #[repr(C)]
    struct Entry {
        size: u32,
        usage: u32,
        thread: u32,
        process: u32,
        rest: [i32; 3],
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateToolhelp32Snapshot(flags: u32, process: u32) -> *mut c_void;
        fn Thread32First(snapshot: *mut c_void, entry: *mut Entry) -> i32;
        fn Thread32Next(snapshot: *mut c_void, entry: *mut Entry) -> i32;
    }
    const THREADS: u32 = 4;
    const WRITE_DAC: u32 = 0x4_0000;
    let sd = SD.load(Ordering::Acquire);
    // SAFETY: the entry has the layout and size Windows expects, and every handle is closed once.
    unsafe {
        let all = CreateToolhelp32Snapshot(THREADS, 0);
        if all == INVALID_HANDLE_VALUE || sd.is_null() {
            return;
        }
        let me = GetCurrentProcessId();
        let mut e = Entry { size: size_of::<Entry>() as u32, usage: 0, thread: 0, process: 0, rest: [0; 3] };
        let mut more = Thread32First(all, &mut e) != 0;
        while more {
            if e.process == me {
                // One that is shut already refuses this, even to us.
                let h = OpenThread(WRITE_DAC, 0, e.thread);
                if !h.is_null() {
                    SetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, sd);
                    CloseHandle(h);
                }
            }
            more = Thread32Next(all, &mut e) != 0;
        }
        CloseHandle(all);
    }
}

/// Sweeps now, once everything has started, and every minute after that. A sweep takes a few milliseconds.
pub fn keep() {
    use std::time::Duration;
    std::thread::spawn(|| {
        for wait in [0, 2, 5].into_iter().chain(std::iter::repeat(60)) {
            std::thread::sleep(Duration::from_secs(wait));
            sweep();
        }
    });
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::*;

    #[test]
    fn threads_are_shut_as_they_start() {
        std::thread::spawn(|| {
            // SAFETY: takes no pointers, and what opens is closed.
            unsafe {
                let id = GetCurrentThreadId();
                let opens = |access| {
                    let h = OpenThread(access, 0, id);
                    if !h.is_null() {
                        CloseHandle(h);
                    }
                    !h.is_null()
                };
                assert!(opens(THREAD_QUERY_LIMITED_INFORMATION));
                // Last: changing the list itself, and the owner.
                for access in [THREAD_SET_CONTEXT, THREAD_GET_CONTEXT, THREAD_SUSPEND_RESUME, THREAD_TERMINATE, THREAD_IMPERSONATE, THREAD_SET_THREAD_TOKEN, 0x4_0000, 0x8_0000] {
                    assert!(!opens(access), "{access:#x}");
                }
            }
        }).join().unwrap();
    }
}
