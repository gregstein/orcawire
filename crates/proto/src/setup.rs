//! What the installer tells the interface: one number, its exit code. The installer runs elevated and
//! the interface does not, so a file or a pipe between them would have to be guarded against other
//! programs. An exit code is read from the handle of the very process that was started.

/// Windows' own marker for codes that belong to an application. It keeps ours apart from a crash
/// (0xC...), a Rust panic (101) and codes other programs use.
const OURS: u32 = 0x2000_0000;
const SUCCESS: u32 = 1 << 9;
const NOT_UNDONE: u32 = 1 << 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Done {
    /// Installed, repaired, or put in Weir's place with nothing left over.
    Clean,
    /// OrcaWire already had rules of its own, so Weir's data was not copied and not deleted.
    OldDataKept,
    /// OrcaWire runs, but part of Weir could not be removed.
    OldLeftBehind,
}

/// The step that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Rights,
    /// The programs to install could not be read.
    Source,
    StopOld,
    Stop,
    DataFolder,
    OldData,
    Program,
    Register,
    StartMenu,
    UninstallEntry,
    /// The lasting blocks could not be handed from Weir to OrcaWire.
    Filters,
    Start,
    Other,
    /// Opening the window's program at sign-in could not be set up.
    SignIn,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    pub reason: Reason,
    /// The Windows error behind it, or 0.
    pub windows: u16,
    /// Whether the PC is as it was before.
    pub undone: bool,
}

const DONE: [Done; 3] = [Done::Clean, Done::OldDataKept, Done::OldLeftBehind];
const REASONS: [Reason; 14] = [
    Reason::Rights,
    Reason::Source,
    Reason::StopOld,
    Reason::Stop,
    Reason::DataFolder,
    Reason::OldData,
    Reason::Program,
    Reason::Register,
    Reason::StartMenu,
    Reason::UninstallEntry,
    Reason::Filters,
    Reason::Start,
    Reason::Other,
    Reason::SignIn,
];

pub fn to_exit_code(r: Result<Done, Failure>) -> u32 {
    match r {
        Ok(Done::Clean) => 0,
        Ok(d) => OURS | SUCCESS | d as u32,
        // Windows errors stop below 16,000, so 14 bits hold them.
        Err(f) => OURS | (f.windows.min(0x3FFF) as u32) << 12 | if f.undone { 0 } else { NOT_UNDONE } | f.reason as u32,
    }
}

/// `None` for a code the installer never returns: it was ended from outside or crashed.
pub fn from_exit_code(code: u32) -> Option<Result<Done, Failure>> {
    if code == 0 {
        return Some(Ok(Done::Clean));
    }
    if code & 0xFC00_0C00 != OURS {
        return None;
    }
    let which = (code & 0xFF) as usize;
    if code & SUCCESS != 0 {
        return DONE.get(which).map(|d| Ok(*d));
    }
    let windows = (code >> 12 & 0x3FFF) as u16;
    REASONS.get(which).map(|&reason| Err(Failure { reason, windows, undone: code & NOT_UNDONE == 0 }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_result_survives_the_exit_code() {
        for d in DONE {
            assert_eq!(from_exit_code(to_exit_code(Ok(d))), Some(Ok(d)));
        }
        for reason in REASONS {
            for (windows, undone) in [(0, true), (5, false), (15_999, true)] {
                let f = Failure { reason, windows, undone };
                assert_eq!(from_exit_code(to_exit_code(Err(f))), Some(Err(f)));
            }
        }
    }

    #[test]
    fn crashes_and_other_programs_are_not_mistaken_for_an_answer() {
        for code in [1, 2, 101, 259, 1602, 0xC000_0005, 0xC000_0409, 0x4001_0004, OURS | 0xFF, OURS | SUCCESS | 9] {
            assert_eq!(from_exit_code(code), None, "{code:#x}");
        }
    }
}
