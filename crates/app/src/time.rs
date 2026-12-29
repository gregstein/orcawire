//! Local clock text without a date library.
use std::time::{SystemTime, UNIX_EPOCH};

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// Seconds to add to UTC for this PC's clock.
pub fn offset() -> i64 {
    use windows_sys::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
    // SAFETY: fills a plain struct we own.
    let (season, t) = unsafe {
        let mut t: TIME_ZONE_INFORMATION = std::mem::zeroed();
        (GetTimeZoneInformation(&mut t), t)
    };
    -60 * (t.Bias + match season { 1 => t.StandardBias, 2 => t.DaylightBias, _ => 0 }) as i64
}

/// Day of the month and month index of a local time.
fn date(local: i64) -> (i64, usize) {
    // Civil date from a day count, with years starting in March.
    let z = local.div_euclid(86_400) + 719_468;
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let m = (5 * doy + 2) / 153;
    (doy - (153 * m + 2) / 5 + 1, ((m + 2) % 12) as usize)
}

pub fn clock(at: i64, off: i64) -> String {
    let s = (at + off).rem_euclid(86_400);
    format!("{:02}:{:02}", s / 3_600, s / 60 % 60)
}

pub fn clock_s(at: i64, off: i64) -> String {
    format!("{}:{:02}", clock(at, off), (at + off).rem_euclid(60))
}

pub fn day(at: i64, off: i64) -> String {
    let (d, m) = date(at + off);
    format!("{d} {}", MONTHS[m])
}

/// "14:32" today, "27 Dec 14:32" before that.
pub fn stamp(at: i64, now: i64, off: i64) -> String {
    if (at + off).div_euclid(86_400) == (now + off).div_euclid(86_400) { clock(at, off) } else { format!("{} {}", day(at, off), clock(at, off)) }
}

pub fn ago(at: i64, now: i64) -> String {
    match now - at {
        s if s < 60 => "just now".into(),
        s if s < 3_600 => format!("{} min ago", s / 60),
        s if s < 86_400 => format!("{} h ago", s / 3_600),
        s => format!("{} d ago", s / 86_400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_and_stamps() {
        let t = 1_709_209_800; // 29 Feb 2024 12:30 UTC
        assert_eq!((day(t, 0), clock(t, 0), clock_s(t + 5, 3_600)), ("29 Feb".into(), "12:30".into(), "13:30:05".into()));
        assert_eq!(day(1_798_416_000, 0), "28 Dec");
        assert_eq!(stamp(t, t + 60, 0), "12:30");
        assert_eq!(stamp(t, t + 86_400, 0), "29 Feb 12:30");
        // Midnight is judged on the local clock.
        assert_eq!(stamp(t, t + 11 * 3_600, 3_600), "29 Feb 13:30");
        assert!(offset().abs() <= 14 * 3_600);
    }
}
