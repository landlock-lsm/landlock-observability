// SPDX-License-Identifier: MIT OR Apache-2.0

use std::mem::MaybeUninit;

use chrono::{DateTime, Datelike, Local, TimeZone, Utc};
use landlock_observability::event::KernelTimestamp;

const NANOS_PER_SECOND: u64 = 1_000_000_000;

/// The kernel's TAI-to-realtime offset at monitor startup.
#[derive(Clone, Copy)]
pub(super) struct ClockAnchor {
    tai_offset_seconds: i32,
}

impl ClockAnchor {
    pub(super) fn capture() -> Option<Self> {
        let mut status = MaybeUninit::<libc::timex>::zeroed();
        // SAFETY: the buffer is valid and zeroed, so modes is zero (query
        // only). The syscall fills in the fields on any nonnegative result.
        let status = unsafe {
            if libc::adjtimex(status.as_mut_ptr()) < 0 {
                return None;
            }
            status.assume_init()
        };
        Some(Self::from_tai_offset(status.tai))
    }

    pub(super) const fn from_tai_offset(tai_offset_seconds: i32) -> Self {
        Self { tai_offset_seconds }
    }

    fn unix_seconds(self, timestamp: KernelTimestamp) -> Option<i64> {
        let tai_seconds = i64::try_from(timestamp.tai_nanoseconds()? / NANOS_PER_SECOND).ok()?;
        tai_seconds.checked_sub(i64::from(self.tai_offset_seconds))
    }

    pub(super) fn format(self, timestamp: KernelTimestamp) -> Option<String> {
        let seconds = self.unix_seconds(timestamp)?;
        let utc = DateTime::<Utc>::from_timestamp_secs(seconds)?;
        // Pass POSIX seconds to the timezone lookup. libc's localtime and
        // gmtime can both count leap seconds with a leap-aware TZif file.
        let digits = "%Y-%m-%d %H:%M:%S";
        if let Some(local) = Local.timestamp_opt(seconds, 0).single() {
            // Sub-minute historical offsets cannot be represented as HHMM.
            if local.offset().local_minus_utc() % 60 == 0 && (0..=9999).contains(&local.year()) {
                return Some(local.format("%Y-%m-%d %H:%M:%S %z").to_string());
            }
        }
        (0..=9999)
            .contains(&utc.year())
            .then(|| format!("{} +0000", utc.format(digits)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_event_time_even_across_suspend_and_backward_wall_clock_steps() {
        let anchor = ClockAnchor::from_tai_offset(37);
        let samples = [
            (6, 1_800_000_049, 1_800_000_012),
            (10, 1_800_003_653, 1_800_003_616),
            (11, 1_800_003_354, 1_800_003_317),
        ];
        for (monotonic, tai, unix) in samples {
            let timestamp = KernelTimestamp::from_nanoseconds(monotonic * NANOS_PER_SECOND)
                .with_tai_nanoseconds(tai * NANOS_PER_SECOND + 999_999_999);
            assert_eq!(anchor.unix_seconds(timestamp), Some(unix));
        }
        assert_eq!(
            anchor.unix_seconds(KernelTimestamp::from_nanoseconds(0)),
            None
        );
    }

    #[test]
    fn accepts_the_signed_kernel_offset() {
        let sample = KernelTimestamp::from_nanoseconds(0).with_tai_nanoseconds(1);
        for (offset, expected) in [(0, 0), (1, -1), (-1, 1)] {
            assert_eq!(
                ClockAnchor::from_tai_offset(offset).unix_seconds(sample),
                Some(expected)
            );
        }
    }

    #[test]
    fn calendar_uses_posix_seconds_and_falls_back_to_utc() {
        const CHILD: &str = "LANDLOCK_TOP_TEST_CALENDAR_CHILD";
        if let Ok(expected) = std::env::var(CHILD) {
            let timestamp = KernelTimestamp::from_nanoseconds(0)
                .with_tai_nanoseconds(1_800_000_037 * NANOS_PER_SECOND);
            assert_eq!(
                ClockAnchor::from_tai_offset(37).format(timestamp),
                Some(expected)
            );
            return;
        }
        let scratch = tempfile::tempdir().unwrap();
        let zone = scratch.path().join("leap-zone");
        // TZif v1: one +0100 type, no transitions and one inserted leap
        // second. Use a private file rather than relying on installed zones.
        let mut tzif = b"TZif\0".to_vec();
        tzif.extend([0; 15]);
        for count in [0_i32, 0, 1, 0, 1, 4] {
            tzif.extend(count.to_be_bytes());
        }
        tzif.extend(3600_i32.to_be_bytes());
        tzif.extend(b"\0\0LST\0");
        tzif.extend(78_796_800_i32.to_be_bytes());
        tzif.extend(1_i32.to_be_bytes());
        std::fs::write(&zone, tzif).unwrap();
        for (timezone, expected) in [
            (zone.as_os_str(), "2027-01-15 09:00:00 +0100"),
            (
                std::ffi::OsStr::new("LST-1:00:01"),
                "2027-01-15 08:00:00 +0000",
            ),
        ] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tui::clock::tests::calendar_uses_posix_seconds_and_falls_back_to_utc",
                ])
                .env(CHILD, expected)
                .env("TZ", timezone)
                .output()
                .unwrap();
            let transcript = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && transcript.contains("1 passed"),
                "{transcript}"
            );
        }
    }

    #[test]
    fn local_dates_distinguish_the_repeated_hour_at_a_dst_fold() {
        // Use the child's startup environment instead of mutating TZ in this
        // multithreaded test process. POSIX rules do not require zoneinfo.
        const CHILD: &str = "LANDLOCK_TOP_TEST_DST_FOLD_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tui::clock::tests::local_dates_distinguish_the_repeated_hour_at_a_dst_fold",
                ])
                .env(CHILD, "1")
                .env("TZ", "EST5EDT,M3.2.0/2,M11.1.0/2")
                .output()
                .unwrap();
            let transcript = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && transcript.contains("1 passed"),
                "{transcript}"
            );
            return;
        }
        let anchor = ClockAnchor::from_tai_offset(37);
        for (tai, expected) in [
            (1_762_061_437, "2025-11-02 01:30:00 -0400"),
            (1_762_065_037, "2025-11-02 01:30:00 -0500"),
        ] {
            let timestamp =
                KernelTimestamp::from_nanoseconds(0).with_tai_nanoseconds(tai * NANOS_PER_SECOND);
            assert_eq!(anchor.format(timestamp).as_deref(), Some(expected));
        }
    }
}
