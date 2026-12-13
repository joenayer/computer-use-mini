use std::time::{SystemTime, UNIX_EPOCH};

/// Formats a Unix timestamp (`secs` + `nanos`) as an RFC 3339 UTC string
/// using Howard Hinnant's civil-from-days integer algorithm (zero external crates).
///
/// Emits `YYYY-MM-DDTHH:MM:SSZ` when `nanos == 0`, or
/// `YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ` when `nanos > 0`.
pub fn format_unix_rfc3339(secs: u64, nanos: u32) -> String {
    const SECS_PER_DAY: u64 = 86_400;
    let days = (secs / SECS_PER_DAY).min(i64::MAX as u64 - 719_468) as i64;
    let sod = secs % SECS_PER_DAY;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    // Howard Hinnant's civil_from_days algorithm (days since 1970-01-01 -> Y-M-D).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    let subsec = nanos % 1_000_000_000;
    if subsec == 0 {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
    } else {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{subsec:09}Z")
    }
}

/// Returns the current UTC timestamp formatted as RFC 3339.
pub fn now_rfc3339() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format_unix_rfc3339(dur.as_secs(), dur.subsec_nanos())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_utc_timestamps() {
        assert_eq!(format_unix_rfc3339(0, 0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_rfc3339(951_827_696, 0), "2000-02-29T12:34:56Z");
        assert_eq!(
            format_unix_rfc3339(1_709_251_199, 0),
            "2024-02-29T23:59:59Z"
        );
        assert_eq!(
            format_unix_rfc3339(1_797_096_600, 0),
            "2026-12-12T17:30:00Z"
        );
        assert_eq!(
            format_unix_rfc3339(1_797_096_600, 123_456_789),
            "2026-12-12T17:30:00.123456789Z"
        );
    }

    #[test]
    fn now_rfc3339_has_valid_format() {
        let ts = now_rfc3339();
        assert!(ts.ends_with('Z'), "expected trailing Z, got {ts}");
        assert!(
            ts.len() == 20 || ts.len() == 30,
            "unexpected RFC 3339 length ({}): {ts}",
            ts.len()
        );
        assert_eq!(&ts[4..5], "-");
        assert_eq!(&ts[7..8], "-");
        assert_eq!(&ts[10..11], "T");
        assert_eq!(&ts[13..14], ":");
        assert_eq!(&ts[16..17], ":");
    }
}
