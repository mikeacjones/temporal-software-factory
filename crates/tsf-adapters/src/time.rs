//! Zero-`chrono` UTC civil-date and RFC 3339 parsing/formatting utilities (ADR-0010).
//!
//! Shared across `tsf-adapters`, `tsf-activities`, and `tsf-bin` so Howard Hinnant's
//! civil-date algorithms and RFC 3339 helpers have a single canonical implementation.

use std::time::{SystemTime, UNIX_EPOCH};

/// Number of days in `month` (`1..=12`) for `year`, returning `None` if `month` is out of range.
pub const fn days_in_month(year: i64, month: u8) -> Option<u8> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            Some(if leap { 29 } else { 28 })
        }
        _ => None,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since `1970-01-01`).
///
/// Validates `month` (`1..=12`) and `day` (`1..=days_in_month(year, month)`).
pub const fn days_from_civil(year: i64, month: u8, day: u8) -> Option<i64> {
    let Some(max_day) = days_in_month(year, month) else {
        return None;
    };
    if day == 0 || day > max_day {
        return None;
    }

    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + (doe as i64) - 719_468)
}

/// Inverse of [`days_from_civil`]: converts days since `1970-01-01` to `(year, month, day)`.
pub const fn civil_from_days(z: i64) -> (i32, u8, u8) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
    (year, m as u8, d as u8)
}

/// Parse an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.fff...](Z|+HH:MM|-HH:MM)`) into Unix
/// epoch milliseconds without depending on `chrono`.
pub fn parse_rfc3339_ms(input: &str) -> Option<u64> {
    let s = input.trim();
    if s.len() < 20 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' || (bytes[10] != b'T' && bytes[10] != b't') {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }

    let year: i64 = s[0..4].parse().ok()?;
    let month: u8 = s[5..7].parse().ok()?;
    let day: u8 = s[8..10].parse().ok()?;
    let hour: u32 = s[11..13].parse().ok()?;
    let minute: u32 = s[14..16].parse().ok()?;
    let second: u32 = s[17..19].parse().ok()?;

    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    let mut rest = &s[19..];
    let mut millis: i64 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_end = after_dot
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after_dot.len());
        if digits_end == 0 {
            return None;
        }
        let frac_str = &after_dot[..digits_end];
        let mut scale = 100i64;
        for b in frac_str.bytes().take(3) {
            millis += i64::from(b - b'0') * scale;
            scale /= 10;
        }
        rest = &after_dot[digits_end..];
    }

    let offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6 && (rest.starts_with('+') || rest.starts_with('-')) {
        let sign = if rest.starts_with('+') { 1i64 } else { -1i64 };
        if &rest[3..4] != ":" {
            return None;
        }
        let oh: i64 = rest[1..3].parse().ok()?;
        let om: i64 = rest[4..6].parse().ok()?;
        if oh > 23 || om > 59 {
            return None;
        }
        sign * (oh * 3600 + om * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day)?;
    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))?
        .checked_sub(offset_secs)?;
    if secs < 0 {
        return None;
    }
    let total_ms = secs.checked_mul(1000)?.checked_add(millis)?;
    u64::try_from(total_ms).ok()
}

/// Parse an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.frac]Z`) into Unix epoch seconds.
pub fn parse_rfc3339_utc_secs(input: &str) -> Option<u64> {
    let trimmed = input.trim();
    if !(trimmed.ends_with('Z') || trimmed.ends_with('z')) {
        return None;
    }
    parse_rfc3339_ms(trimmed).map(|ms| ms / 1000)
}

/// Format Unix epoch seconds as an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_unix_secs_rfc3339(secs: u64) -> String {
    let (year, month, day) = civil_from_days((secs as i64).div_euclid(86_400));
    let rem = secs % 86_400;
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}Z")
}

/// Return current Unix epoch seconds from `SystemTime::now()`.
pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Return current Unix epoch milliseconds from `SystemTime::now()`.
pub fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Return the current UTC timestamp formatted as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn current_utc_rfc3339() -> String {
    format_unix_secs_rfc3339(current_unix_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_date_roundtrip_handles_leap_years_and_epoch() {
        assert_eq!(days_from_civil(1970, 1, 1), Some(0));
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(days_from_civil(2024, 2, 29), Some(19_782));
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
        assert_eq!(days_from_civil(2023, 2, 29), None);
        assert_eq!(days_from_civil(2026, 4, 31), None);
    }

    #[test]
    fn rfc3339_parsing_and_formatting_roundtrip() {
        assert_eq!(parse_rfc3339_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(format_unix_secs_rfc3339(0), "1970-01-01T00:00:00Z");

        let ts = "2026-12-09T21:55:19Z";
        let secs = parse_rfc3339_utc_secs(ts).expect("valid UTC RFC3339");
        assert_eq!(format_unix_secs_rfc3339(secs), ts);

        // Offsets are accepted by parse_rfc3339_ms but rejected by parse_rfc3339_utc_secs
        assert_eq!(
            parse_rfc3339_ms("2026-12-09T16:55:19.250-05:00"),
            Some(secs * 1000 + 250)
        );
        assert_eq!(parse_rfc3339_utc_secs("2026-12-09T16:55:19-05:00"), None);
    }
}
