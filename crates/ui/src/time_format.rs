use chrono::{Datelike, Timelike};

pub const DEFAULT_TIME_FORMAT: &str = "HH:mm:ss.SSSSSS";

/// Format a capture timestamp in local time. An empty format keeps the
/// original `HH:mm:ss.SSSSSS` display. Supported tokens are documented in
/// the settings hint and intentionally use familiar date/time placeholders
/// (YYYY, MM, DD, HH, mm, ss) rather than strftime escapes.
pub fn format_timestamp(ts_epoch_ns: i64, format: &str) -> String {
    if ts_epoch_ns <= 0 {
        return "--".into();
    }
    let secs = ts_epoch_ns.div_euclid(1_000_000_000);
    let nanos = ts_epoch_ns.rem_euclid(1_000_000_000) as u32;
    let Some(utc) = chrono::DateTime::<chrono::Utc>::from_timestamp(secs, nanos) else {
        return "--".into();
    };
    let local = utc.with_timezone(&chrono::Local);
    let pattern = format.trim();
    if pattern.is_empty() {
        return local.format("%H:%M:%S%.6f").to_string();
    }

    let tokens = [
        "YYYY", "SSSSSS", "ffffff", "SSS", "fff", "YY", "MM", "DD", "HH", "mm", "ss", "SS", "Z",
    ];
    let mut output = String::with_capacity(pattern.len() + 8);
    let mut rest = pattern;
    while !rest.is_empty() {
        let mut matched = false;
        for token in tokens {
            if !rest.starts_with(token) {
                continue;
            }
            let value = match token {
                "YYYY" => format!("{:04}", local.year()),
                "YY" => format!("{:02}", local.year().rem_euclid(100)),
                "MM" => format!("{:02}", local.month()),
                "DD" => format!("{:02}", local.day()),
                "HH" => format!("{:02}", local.hour()),
                "mm" => format!("{:02}", local.minute()),
                "ss" | "SS" => format!("{:02}", local.second()),
                "SSS" | "fff" => format!("{:03}", local.nanosecond() / 1_000_000),
                "SSSSSS" | "ffffff" => format!("{:06}", local.nanosecond() / 1_000),
                "Z" => {
                    let offset = local.offset().local_minus_utc();
                    let sign = if offset < 0 { '-' } else { '+' };
                    let offset = offset.abs();
                    format!("{sign}{:02}:{:02}", offset / 3600, (offset % 3600) / 60)
                }
                _ => unreachable!(),
            };
            output.push_str(&value);
            rest = &rest[token.len()..];
            matched = true;
            break;
        }
        if !matched {
            let Some(character) = rest.chars().next() else {
                break;
            };
            output.push(character);
            rest = &rest[character.len_utf8()..];
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn default_keeps_current_time_only_format() {
        let local = chrono::Local
            .with_ymd_and_hms(2026, 12, 18, 23, 45, 1)
            .single()
            .unwrap();
        let timestamp = local.timestamp_nanos_opt().unwrap();
        assert_eq!(format_timestamp(timestamp, ""), "23:45:01.000000");
        assert_eq!(format_timestamp(timestamp, "   "), "23:45:01.000000");
    }

    #[test]
    fn formats_date_time_tokens_and_fractions() {
        let local = chrono::Local
            .with_ymd_and_hms(2026, 12, 18, 23, 45, 1)
            .single()
            .unwrap();
        let timestamp = local.timestamp_nanos_opt().unwrap();
        assert_eq!(
            format_timestamp(timestamp, "YYYY/MM/DD HH:mm:SS"),
            "2026/12/18 23:45:01"
        );
        assert_eq!(
            format_timestamp(timestamp, "YYYY-MM-DD HH:mm:ss.SSS"),
            "2026-12-18 23:45:01.000"
        );
        assert_eq!(
            format_timestamp(timestamp, "YY-MM-DD HH:mm:ss.SSSSSS"),
            "26-12-18 23:45:01.000000"
        );
    }
}
