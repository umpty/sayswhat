//! Times as text, in UTC.

const DAY: i64 = 86_400_000;

/// `2026-01-31T12:00:00.000Z` for milliseconds since 1970.
#[expect(
    clippy::cast_possible_truncation,
    reason = "whole milliseconds are all that is shown"
)]
pub fn write(milliseconds: f64) -> String {
    let all = milliseconds as i64;
    let (day, rest) = (all.div_euclid(DAY), all.rem_euclid(DAY));
    // Days are counted from March, so that the day of a leap year comes last.
    let shifted = day + 719_468;
    let era = shifted.div_euclid(146_097);
    let of_era = shifted.rem_euclid(146_097);
    let year = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year + year / 4 - year / 100);
    let part = (5 * of_year + 2) / 153;
    let date = of_year - (153 * part + 2) / 5 + 1;
    let month = if part < 10 { part + 3 } else { part - 9 };
    let year = year + era * 400 + i64::from(month <= 2);
    let (hour, minute, second) = (rest / 3_600_000, rest / 60_000 % 60, rest / 1000 % 60);
    format!(
        "{year:04}-{month:02}-{date:02}T{hour:02}:{minute:02}:{second:02}.{:03}Z",
        rest % 1000
    )
}

/// Reads such a time, also with an offset such as `+01:00`.
#[expect(clippy::cast_precision_loss, reason = "a time of this era fits")]
pub fn read(text: &str) -> Option<f64> {
    let number = |from: usize, to: usize| -> Option<i64> {
        let part = text.get(from..to)?;
        part.bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| part.parse().ok())?
    };
    let sign = |at: usize, wanted: &[u8]| {
        text.as_bytes()
            .get(at)
            .filter(|byte| wanted.contains(byte))
            .copied()
    };
    let (year, month, date) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    sign(4, b"-")?;
    sign(10, b"T ")?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&date)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let rest = &text[19..];
    let digits = rest.strip_prefix('.').map_or(0, |rest| {
        rest.bytes().take_while(u8::is_ascii_digit).count()
    });
    let part: f64 = if digits > 0 {
        format!("0{}", &rest[..=digits]).parse().ok()?
    } else {
        0.0
    };
    let zone = &rest[if digits > 0 { digits + 1 } else { 0 }..];
    let offset = match zone.as_bytes() {
        [] | [b'Z' | b'z'] => 0,
        [plus @ (b'+' | b'-'), ..] => {
            let digits: String = zone[1..].chars().filter(char::is_ascii_digit).collect();
            let hours: i64 = digits.get(..2)?.parse().ok()?;
            let minutes: i64 = digits.get(2..4).unwrap_or("0").parse().ok()?;
            (hours * 60 + minutes) * if *plus == b'-' { -1 } else { 1 }
        }
        _ => return None,
    };
    let (year, part_of_year) = if month <= 2 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let of_year = (153 * part_of_year + 2) / 5 + date - 1;
    let day = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;
    let seconds = day * 86_400 + hour * 3600 + minute * 60 + second - offset * 60;
    Some(seconds as f64 * 1000.0 + part * 1000.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_and_reads() {
        for (milliseconds, text) in [
            (0.0, "1970-01-01T00:00:00.000Z"),
            (951_782_400_123.0, "2000-02-29T00:00:00.123Z"),
            (1_798_761_599_999.0, "2026-12-31T23:59:59.999Z"),
            (-1.0, "1969-12-31T23:59:59.999Z"),
        ] {
            assert_eq!(write(milliseconds), text);
            assert!((read(text).unwrap() - milliseconds).abs() < 0.01);
        }
        assert_eq!(
            read("2026-01-01T01:30:00+01:30"),
            read("2026-01-01T00:00:00Z")
        );
        assert_eq!(
            read("2026-01-01T00:00:00-0100"),
            read("2026-01-01T01:00:00")
        );
        for wrong in [
            "",
            "2026",
            "2026-13-01T00:00:00Z",
            "2026-01-01T00:00:00X",
            "aaaa-01-01T00:00:00Z",
            "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
        ] {
            assert_eq!(read(wrong), None, "{wrong}");
        }
    }
}
