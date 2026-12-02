//! Foundation `.iso8601` date strategy (ISO8601DateFormatter, internet date time).
//!
//! Observed Foundation behavior, pinned by the shared parity fixtures: numeric
//! fields take every consecutive digit, overflowing time/day fields roll over, fractional seconds are
//! accepted at millisecond resolution, offsets are `Z`, `±HH`, `±HH:MM` or `±HHMM`,
//! text after a complete date is ignored, and encoding writes whole UTC seconds
//! (floor).
use super::Code;

/// `None` when the date is too far out for i64 days; `month` is already 1...12.
fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    let y = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.checked_mul(146_097)?.checked_add(doe - 719_468)
}
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

struct Cursor<'a> {
    bytes: &'a [u8],
    index: usize,
}
impl Cursor<'_> {
    fn digits(&mut self, min: usize, max: usize) -> Result<i64, Code> {
        let start = self.index;
        while self.index < self.bytes.len()
            && self.index - start < max
            && self.bytes[self.index].is_ascii_digit()
        {
            self.index += 1;
        }
        if self.index - start < min {
            return Err(Code::InvalidInput);
        }
        std::str::from_utf8(&self.bytes[start..self.index])
            .ok()
            .and_then(|t| t.parse().ok())
            .ok_or(Code::InvalidInput)
    }
    fn literal(&mut self, byte: u8) -> Result<(), Code> {
        if self.bytes.get(self.index) == Some(&byte) {
            self.index += 1;
            Ok(())
        } else {
            Err(Code::InvalidInput)
        }
    }
}

/// Seconds since 1970 (fractional), or `InvalidInput`.
pub fn parse(text: &str) -> Result<f64, Code> {
    let mut c = Cursor {
        bytes: text.as_bytes(),
        index: 0,
    };
    let year = c.digits(1, 18)?;
    c.literal(b'-')?;
    let month = c.digits(1, 18)?;
    c.literal(b'-')?;
    let day = c.digits(1, 18)?;
    c.literal(b'T')?;
    let hour = c.digits(1, 18)?;
    c.literal(b':')?;
    let minute = c.digits(1, 18)?;
    c.literal(b':')?;
    let second = c.digits(1, 18)?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(Code::InvalidInput);
    }
    let mut millis = 0;
    if c.bytes.get(c.index) == Some(&b'.') {
        c.index += 1;
        let start = c.index;
        while c.bytes.get(c.index).is_some_and(u8::is_ascii_digit) {
            c.index += 1;
        }
        let fraction = &text[start..c.index];
        if fraction.is_empty() {
            return Err(Code::InvalidInput);
        }
        millis = format!("{fraction:0<3}")[..3]
            .parse::<i64>()
            .map_err(|_| Code::InvalidInput)?;
    }
    let offset = match c.bytes.get(c.index) {
        Some(b'Z') => 0,
        Some(&sign @ (b'+' | b'-')) => {
            c.index += 1;
            let hours = c.digits(2, 2)?;
            let colon = c.bytes.get(c.index) == Some(&b':');
            let rest = &c.bytes[c.index + usize::from(colon)..];
            let minutes = if rest.len() >= 2 && rest[..2].iter().all(u8::is_ascii_digit) {
                c.index += usize::from(colon);
                c.digits(2, 2)?
            } else {
                0 // `±HH` alone is accepted; the remainder is ignored.
            };
            if hours > 23 || minutes > 59 {
                return Err(Code::InvalidInput);
            }
            (hours * 3600 + minutes * 60) * if sign == b'-' { -1 } else { 1 }
        }
        _ => return Err(Code::InvalidInput),
    };
    // Foundation's formatter accepts a valid prefix and ignores trailing text.
    // Fields may roll over, as in Foundation, but never past i64 seconds.
    let whole = days_from_civil(year, month, 1)
        .and_then(|days| days.checked_add(day - 1)?.checked_mul(86_400))
        .and_then(|s| s.checked_add(hour.checked_mul(3600)?))
        .and_then(|s| s.checked_add(minute.checked_mul(60)?))
        .and_then(|s| s.checked_add(second)?.checked_sub(offset))
        .ok_or(Code::InvalidInput)?;
    Ok(whole as f64 + millis as f64 / 1000.0)
}

pub fn encode(seconds: f64) -> String {
    let whole = seconds.floor() as i64;
    let (days, rest) = (whole.div_euclid(86_400), whole.rem_euclid(86_400));
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_fields_are_invalid_instead_of_overflowing() {
        for text in [
            "2026-01-01T9999999999999999:00:00Z",
            "2026-01-01T00:999999999999999999:00Z",
            "999999999999999999-01-01T00:00:00Z",
            "999999999999999999-03-01T00:00:00Z",
        ] {
            assert_eq!(parse(text), Err(Code::InvalidInput), "{text}");
        }
        // Rollover that still fits keeps Foundation's behaviour.
        assert_eq!(parse("1970-01-01T25:00:00Z"), Ok(90_000.0));
    }

    #[test]
    fn lenient_foundation_forms() {
        let base = parse("2026-01-02T03:04:05Z").unwrap();
        assert_eq!(base, 1_767_323_045.0);
        assert_eq!(encode(base), "2026-01-02T03:04:05Z");
        assert_eq!(
            encode(parse("2026-02-30T00:00:00Z").unwrap()),
            "2026-03-02T00:00:00Z"
        );
        assert_eq!(
            encode(parse("2026-01-02T05:04:05+02:00").unwrap()),
            "2026-01-02T03:04:05Z"
        );
        assert_eq!(
            encode(parse("2026-1-2T3:4:5Z").unwrap()),
            "2026-01-02T03:04:05Z"
        );
        assert_eq!(
            encode(parse("1969-12-31T23:59:59.75Z").unwrap()),
            "1969-12-31T23:59:59Z"
        );
        assert_eq!(
            encode(parse("0000-01-01T00:00:00Z").unwrap()),
            "0000-01-01T00:00:00Z"
        );
        assert_eq!(parse("2026-01-02T03:04:05Z%trailing").unwrap(), base);
        // Seconds "02026" and a bare "-01" offset, as Foundation reads them.
        assert_eq!(
            encode(parse("2026-01-02T03:04:02026-01-02T03:04:05Z5Z").unwrap()),
            "2026-01-02T04:37:46Z"
        );
        for bad in [
            "2026-13-01T00:00:00Z",
            "2026-01-02t03:04:05z",
            "2026-01-02T03:04:05",
            "2026-01-02T03:04:05.Z",
            "2026-01-02T03:04:05+99:99",
            "20260102T030405Z",
            "+2026-01-02T03:04:05Z",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
