//! Time strings with the exact bytes chrono 0.4 wrote, so the wire format and error
//! text stay as they were when chrono (RUSTSEC-2026-0543) was replaced by jiff.

use std::fmt::Write;

/// RFC 3339 in UTC as chrono's `DateTime<Utc>::to_rfc3339` wrote it: `+00:00` rather
/// than `Z`, and a 0, 3, 6 or 9 digit fraction rather than jiff's trimmed one.
pub(crate) fn rfc3339(timestamp: jiff::Timestamp) -> String {
    let dt = jiff::tz::Offset::UTC.to_datetime(timestamp);
    let mut out = String::with_capacity(32);
    let year = dt.year();
    // chrono signs a year outside 0000..=9999 explicitly.
    let written = if (0..=9999).contains(&year) {
        write!(out, "{year:04}")
    } else {
        write!(out, "{year:+05}")
    };
    written
        .and_then(|()| {
            write!(
                out,
                "-{:02}-{:02}T{:02}:{:02}:{:02}",
                dt.month(),
                dt.day(),
                dt.hour(),
                dt.minute(),
                dt.second()
            )
        })
        .and_then(|()| match dt.subsec_nanosecond() {
            0 => Ok(()),
            nano if nano % 1_000_000 == 0 => write!(out, ".{:03}", nano / 1_000_000),
            nano if nano % 1_000 == 0 => write!(out, ".{:06}", nano / 1_000),
            nano => write!(out, ".{nano:09}"),
        })
        .expect("writing to a String does not fail");
    out.push_str("+00:00");
    out
}

/// A duration displayed as chrono's `TimeDelta::from_std(d).unwrap_or_default()` was:
/// ISO 8601 seconds such as `PT30S` or `PT1.5S`, and `P0D` for zero or beyond chrono's range.
#[cfg(any(feature = "client", feature = "server"))]
pub(crate) struct Iso8601Duration(pub(crate) std::time::Duration);

#[cfg(any(feature = "client", feature = "server"))]
impl std::fmt::Display for Iso8601Duration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // chrono's TimeDelta tops out at i64::MAX milliseconds.
        const MAX_SECS: u64 = (i64::MAX / 1_000) as u64;
        const MAX_NANOS: u32 = (i64::MAX % 1_000) as u32 * 1_000_000;
        let (secs, nanos) = (self.0.as_secs(), self.0.subsec_nanos());
        let in_range = secs < MAX_SECS || (secs == MAX_SECS && nanos <= MAX_NANOS);
        if !in_range || (secs == 0 && nanos == 0) {
            return f.write_str("P0D");
        }
        write!(f, "PT{secs}")?;
        if nanos > 0 {
            let fraction = format!("{nanos:09}");
            write!(f, ".{}", fraction.trim_end_matches('0'))?;
        }
        f.write_str("S")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Every expected string below is chrono 0.4.45's output for the same input.
    #[test]
    fn rfc3339_matches_chrono() {
        let cases: &[(i128, &str)] = &[
            (1736694058000000000, "2025-01-12T15:00:58+00:00"),
            (1736694058123000000, "2025-01-12T15:00:58.123+00:00"),
            (1736694058123456000, "2025-01-12T15:00:58.123456+00:00"),
            (1736694058123456789, "2025-01-12T15:00:58.123456789+00:00"),
            (1736694058000001000, "2025-01-12T15:00:58.000001+00:00"),
            (1736694058000000001, "2025-01-12T15:00:58.000000001+00:00"),
            (1736694058100000000, "2025-01-12T15:00:58.100+00:00"),
            (1736694058010000000, "2025-01-12T15:00:58.010+00:00"),
            (1736694058999999999, "2025-01-12T15:00:58.999999999+00:00"),
            (1736694058000000500, "2025-01-12T15:00:58.000000500+00:00"),
            (0, "1970-01-01T00:00:00+00:00"),
            (-1000000000, "1969-12-31T23:59:59+00:00"),
            (-500000000, "1969-12-31T23:59:59.500+00:00"),
            (-62135596800000000000, "0001-01-01T00:00:00+00:00"),
            (-62161989903993000000, "0000-03-01T12:34:56.007+00:00"),
            (-62184495477000000000, "-0001-06-15T01:02:03+00:00"),
            (-377705023200000000000, "-9999-01-02T02:00:00+00:00"),
            (253402207199999999999, "9999-12-30T21:59:59.999999999+00:00"),
            (1709251199000000000, "2024-02-29T23:59:59+00:00"),
        ];
        for &(nanos, expected) in cases {
            let timestamp = jiff::Timestamp::from_nanosecond(nanos).unwrap();
            assert_eq!(rfc3339(timestamp), expected, "{nanos} ns");
        }
    }

    #[cfg(any(feature = "client", feature = "server"))]
    #[test]
    fn iso8601_duration_matches_chrono() {
        use std::time::Duration;
        let max_secs = (i64::MAX / 1000) as u64;
        let cases: &[(Duration, &str)] = &[
            (Duration::ZERO, "P0D"),
            (Duration::from_secs(30), "PT30S"),
            (Duration::from_millis(1500), "PT1.5S"),
            (Duration::from_millis(1), "PT0.001S"),
            (Duration::from_nanos(1), "PT0.000000001S"),
            (Duration::from_nanos(100), "PT0.0000001S"),
            (Duration::from_nanos(1_000_000_010), "PT1.00000001S"),
            (Duration::from_secs(3600), "PT3600S"),
            (Duration::from_secs(86400 * 400), "PT34560000S"),
            (
                Duration::new(max_secs, 807_000_000),
                "PT9223372036854775.807S",
            ),
            (Duration::new(max_secs, 807_000_001), "P0D"),
            (Duration::new(max_secs + 1, 0), "P0D"),
            (Duration::new(u64::MAX, 999_999_999), "P0D"),
        ];
        for &(duration, expected) in cases {
            assert_eq!(
                Iso8601Duration(duration).to_string(),
                expected,
                "{duration:?}"
            );
        }
    }
}
