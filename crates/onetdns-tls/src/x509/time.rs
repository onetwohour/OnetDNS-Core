//! UTCTime and GeneralizedTime, read into and written from Unix seconds.

use crate::TlsError;

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Both two-digit and four-digit year forms occur.
pub fn parse_time(tlv: crate::der::Tlv) -> Result<i64, TlsError> {
    let s = tlv.value;
    let digs = |b: &[u8]| -> Option<i64> {
        let mut n = 0i64;
        for &c in b {
            if !c.is_ascii_digit() {
                return None;
            }
            n = n * 10 + (c - b'0') as i64;
        }
        Some(n)
    };
    let (year, rest) = match tlv.tag {
        0x17 => {
            if s.len() != 13 || s[12] != b'Z' {
                return Err(TlsError::BadCert);
            }
            let yy = digs(&s[0..2]).ok_or(TlsError::BadCert)?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, &s[2..12])
        }
        0x18 => {
            if s.len() != 15 || s[14] != b'Z' {
                return Err(TlsError::BadCert);
            }
            (digs(&s[0..4]).ok_or(TlsError::BadCert)?, &s[4..14])
        }
        _ => return Err(TlsError::BadCert),
    };
    let mo = digs(&rest[0..2]).ok_or(TlsError::BadCert)?;
    let d = digs(&rest[2..4]).ok_or(TlsError::BadCert)?;
    let h = digs(&rest[4..6]).ok_or(TlsError::BadCert)?;
    let mi = digs(&rest[6..8]).ok_or(TlsError::BadCert)?;
    let se = digs(&rest[8..10]).ok_or(TlsError::BadCert)?;
    if !(1..=12).contains(&mo)
        || d < 1
        || d > days_in_month(year, mo)
        || h > 23
        || mi > 59
        || se > 60
    {
        return Err(TlsError::BadCert);
    }
    Ok(days_from_civil(year, mo, d) * 86400 + h * 3600 + mi * 60 + se)
}

/// The DER Time that RFC 5280 requires for certificate validity: UTCTime through 2049,
/// GeneralizedTime from 2050. The year must fit in four digits.
pub fn encode_time(unix: i64) -> Vec<u8> {
    let (y, m, d) = civil_from_days(unix.div_euclid(86400));
    let secs = unix.rem_euclid(86400);
    let clock = format!(
        "{m:02}{d:02}{:02}{:02}{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    );
    let (tag, text) = if (1950..2050).contains(&y) {
        (0x17, format!("{:02}{clock}", y % 100))
    } else {
        (0x18, format!("{y:04}{clock}"))
    };
    let mut out = vec![tag, text.len() as u8];
    out.extend_from_slice(text.as_bytes());
    out
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub(crate) fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_from_civil_known() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 1, 1), 10957);
        assert_eq!(days_from_civil(2021, 1, 1) * 86400, 1609459200);
    }

    #[test]
    fn encoded_times_parse_back_on_both_sides_of_2050() {
        let utc_end = days_from_civil(2049, 12, 31) * 86400 + 86399;
        for unix in [0, 951_782_400, 1_609_459_199, utc_end, utc_end + 1] {
            let der = encode_time(unix);
            let tlv = crate::der::Der::new(&der).next().unwrap();
            assert_eq!(parse_time(tlv), Ok(unix), "{unix}");
        }
        assert_eq!(encode_time(utc_end), b"\x17\x0d491231235959Z");
        assert_eq!(encode_time(utc_end + 1), b"\x18\x0f20500101000000Z");
    }

    fn utctime(s: &[u8]) -> crate::der::Tlv<'_> {
        crate::der::Tlv {
            tag: 0x17,
            value: s,
        }
    }

    #[test]
    fn parse_time_rejects_malformed() {
        assert!(parse_time(utctime(b"240101000000Z")).is_ok());

        assert!(parse_time(utctime(b"241301000000Z")).is_err(), "월 13");
        assert!(parse_time(utctime(b"240132000000Z")).is_err(), "일 32");
        assert!(parse_time(utctime(b"240230000000Z")).is_err(), "2월 30일");
        assert!(parse_time(utctime(b"240101240000Z")).is_err(), "시 24");
        assert!(parse_time(utctime(b"240101006100Z")).is_err(), "분 61");

        assert!(parse_time(utctime(b"240101000000")).is_err(), "Z 없음");
        assert!(parse_time(utctime(b"240101000000Z00")).is_err(), "trailing");

        assert!(parse_time(utctime(b"240229000000Z")).is_ok());
        assert!(parse_time(utctime(b"230229000000Z")).is_err());
    }
}
