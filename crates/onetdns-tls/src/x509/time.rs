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

fn civil_from_days(days: i64) -> (i64, i64, i64) {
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
#[path = "../../tests/unit/x509/time.rs"]
mod tests;
