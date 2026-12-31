use onetdns_core::date::{digits_from_unix, unix_from_digits};

use crate::TlsError;

/// RFC 5280: UTCTime through 2049, GeneralizedTime from 2050.
const UTC_YEARS: std::ops::Range<&[u8]> = b"1950"..b"2050";

pub fn parse_time(tlv: crate::der::Tlv) -> Result<i64, TlsError> {
    let mut digits = [0; 14];
    match (tlv.tag, tlv.value) {
        (0x17, [text @ .., b'Z']) if text.len() == 12 => {
            digits[..2].copy_from_slice(if text[0] < b'5' { b"20" } else { b"19" });
            digits[2..].copy_from_slice(text);
        }
        (0x18, [text @ .., b'Z']) if text.len() == 14 => digits.copy_from_slice(text),
        _ => return Err(TlsError::BadCert),
    }
    unix_from_digits(&digits).ok_or(TlsError::BadCert)
}

pub fn encode_time(unix: i64) -> Vec<u8> {
    let digits = digits_from_unix(unix);
    let (tag, text) = if UTC_YEARS.contains(&&digits[..4]) {
        (0x17, &digits[2..])
    } else {
        (0x18, &digits[..])
    };
    [&[tag, text.len() as u8 + 1], text, b"Z"].concat()
}

#[cfg(test)]
#[path = "../../tests/unit/x509/time.rs"]
mod tests;
