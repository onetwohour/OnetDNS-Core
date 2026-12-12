//! Hex encoding and decoding. Output is always lowercase.

pub(crate) const DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Appends the lowercase hex of `bytes` to `out`.
pub fn push_hex(out: &mut String, bytes: &[u8]) {
    out.reserve(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
}

/// The lowercase hex of `bytes`.
pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::new();
    push_hex(&mut out, bytes);
    out
}

/// Decodes hex digits of either case; `None` on any other character or an odd number of digits.
pub fn from_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let mut out = vec![0; text.len() / 2];
    decode(&mut out, text, nibble)?;
    Some(out)
}

/// [`from_hex`] of exactly `N` bytes.
pub fn from_hex_array<const N: usize>(text: &str) -> Option<[u8; N]> {
    array(text, nibble)
}

/// [`from_hex_array`] that refuses uppercase, for formats that compare hex as text.
pub fn from_lower_hex_array<const N: usize>(text: &str) -> Option<[u8; N]> {
    array(text, lower_nibble)
}

fn array<const N: usize>(text: &str, nibble: fn(u8) -> Option<u8>) -> Option<[u8; N]> {
    if text.len() != N.saturating_mul(2) {
        return None;
    }
    let mut out = [0; N];
    decode(&mut out, text, nibble)?;
    Some(out)
}

/// `text` holds exactly two digits per byte of `out`.
fn decode(out: &mut [u8], text: &str, nibble: fn(u8) -> Option<u8>) -> Option<()> {
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        *byte = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(())
}

fn lower_nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

fn nibble(digit: u8) -> Option<u8> {
    lower_nibble(digit.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_byte_is_two_lowercase_digits() {
        assert_eq!(to_hex(&[]), "");
        assert_eq!(to_hex(&[0x00, 0x1f, 0xa0, 0xff]), "001fa0ff");
        let mut out = "mac:".to_string();
        push_hex(&mut out, &[0x0a, 0xbc]);
        assert_eq!(out, "mac:0abc");
        let every: Vec<u8> = (0..=255).collect();
        let text = to_hex(&every);
        for (byte, pair) in every.iter().zip(text.as_bytes().chunks(2)) {
            let pair = std::str::from_utf8(pair).unwrap();
            assert_eq!(u8::from_str_radix(pair, 16), Ok(*byte));
            assert_eq!(pair, pair.to_ascii_lowercase());
        }
        assert_eq!(from_hex(&text), Some(every));
    }

    #[test]
    fn reading_takes_digits_of_either_case_and_nothing_else() {
        assert_eq!(from_hex(""), Some(Vec::new()));
        assert_eq!(from_hex("001FA0ff"), Some(vec![0x00, 0x1f, 0xa0, 0xff]));
        assert_eq!(from_hex_array::<2>("aBcD"), Some([0xab, 0xcd]));
        for bad in ["0", "fff", "zz", "+f", "-1", " f", "0x", "€a", "€€", "a€"] {
            assert_eq!(from_hex(bad), None, "{bad:?}");
        }
        assert_eq!(from_hex_array::<2>("abc"), None);
        assert_eq!(from_hex_array::<2>("abcdef"), None);
        assert_eq!(from_lower_hex_array::<2>("abcd"), Some([0xab, 0xcd]));
        assert_eq!(from_lower_hex_array::<2>("aBcd"), None);
    }
}
