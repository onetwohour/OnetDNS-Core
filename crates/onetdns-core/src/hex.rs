//! Lowercase hexadecimal, the one spelling the server writes.

const DIGITS: &[u8; 16] = b"0123456789abcdef";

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
    }
}
