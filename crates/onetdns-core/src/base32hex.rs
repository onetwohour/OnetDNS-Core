//! Base32 with the extended hex alphabet (RFC 4648), as NSEC3 writes hashed owner names. Unpadded,
//! since `=` cannot appear in a DNS name; output is always lowercase.

const DIGITS: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";

/// The lowercase base32hex of `bytes`.
pub fn to_base32hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() / 5 * 8 + 8);
    let mut acc = 0u16;
    let mut bits = 0u32;
    for &byte in bytes {
        acc = (acc << 8) | u16::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(DIGITS[usize::from((acc >> bits) & 0x1f)]));
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(DIGITS[usize::from((acc << (5 - bits)) & 0x1f)]));
    }
    out
}

/// Decodes digits of either case. Every byte has one spelling: a length that leaves five or more
/// bits over, or leftover bits that are not zero, is refused, so two spellings of one hash cannot
/// compare as different owners.
pub fn from_base32hex(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![0; text.len() / 8 * 5 + text.len() % 8 * 5 / 8];
    decode(text, &mut out)?;
    Some(out)
}

/// [`from_base32hex`] of exactly `N` bytes.
pub fn from_base32hex_array<const N: usize>(text: &[u8]) -> Option<[u8; N]> {
    let mut out = [0; N];
    decode(text, &mut out)?;
    Some(out)
}

/// Fills `out` exactly, or fails.
fn decode(text: &[u8], out: &mut [u8]) -> Option<()> {
    let mut bytes = out.iter_mut();
    let mut acc = 0u16;
    let mut bits = 0u32;
    for &digit in text {
        acc = (acc << 5) | u16::from(value(digit)?);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            *bytes.next()? = (acc >> bits) as u8;
            acc &= (1 << bits) - 1;
        }
    }
    (bits < 5 && acc == 0 && bytes.next().is_none()).then_some(())
}

fn value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'v' => Some(digit - b'a' + 10),
        b'A'..=b'V' => Some(digit - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_4648_vectors_round_trip() {
        for (data, text) in [
            ("", ""),
            ("f", "co"),
            ("fo", "cpng"),
            ("foo", "cpnmu"),
            ("foob", "cpnmuog"),
            ("fooba", "cpnmuoj1"),
            ("foobar", "cpnmuoj1e8"),
        ] {
            assert_eq!(to_base32hex(data.as_bytes()), text);
            assert_eq!(
                from_base32hex(text.as_bytes()).as_deref(),
                Some(data.as_bytes())
            );
            assert_eq!(
                from_base32hex(text.to_ascii_uppercase().as_bytes()).as_deref(),
                Some(data.as_bytes()),
                "대문자도 같은 값으로 풀어야 합니다"
            );
        }
    }

    #[test]
    /// Otherwise one hash would have several spellings.
    fn every_byte_string_has_one_spelling() {
        assert_eq!(from_base32hex(b"00"), Some(vec![0]));
        assert_eq!(from_base32hex(b"0"), None, "5비트가 남는 길이");
        assert_eq!(from_base32hex(b"01"), None, "남는 비트가 0이 아님");
        assert_eq!(from_base32hex(b"co======"), None, "패딩");
        assert_eq!(from_base32hex(b"cw"), None, "알파벳 밖의 글자");
    }

    #[test]
    fn an_array_takes_exactly_its_length() {
        let hash = [0xa5; 20];
        let text = to_base32hex(&hash);
        assert_eq!(text.len(), 32);
        assert_eq!(from_base32hex_array::<20>(text.as_bytes()), Some(hash));
        assert_eq!(from_base32hex_array::<20>(&text.as_bytes()[..31]), None);
        assert_eq!(
            from_base32hex_array::<20>(format!("{text}0").as_bytes()),
            None
        );
        assert_eq!(
            from_base32hex_array::<20>(format!("{text}00").as_bytes()),
            None
        );
    }
}
