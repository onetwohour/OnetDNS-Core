//! RFC 4648, unpadded: `=` cannot appear in a DNS name.

const DIGITS: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";

pub fn to_base32hex(bytes: &[u8]) -> String {
    base32hex_digits(bytes).map(char::from).collect()
}

pub fn base32hex_digits(bytes: &[u8]) -> impl Iterator<Item = u8> + '_ {
    (0..bytes.len() * 8).step_by(5).map(|bit| {
        let next = bytes.get(bit / 8 + 1).copied().unwrap_or_default();
        let pair = u16::from_be_bytes([bytes[bit / 8], next]);
        DIGITS[usize::from(pair >> (11 - bit % 8)) & 31]
    })
}

/// Every byte has one spelling, or two of one hash could compare as different owners.
pub fn from_base32hex(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    read_base32hex(text, &mut out)?;
    Some(out)
}

pub fn read_base32hex(text: &[u8], out: &mut Vec<u8>) -> Option<()> {
    let start = out.len();
    out.resize(start + text.len() / 8 * 5 + text.len() % 8 * 5 / 8, 0);
    decode(text, &mut out[start..])
}

pub fn from_base32hex_array<const N: usize>(text: &[u8]) -> Option<[u8; N]> {
    let mut out = [0; N];
    decode(text, &mut out)?;
    Some(out)
}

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
#[path = "../tests/unit/base32hex.rs"]
mod tests;
