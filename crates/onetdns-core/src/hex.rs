use crate::ascii::push_ascii;

pub(crate) const DIGITS: &[u8; 16] = b"0123456789abcdef";

pub fn push_hex(out: &mut String, bytes: &[u8]) {
    out.reserve(bytes.len().saturating_mul(2));
    for bytes in bytes.chunks(32) {
        let mut text = [[0; 2]; 32];
        for (text, byte) in text.iter_mut().zip(bytes) {
            *text = [byte >> 4, byte & 0x0f].map(|digit| DIGITS[usize::from(digit)]);
        }
        push_ascii(out, text[..bytes.len()].as_flattened());
    }
}

pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::new();
    push_hex(&mut out, bytes);
    out
}

const VALUES: [u8; 256] = {
    let mut values = [u8::MAX; 256];
    let mut value = 0;
    while value < DIGITS.len() {
        values[DIGITS[value] as usize] = value as u8;
        values[DIGITS[value].to_ascii_uppercase() as usize] = value as u8;
        value += 1;
    }
    values
};

pub fn from_hex(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    read_hex(&[text], &mut out)?;
    Some(out)
}

pub fn read_hex(parts: &[&str], out: &mut Vec<u8>) -> Option<()> {
    out.reserve(parts.iter().map(|part| part.len()).sum::<usize>() / 2);
    let mut high = None;
    for part in parts {
        let mut digits = part.as_bytes();
        if let (Some(first), Some((&second, rest))) = (high, digits.split_first()) {
            out.push(byte([first, second])?);
            (high, digits) = (None, rest);
        }
        let (pairs, odd) = digits.as_chunks();
        for &pair in pairs {
            out.push(byte(pair)?);
        }
        high = odd.first().copied().or(high);
    }
    high.is_none().then_some(())
}

fn byte([high, low]: [u8; 2]) -> Option<u8> {
    let (high, low) = (VALUES[usize::from(high)], VALUES[usize::from(low)]);
    (high | low < 16).then_some(high << 4 | low)
}

pub fn from_hex_array<const N: usize>(text: &str) -> Option<[u8; N]> {
    let (pairs, []) = text.as_bytes().as_chunks() else {
        return None;
    };
    let mut out = [0; N];
    if pairs.len() != N {
        return None;
    }
    for (out, &pair) in out.iter_mut().zip(pairs) {
        *out = byte(pair)?;
    }
    Some(out)
}

pub fn from_lower_hex_array<const N: usize>(text: &str) -> Option<[u8; N]> {
    let upper = text.bytes().any(|digit| digit.is_ascii_uppercase());
    from_hex_array(text).filter(|_| !upper)
}

#[cfg(test)]
#[path = "../tests/unit/hex.rs"]
mod tests;
