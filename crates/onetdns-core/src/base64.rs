//! RFC 4648.

use crate::ascii::push_ascii;

const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const STANDARD_VALUES: [u8; 256] = values(STANDARD);
const URL_VALUES: [u8; 256] = values(URL);

const fn values(digits: &[u8; 64]) -> [u8; 256] {
    let mut values = [u8::MAX; 256];
    let mut value = 0;
    while value < digits.len() {
        values[digits[value] as usize] = value as u8;
        value += 1;
    }
    values
}

pub fn push_base64(out: &mut String, bytes: &[u8]) {
    out.reserve(bytes.len().div_ceil(3) * 4);
    encode(out, bytes, STANDARD);
    for _ in 0..(3 - bytes.len() % 3) % 3 {
        out.push('=');
    }
}

pub fn to_base64(bytes: &[u8]) -> String {
    let mut out = String::new();
    push_base64(&mut out, bytes);
    out
}

pub fn to_base64url(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    encode(&mut out, bytes, URL);
    out
}

fn encode(out: &mut String, bytes: &[u8], digits: &[u8; 64]) {
    let spelled = |&[a, b, c]: &[u8; 3]| {
        let group = u32::from_be_bytes([0, a, b, c]);
        [18, 12, 6, 0].map(|shift| digits[(group >> shift) as usize & 63])
    };
    let (groups, rest) = bytes.as_chunks();
    for groups in groups.chunks(16) {
        let mut text = [[0; 4]; 16];
        for (text, group) in text.iter_mut().zip(groups) {
            *text = spelled(group);
        }
        push_ascii(out, text[..groups.len()].as_flattened());
    }
    if !rest.is_empty() {
        let mut last = [0; 3];
        last[..rest.len()].copy_from_slice(rest);
        push_ascii(out, &spelled(&last)[..=rest.len()]);
    }
}

pub fn from_base64(text: impl AsRef<[u8]>) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    read_base64(&[text], &mut out)?;
    Some(out)
}

pub fn read_base64(parts: &[impl AsRef<[u8]>], out: &mut Vec<u8>) -> Option<()> {
    let len: usize = parts.iter().map(|part| part.as_ref().len()).sum();
    out.reserve(len / 4 * 3 + len % 4);
    let mut text = parts
        .iter()
        .flat_map(|part| part.as_ref().iter().copied())
        .filter(|byte| !byte.is_ascii_whitespace());
    decode(
        text.by_ref().take_while(|&byte| byte != b'='),
        &STANDARD_VALUES,
        out,
    )?;
    text.all(|byte| byte == b'=').then_some(())
}

pub fn from_base64url(text: impl AsRef<[u8]>) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    read_base64url(text.as_ref(), &mut out)?;
    Some(out)
}

/// RFC 8484 allows neither padding nor whitespace.
pub fn read_base64url(text: &[u8], out: &mut Vec<u8>) -> Option<()> {
    out.reserve(text.len() / 4 * 3 + text.len() % 4);
    let (groups, rest) = text.as_chunks::<4>();
    for group in groups {
        let [a, b, c, d] = group.map(|digit| u32::from(URL_VALUES[usize::from(digit)]));
        if a | b | c | d > 63 {
            return None;
        }
        let bytes = (a << 18 | b << 12 | c << 6 | d).to_be_bytes();
        out.extend_from_slice(&bytes[1..]);
    }
    decode(rest.iter().copied(), &URL_VALUES, out)
}

/// Every byte string has one spelling, or two texts could name the same key.
fn decode(
    mut digits: impl Iterator<Item = u8>,
    values: &[u8; 256],
    out: &mut Vec<u8>,
) -> Option<()> {
    let (mut acc, mut bits) = (0u32, 0);
    digits.try_for_each(|digit| {
        let value = values[usize::from(digit)];
        if value == u8::MAX {
            return None;
        }
        acc = acc << 6 | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
        Some(())
    })?;
    (bits < 6 && acc == 0).then_some(())
}

#[cfg(test)]
#[path = "../tests/unit/base64.rs"]
mod tests;
