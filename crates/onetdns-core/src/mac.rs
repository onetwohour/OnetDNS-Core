use std::fmt;

use crate::from_hex_array;
use crate::hex::DIGITS;

/// The low bit of the first octet marks broadcast and multicast.
pub fn names_device(mac: [u8; 6]) -> bool {
    mac != [0; 6] && mac[0] & 1 == 0
}

/// The second-lowest bit of the first octet; phones make up one per network.
pub fn locally_administered(mac: [u8; 6]) -> bool {
    mac[0] & 0b10 != 0
}

/// Held inline, so a copy never allocates.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct MacText([u8; 17]);

impl MacText {
    pub fn new(mac: [u8; 6]) -> Self {
        let mut text = [b':'; 17];
        for (byte, pair) in mac.into_iter().zip(text.chunks_mut(3)) {
            pair[0] = DIGITS[usize::from(byte >> 4)];
            pair[1] = DIGITS[usize::from(byte & 0x0f)];
        }
        Self(text)
    }

    pub fn as_str(&self) -> &str {
        // SAFETY: `new` writes only ASCII hex digits and colons.
        unsafe { std::str::from_utf8_unchecked(&self.0) }
    }
}

impl fmt::Display for MacText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.as_str(), f)
    }
}

impl fmt::Debug for MacText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut groups = text.trim().split([':', '-']);
    let mut mac = [0u8; 6];
    for byte in &mut mac {
        *byte = u8::from_be_bytes(from_hex_array(groups.next()?)?);
    }
    groups.next().is_none().then_some(mac)
}

#[cfg(test)]
#[path = "../tests/unit/mac.rs"]
mod tests;
