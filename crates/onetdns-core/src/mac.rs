//! MAC address text: one lowercase colon-separated spelling, and reading it back.

use std::fmt;

use crate::from_hex_array;
use crate::hex::DIGITS;

/// Lowercase, colon-separated.
pub fn normalize_mac(s: &str) -> String {
    s.trim().to_ascii_lowercase().replace('-', ":")
}

/// The spelling `normalize_mac` gives, held inline so a copy never allocates.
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

/// Reads the spelling `MacText` gives, in either case.
pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut groups = text.split(':');
    let mut mac = [0u8; 6];
    for byte in &mut mac {
        *byte = u8::from_be_bytes(from_hex_array(groups.next()?)?);
    }
    groups.next().is_none().then_some(mac)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize() {
        assert_eq!(normalize_mac("AA-BB-CC-DD-EE-FF"), "aa:bb:cc:dd:ee:ff");
        assert_eq!(normalize_mac("aa:bb:cc:dd:ee:ff"), "aa:bb:cc:dd:ee:ff");
        assert_eq!(
            MacText::new([0xaa, 0xbb, 0x0c, 0xdd, 0xee, 0x0f]).as_str(),
            normalize_mac("AA-BB-0C-DD-EE-0F")
        );
    }

    #[test]
    fn parse_reads_what_mac_text_writes() {
        let mac = [0x00, 0x1a, 0x2b, 0xff, 0xcc, 0x01];
        assert_eq!(parse_mac(MacText::new(mac).as_str()), Some(mac));
        assert_eq!(
            parse_mac("AA:BB:0C:DD:EE:0F"),
            Some([0xaa, 0xbb, 0x0c, 0xdd, 0xee, 0x0f])
        );
        for bad in [
            "",
            "a:b:c:d:e:f",
            "000:1a:2b:ff:cc:01",
            "+0:1a:2b:ff:cc:01",
            "00-1a-2b-ff-cc-01",
            "00:1a:2b:ff:cc",
            "00:1a:2b:ff:cc:01:02",
            "00:1a:2b:ff:cc:01:",
        ] {
            assert_eq!(parse_mac(bad), None, "{bad:?}");
        }
    }
}
