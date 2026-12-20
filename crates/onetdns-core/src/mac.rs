//! MAC address text: one lowercase colon-separated spelling, and reading it back.

use std::fmt;

use crate::from_hex_array;
use crate::hex::DIGITS;

/// Whether a hardware address names one device. The low bit of the first octet marks a group
/// address: broadcast or multicast.
pub fn names_device(mac: [u8; 6]) -> bool {
    mac != [0; 6] && mac[0] & 1 == 0
}

/// Whether the device made `mac` up instead of taking it from its vendor's block: the second-lowest
/// bit of the first octet marks a locally administered address. Phones and computers make one up
/// per network for privacy and may change it; virtual machines use them too.
pub fn locally_administered(mac: [u8; 6]) -> bool {
    mac[0] & 0b10 != 0
}

/// Lowercase hex pairs split by colons, held inline so a copy never allocates.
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

/// Reads six hex pairs split by colons or hyphens, in either case; surrounding whitespace is
/// ignored.
pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut groups = text.trim().split([':', '-']);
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
    fn mac_text_is_lowercase_hex_split_by_colons() {
        assert_eq!(
            MacText::new([0xaa, 0xbb, 0x0c, 0xdd, 0xee, 0x0f]).as_str(),
            "aa:bb:0c:dd:ee:0f"
        );
    }

    #[test]
    fn a_made_up_address_has_the_locally_administered_bit() {
        for first in [0x02, 0x52, 0xda, 0xfe] {
            assert!(locally_administered([first, 0, 0, 0, 0, 1]), "{first:#04x}");
        }
        for first in [0x00, 0x3c, 0xb8, 0xfc] {
            assert!(
                !locally_administered([first, 0, 0, 0, 0, 1]),
                "{first:#04x}"
            );
        }
    }

    #[test]
    fn parse_reads_what_mac_text_writes() {
        let mac = [0x00, 0x1a, 0x2b, 0xff, 0xcc, 0x01];
        assert_eq!(parse_mac(MacText::new(mac).as_str()), Some(mac));
        for spelling in [
            "00:1A:2B:FF:CC:01",
            "00-1a-2b-ff-cc-01",
            " 00-1A-2B-FF-CC-01\t",
            "00-1a:2b-ff:cc-01",
        ] {
            assert_eq!(parse_mac(spelling), Some(mac), "{spelling:?}");
        }
        for bad in [
            "",
            "a:b:c:d:e:f",
            "000:1a:2b:ff:cc:01",
            "+0:1a:2b:ff:cc:01",
            "00:1a:2b:ff:cc",
            "00:1a:2b:ff:cc:01:02",
            "00:1a:2b:ff:cc:01:",
            "001a.2bff.cc01",
            "001a2bffcc01",
        ] {
            assert_eq!(parse_mac(bad), None, "{bad:?}");
        }
    }
}
