//! MAC address text: one lowercase colon-separated spelling, and reading it back.

use crate::from_hex_array;

/// Lowercase, colon-separated.
pub fn normalize_mac(s: &str) -> String {
    s.trim().to_ascii_lowercase().replace('-', ":")
}

/// The spelling `normalize_mac` gives.
pub fn mac_text(mac: [u8; 6]) -> String {
    let [a, b, c, d, e, f] = mac;
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}

/// Reads the spelling `mac_text` gives, in either case.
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
            mac_text([0xaa, 0xbb, 0x0c, 0xdd, 0xee, 0x0f]),
            normalize_mac("AA-BB-0C-DD-EE-0F")
        );
    }

    #[test]
    fn parse_reads_what_mac_text_writes() {
        let mac = [0x00, 0x1a, 0x2b, 0xff, 0xcc, 0x01];
        assert_eq!(parse_mac(&mac_text(mac)), Some(mac));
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
