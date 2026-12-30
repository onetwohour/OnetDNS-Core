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
