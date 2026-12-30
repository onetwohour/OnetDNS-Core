use super::*;

#[test]
fn days_from_civil_known() {
    assert_eq!(days_from_civil(1970, 1, 1), 0);
    assert_eq!(days_from_civil(2000, 1, 1), 10957);
    assert_eq!(days_from_civil(2021, 1, 1) * 86400, 1609459200);
}

#[test]
fn encoded_times_parse_back_on_both_sides_of_2050() {
    let utc_end = days_from_civil(2049, 12, 31) * 86400 + 86399;
    for unix in [0, 951_782_400, 1_609_459_199, utc_end, utc_end + 1] {
        let der = encode_time(unix);
        let tlv = crate::der::Der::new(&der).next().unwrap();
        assert_eq!(parse_time(tlv), Ok(unix), "{unix}");
    }
    assert_eq!(encode_time(utc_end), b"\x17\x0d491231235959Z");
    assert_eq!(encode_time(utc_end + 1), b"\x18\x0f20500101000000Z");
}

fn utctime(s: &[u8]) -> crate::der::Tlv<'_> {
    crate::der::Tlv {
        tag: 0x17,
        value: s,
    }
}

#[test]
fn parse_time_rejects_malformed() {
    assert!(parse_time(utctime(b"240101000000Z")).is_ok());

    assert!(parse_time(utctime(b"241301000000Z")).is_err(), "월 13");
    assert!(parse_time(utctime(b"240132000000Z")).is_err(), "일 32");
    assert!(parse_time(utctime(b"240230000000Z")).is_err(), "2월 30일");
    assert!(parse_time(utctime(b"240101240000Z")).is_err(), "시 24");
    assert!(parse_time(utctime(b"240101006100Z")).is_err(), "분 61");

    assert!(parse_time(utctime(b"240101000000")).is_err(), "Z 없음");
    assert!(parse_time(utctime(b"240101000000Z00")).is_err(), "trailing");

    assert!(parse_time(utctime(b"240229000000Z")).is_ok());
    assert!(parse_time(utctime(b"230229000000Z")).is_err());
}
