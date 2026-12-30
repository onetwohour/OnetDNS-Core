use super::*;

#[test]
/// Otherwise NOTIFY would not find the zone.
fn secondary_scheduler_key_matches_notify_name_canonical_form() {
    let config = onetdns_config::SecondaryZone {
        origin: "MiXeD.Secondary.Test.".to_string(),
        file: None,
        primary: Some("192.0.2.53".parse().unwrap()),
        primary_port: Some(53),
        tsig_key: None,
    };
    let entry = XferEntry::from_cfg(&config, XferRole::Zone).unwrap();
    assert_eq!(
        entry.name,
        onetdns_proto::Name::from_str("mixed.secondary.test").unwrap(),
        "일정의 키와 질의에 쓰는 이름은 소문자여야 합니다"
    );
}

#[test]
fn soa_timers_stand_but_no_zone_is_asked_twice_within_the_soa_timeout() {
    let floor = SOA_TIMEOUT.as_secs();
    assert_eq!(
        (refresh_delay(0), retry_delay(0)),
        (floor, floor),
        "0 을 보내는 프라이머리도 SOA 시간 제한마다 한 번만 묻습니다"
    );
    assert_eq!(
        (refresh_delay(u64::from(u32::MAX)), retry_delay(7_200)),
        (u64::from(u32::MAX), 7_200),
        "얼마나 오래 확인하지 않을지는 프라이머리가 정합니다"
    );
}
