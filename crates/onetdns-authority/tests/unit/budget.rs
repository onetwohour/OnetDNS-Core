use super::*;

const APEX: &str = "@ 60 SOA ns h 1 60 60 60 60\n@ 60 NS ns\n";

fn zone(origin: &str, hosts: usize) -> Zone {
    let mut text = format!("$ORIGIN {origin}.\n{APEX}");
    for host in 0..hosts {
        text.push_str(&format!("h{host} 60 A 192.0.2.1\n"));
    }
    crate::parse_zone(&text, origin).unwrap()
}

#[test]
fn a_zone_is_charged_for_the_data_its_records_hold() {
    let text = |strings: usize| {
        let rdata = vec![format!("\"{}\"", "x".repeat(255)); strings].join(" ");
        crate::parse_zone(
            &format!("$ORIGIN t.test.\n{APEX}@ 60 TXT {rdata}\n"),
            "t.test",
        )
        .unwrap()
    };
    let (small, large) = (text(1), text(200));
    assert_eq!(small.record_arena.len(), large.record_arena.len());
    assert!(
        large.footprint() - small.footprint() >= 199 * 256,
        "레코드 수가 같아도 RDATA 가 큰 영역은 그만큼 더 셈해야 합니다: {} / {}",
        small.footprint(),
        large.footprint()
    );
}

#[test]
fn a_source_takes_zones_until_they_and_their_records_fill_the_budget() {
    let (small, large) = (zone("small.test", 0), zone("large.test", 2));
    let mut zones = SourceZones {
        left: small.footprint() + large.footprint(),
        ..SourceZones::default()
    };
    zones.push("small", small).unwrap();
    zones.push("large", large).unwrap();
    assert!(
        zones.push("more", zone("more.test", 0)).is_err(),
        "예산을 다 쓴 원본이 영역을 더 받았습니다"
    );
    assert_eq!(zones.store().len(), 2);
}

#[test]
fn a_zone_stops_at_the_size_of_a_whole_source() {
    let strings = Record::new(
        onetdns_proto::Name::root(),
        60,
        onetdns_proto::RData::Txt(vec![Vec::new(); 100]),
    );
    let mut footprint = ZoneFootprint(SOURCE_BYTES - strings.footprint());
    assert!(
        footprint.add(&strings).is_ok(),
        "원본 하나의 예산까지는 받아야 합니다"
    );
    let over = footprint.add(&strings);
    assert!(
        over.as_ref()
            .is_err_and(|error| error.contains("size limit")),
        "원본 하나보다 큰 영역을 받았습니다: {over:?}"
    );
}

#[test]
fn no_source_takes_a_zone_text_over_the_zone_budget() {
    // The first line is invalid, so a text within the budget fails there instead of being
    // parsed whole.
    let mut text = "$ORIGIN\n;".to_string();
    text.push_str(&"x".repeat(ZONE_BYTES + 1 - text.len()));
    let refusal = |text: &str| match crate::source::read_source_zone(text, "big.test", None) {
        Ok(_) => panic!("값이 없는 $ORIGIN 을 받았습니다"),
        Err(error) => error,
    };
    let over = refusal(&text);
    assert!(over.contains("size limit"), "{over}");
    text.pop();
    let within = refusal(&text);
    assert!(
        !within.contains("size limit"),
        "예산 안의 텍스트를 크기로 거절했습니다: {within}"
    );
}
