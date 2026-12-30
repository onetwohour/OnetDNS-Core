use super::*;
use onetdns_dnssec::sign::{sign_zone_with, DenialMode, ZoneSigner};

fn parsed(origin: &str) -> Zone {
    onetdns_authority::parse_zone(
        "@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n",
        origin,
    )
    .unwrap()
}

#[test]
fn the_zone_list_is_in_origin_order() {
    let origins: Vec<String> = (0..20).map(|index| format!("z{index:02}.test")).collect();
    let store: ZoneStore = origins.iter().map(|origin| parsed(origin)).collect();
    let listed = zones_json(&store);
    let positions: Vec<usize> = origins
        .iter()
        .map(|origin| listed.find(&format!("\"origin\":\"{origin}\"")).unwrap())
        .collect();
    assert!(
        positions.windows(2).all(|pair| pair[0] < pair[1]),
        "영역 목록이 이름순이 아닙니다: {listed}"
    );
    let listed = json::parse(&listed).unwrap();
    let first = &listed.as_array().unwrap()[0];
    assert_eq!(first.get("records").and_then(Json::as_u64), Some(2));
    assert_eq!(first.get("source").and_then(Json::as_str), Some("memory"));
}

#[test]
fn a_record_delete_does_not_widen_for_a_value_it_cannot_read() {
    let named = |body: &str| {
        let body = json::parse(body).unwrap();
        named_record(&body)
            .map(|(owner, rtype, value)| format!("{owner} {rtype} {value:?}"))
            .ok()
    };
    assert_eq!(
        named(r#"{"name":"www","type":"A"}"#).as_deref(),
        Some("www A None")
    );
    assert_eq!(
        named(r#"{"name":"www","type":"A","value":""}"#).as_deref(),
        Some("www A Some(\"\")"),
        "빈 값은 값을 주지 않은 것과 다릅니다"
    );
    assert_eq!(named(r#"{"name":"www","type":"A","value":1}"#), None);
    assert_eq!(named(r#"{"type":"A"}"#), None);
}

/// `origin` signed by `signer` `seconds_ago`.
fn signed(origin: &str, signer: &ZoneSigner, seconds_ago: u64) -> Zone {
    Zone::from_records(sign_zone_with(
        &zone_records_without_closing_soa(&parsed(origin)),
        signer,
        onetdns_core::unix_now() - seconds_ago,
        &DenialMode::Nsec,
    ))
    .unwrap()
}

#[test]
fn the_dnssec_status_lists_a_key_published_for_a_rollover() {
    let origin = Name::from_str("signed.test").unwrap();
    let next = ZoneSigner::generate_split(origin.clone(), [32; 32], [33; 32]).dnskey();
    let signer = ZoneSigner::generate_split(origin, [30; 32], [31; 32])
        .with_published_keys(vec![next.clone()]);
    let status = json::parse(&dnssec_json(&signed("signed.test", &signer, 0), true)).unwrap();
    let mut keys: Vec<(u64, String, bool)> = status
        .get("dnskeys")
        .and_then(Json::as_array)
        .unwrap()
        .iter()
        .map(|key| {
            (
                key.get("key_tag").and_then(Json::as_u64).unwrap(),
                key.get("role").and_then(Json::as_str).unwrap().to_string(),
                key.get("signing").and_then(Json::as_bool).unwrap(),
            )
        })
        .collect();
    keys.sort();
    let mut expected = [
        (signer.dnskey().key_tag().into(), "ZSK".to_string(), true),
        (
            signer.ksk_dnskey().unwrap().key_tag().into(),
            "KSK".to_string(),
            true,
        ),
        (next.key_tag().into(), "ZSK".to_string(), false),
    ];
    expected.sort();
    assert_eq!(
        keys, expected,
        "키를 바꾸려고 미리 게시한 DNSKEY 가 상태에서 빠졌습니다"
    );
}

#[test]
/// The status describes the zone served, whoever signed it.
fn the_dnssec_status_shows_a_zone_signed_elsewhere() {
    let signer = ZoneSigner::generate(Name::from_str("ext.test").unwrap(), [4; 32]);
    let status = |zone: &Zone| {
        let status = json::parse(&dnssec_json(zone, false)).unwrap();
        let flag = |key: &str| status.get(key).and_then(Json::as_bool).unwrap();
        let ds = status
            .get("ds")
            .and_then(|ds| ds.get("digest"))
            .and_then(Json::as_str)
            .map(str::to_string);
        (flag("signed"), flag("managed"), flag("valid"), ds)
    };
    let ds = Some(onetdns_core::to_hex(&signer.ds().unwrap().digest));
    assert_eq!(
        status(&signed("ext.test", &signer, 0)),
        (true, false, true, ds.clone())
    );
    assert_eq!(
        status(&signed("ext.test", &signer, 30 * 86_400)),
        (true, false, false, ds),
        "기한이 지난 서명을 유효하다고 했습니다"
    );
    assert_eq!(status(&parsed("ext.test")), (false, false, false, None));
}
