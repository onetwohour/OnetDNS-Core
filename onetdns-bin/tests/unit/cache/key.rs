use super::*;
use onetdns_proto::{Name, Record};

impl FlightKey {
    pub(crate) fn from_request(request: &Message) -> Option<Self> {
        NormalizedRequestKey::from_request(request).map(NormalizedRequestKey::into_owned)
    }

    pub(crate) fn from_normalized_bytes(normalized_wire: Box<[u8]>) -> Self {
        Self { normalized_wire }
    }
}

#[test]
fn flight_key_normalizes_only_id_case_and_edns_padding() {
    let mut first = Message::query(1, Name::from_str("WWW.Example").unwrap(), RecordType::A);
    let mut first_edns = onetdns_proto::Edns {
        dnssec_ok: true,
        options: vec![(8, vec![0, 1, 24, 0, 192, 0, 2]), (12, vec![0; 16])],
        ..Default::default()
    };
    first.additionals.push(first_edns.try_to_record().unwrap());

    let mut same = Message::query(
        65_535,
        Name::from_str("www.EXAMPLE").unwrap(),
        RecordType::A,
    );
    first_edns.options.pop();
    same.additionals.push(first_edns.try_to_record().unwrap());
    assert_eq!(
        FlightKey::from_request(&first),
        FlightKey::from_request(&same)
    );

    let mut different_ecs = same.clone();
    different_ecs.additionals.clear();
    first_edns.options[0].1[6] = 3;
    different_ecs
        .additionals
        .push(first_edns.try_to_record().unwrap());
    assert_ne!(
        FlightKey::from_request(&same),
        FlightKey::from_request(&different_ecs)
    );

    let mut different_flags = same.clone();
    different_flags.header.checking_disabled = true;
    assert_ne!(
        FlightKey::from_request(&same),
        FlightKey::from_request(&different_flags)
    );
}

#[test]
fn normalized_request_key_uses_inline_storage_and_borrowed_lookup() {
    let short = Message::query(1, Name::from_str("short.example").unwrap(), RecordType::A);
    let long_name = format!(
        "{}.{}.{}.example",
        "a".repeat(40),
        "b".repeat(40),
        "c".repeat(40)
    );
    let long = Message::query(2, Name::from_str(&long_name).unwrap(), RecordType::AAAA);

    let short_key = NormalizedRequestKey::from_request(&short).unwrap();
    assert!(matches!(&short_key, NormalizedRequestKey::Inline { .. }));
    let long_key = NormalizedRequestKey::from_request(&long).unwrap();
    assert!(long_key.as_slice().len() > INLINE_REQUEST_KEY_CAPACITY);
    assert!(matches!(&long_key, NormalizedRequestKey::Heap(_)));

    for (request, normalized) in [(&short, short_key), (&long, long_key)] {
        let owned = FlightKey::from_request(request).unwrap();
        assert_eq!(owned.as_slice(), normalized.as_slice());
        let mut map = std::collections::HashMap::new();
        map.insert(owned, 7);
        assert_eq!(map.get(normalized.as_slice()), Some(&7));
    }
}

#[test]
fn flight_key_rejects_multiple_or_malformed_opt() {
    let mut multiple = Message::query(1, Name::from_str("opt.example").unwrap(), RecordType::A);
    multiple
        .additionals
        .push(onetdns_proto::Edns::default().try_to_record().unwrap());
    multiple
        .additionals
        .push(onetdns_proto::Edns::default().try_to_record().unwrap());
    assert!(FlightKey::from_request(&multiple).is_none());

    let mut malformed = Message::query(2, Name::from_str("opt.example").unwrap(), RecordType::A);
    malformed.additionals.push(Record::new(
        Name::root(),
        0,
        RData::Unknown(RecordType::OPT.0, vec![0, 8, 0, 4, 1]),
    ));
    assert!(FlightKey::from_request(&malformed).is_none());

    let mut other = Message::query(3, Name::from_str("opt.example").unwrap(), RecordType::A);
    other.additionals.push(Record::new(
        Name::root(),
        0,
        RData::Unknown(RecordType::OPT.0 + 1, Vec::new()),
    ));
    assert!(FlightKey::from_request(&other).is_none());
}

#[test]
fn wire_and_structured_cache_keys_agree() {
    let name = Name::from_str("key.parity.test").unwrap();
    let mut cases: Vec<(&str, Message)> = Vec::new();

    cases.push(("평문", Message::query(1, name.clone(), RecordType::A)));

    let mut plain_edns = Message::query(2, name.clone(), RecordType::A);
    plain_edns
        .additionals
        .push(onetdns_proto::Edns::default().try_to_record().unwrap());
    cases.push(("옵션 없는 EDNS", plain_edns));

    let mut do_edns = Message::query(3, name.clone(), RecordType::AAAA);
    let mut edns = onetdns_proto::Edns::default();
    edns.dnssec_ok = true;
    do_edns.additionals.push(edns.try_to_record().unwrap());
    cases.push(("DO를 켠 EDNS", do_edns));

    let mut big = Message::query(4, name.clone(), RecordType::A);
    let mut edns = onetdns_proto::Edns::default();
    edns.udp_payload = 4096;
    big.additionals.push(edns.try_to_record().unwrap());
    cases.push(("다른 UDP 크기", big));

    let mut padded = Message::query(5, name, RecordType::A);
    let mut edns = onetdns_proto::Edns::default();
    edns.options.push((onetdns_proto::EDNS_PADDING, vec![0; 8]));
    padded.additionals.push(edns.try_to_record().unwrap());
    cases.push(("패딩만 담긴 EDNS", padded));

    for (label, request) in cases {
        let packet = request.try_encode().unwrap();
        let scanned = crate::cache::wire::scan_query(&packet)
            .unwrap_or_else(|| panic!("{label}: 무할당 경로가 이 질의를 읽지 못했습니다"));
        let structured = FlightKey::from_request(&request)
            .unwrap_or_else(|| panic!("{label}: 구조화 키를 만들지 못했습니다"));
        assert_eq!(
            scanned.key(),
            structured.as_slice(),
            "{label}: 두 키가 다릅니다"
        );
    }
}

#[test]
fn a_key_leaves_out_the_udp_size_and_refuses_an_unknown_edns_version() {
    let key = |udp_payload, version| {
        let name = Name::from_str("size.test").unwrap();
        let mut request = Message::query(1, name, RecordType::A);
        let edns = Edns {
            udp_payload,
            version,
            ..Edns::default()
        };
        request.additionals.push(edns.try_to_record().unwrap());
        let packet = request.try_encode().unwrap();
        let scanned = crate::cache::wire::scan_query(&packet).map(|scan| scan.key().to_vec());
        let structured = FlightKey::from_request(&request).map(|key| key.as_slice().to_vec());
        assert_eq!(scanned, structured, "{udp_payload}, {version}");
        structured
    };
    assert!(key(1232, 0).is_some());
    assert_eq!(key(512, 0), key(1232, 0));
    assert_eq!(key(1232, 1), None);
}

#[test]
fn a_query_that_may_get_another_answer_has_another_key() {
    let name = Name::from_str("flags.test").unwrap();
    let key = |rd, ad, cd, dnssec_ok| {
        let mut request = Message::query(1, name.clone(), RecordType::A);
        request.header.recursion_desired = rd;
        request.header.authentic_data = ad;
        request.header.checking_disabled = cd;
        if let Some(dnssec_ok) = dnssec_ok {
            let edns = Edns {
                dnssec_ok,
                ..Edns::default()
            };
            request.additionals.push(edns.try_to_record().unwrap());
        }
        FlightKey::from_request(&request).unwrap().normalized_wire
    };
    let mut keys = std::collections::HashSet::new();
    for flags in 0..8 {
        for dnssec_ok in [None, Some(false), Some(true)] {
            let [rd, ad, cd] = [1, 2, 4].map(|bit| flags & bit != 0);
            assert!(keys.insert(key(rd, ad, cd, dnssec_ok)));
        }
    }
}

#[test]
fn wire_scanner_accepts_only_what_the_structured_key_accepts() {
    let name = Name::from_str("Scan.Parity.test").unwrap();
    let plain = Message::query(1, name.clone(), RecordType::A)
        .try_encode()
        .unwrap();
    let mut padded = Message::query(2, name, RecordType::AAAA);
    let mut edns = onetdns_proto::Edns::default();
    edns.options.push((onetdns_proto::EDNS_PADDING, vec![0; 4]));
    padded.additionals.push(edns.try_to_record().unwrap());
    let padded = padded.try_encode().unwrap();
    // OPT is last: root name 1, type 2, UDP size 2, TTL 4, RDLENGTH 2, options 8.
    let opt = padded.len() - (1 + 2 + 2 + 4 + 2 + 8);
    assert_eq!(
        &padded[opt..opt + 3],
        &[0, 0, 41],
        "대조군이 무효입니다: OPT 위치"
    );

    let mut accepted = 0usize;
    let mut rejected = 0usize;
    let mut check = |packet: &[u8]| {
        let Some(scanned) = crate::cache::wire::scan_query(packet) else {
            rejected += 1;
            return;
        };
        accepted += 1;
        let request = Message::parse(packet).unwrap_or_else(|error| {
            panic!("무할당 경로가 받은 질의를 파서가 거부합니다({error:?}): {packet:02x?}")
        });
        let structured = FlightKey::from_request(&request).unwrap_or_else(|| {
            panic!("무할당 경로가 받은 질의로 구조화 키를 만들지 못합니다: {packet:02x?}")
        });
        assert_eq!(
            scanned.key(),
            structured.as_slice(),
            "두 키가 다릅니다: {packet:02x?}"
        );
    };
    for base in [&plain, &padded] {
        for flags in 0..=u16::MAX {
            let mut packet = base.clone();
            packet[2..4].copy_from_slice(&flags.to_be_bytes());
            check(&packet);
        }
    }
    for offset in opt + 3..opt + 9 {
        for value in 0..=u8::MAX {
            let mut packet = padded.clone();
            packet[offset] = value;
            check(&packet);
        }
    }
    assert!(
        accepted > 0 && rejected > 0,
        "대조군이 무효입니다: 받은 질의 {accepted}개, 거부한 질의 {rejected}개"
    );
}
