use super::*;
use onetdns_proto::{
    DnsClass, Edns, Name, RData, Record, RecordType, EDNS_CLIENT_SUBNET, EDNS_PADDING,
};

#[test]
fn flight_key_normalizes_only_id_case_and_edns_padding() {
    let asked = |id, name: &str, subnet: u8, padding: Option<&[u8]>| {
        let mut request = Message::query(id, Name::from_str(name).unwrap(), RecordType::A);
        let edns = request.edns.get_or_insert_default();
        edns.dnssec_ok = true;
        let subnet = [0, 1, 24, 0, 192, 0, subnet];
        edns.options.push(EDNS_CLIENT_SUBNET, &subnet);
        if let Some(padding) = padding {
            edns.options.push(EDNS_PADDING, padding);
        }
        request
    };
    let first = asked(1, "WWW.Example", 2, Some(&[0; 16]));
    let same = asked(65_535, "www.EXAMPLE", 2, None);
    assert_eq!(
        RequestKey::from_request(&first),
        RequestKey::from_request(&same)
    );

    let different_ecs = asked(65_535, "www.EXAMPLE", 3, None);
    assert_ne!(
        RequestKey::from_request(&same),
        RequestKey::from_request(&different_ecs)
    );

    let mut different_flags = same.clone();
    different_flags.header.checking_disabled = true;
    assert_ne!(
        RequestKey::from_request(&same),
        RequestKey::from_request(&different_flags)
    );
}

#[test]
fn a_key_takes_the_heap_only_past_the_inline_room() {
    let short = Message::query(1, Name::from_str("short.example").unwrap(), RecordType::A);
    let long_name = format!(
        "{}.{}.{}.example",
        "a".repeat(40),
        "b".repeat(40),
        "c".repeat(40)
    );
    let long = Message::query(2, Name::from_str(&long_name).unwrap(), RecordType::AAAA);

    let short_key = RequestKey::from_request(&short).unwrap();
    assert!(matches!(&short_key, RequestKey::Inline { .. }));
    let long_key = RequestKey::from_request(&long).unwrap();
    assert!(long_key.as_slice().len() > INLINE_REQUEST_KEY_CAPACITY);
    assert!(matches!(&long_key, RequestKey::Heap(_)));

    for key in [short_key, long_key] {
        assert_eq!(RequestKey::from(key.as_slice()), key);
    }
    let fullest = RequestKey::from(&[0; INLINE_REQUEST_KEY_CAPACITY][..]);
    assert!(matches!(fullest, RequestKey::Inline { .. }));
}

#[test]
fn options_that_read_alike_without_their_lengths_have_keys_of_their_own() {
    let key = |options: &[(u16, &[u8])]| {
        let mut request = Message::query(1, Name::root(), RecordType::A);
        let held = &mut request.edns.get_or_insert_default().options;
        for (code, data) in options {
            assert!(held.push(*code, data));
        }
        RequestKey::from_request(&request).unwrap()
    };
    assert_ne!(key(&[(8, &[0, 9, 0, 0])]), key(&[(8, &[]), (9, &[])]));
}

#[test]
fn a_query_with_a_record_of_its_own_has_no_key() {
    let name = Name::from_str("record.example").unwrap();
    let plain = Message::query(1, name.clone(), RecordType::A);
    assert!(RequestKey::from_request(&plain).is_some());
    let sections: [fn(&mut Message) -> &mut Vec<Record>; 3] = [
        |request| &mut request.answers,
        |request| &mut request.authorities,
        |request| &mut request.additionals,
    ];
    for section in sections {
        let mut request = plain.clone();
        let record = Record::new(name.clone(), 0, RData::A([192, 0, 2, 1].into()));
        section(&mut request).push(record);
        assert!(RequestKey::from_request(&request).is_none());
    }
}

#[test]
fn wire_and_structured_cache_keys_agree() {
    let name = Name::from_str("key.parity.test").unwrap();
    let mut cases: Vec<(&str, Message)> = Vec::new();

    cases.push(("평문", Message::query(1, name.clone(), RecordType::A)));

    let mut plain_edns = Message::query(2, name.clone(), RecordType::A);
    plain_edns.edns = Some(Edns::default());
    cases.push(("옵션 없는 EDNS", plain_edns));

    let mut do_edns = Message::query(3, name.clone(), RecordType::AAAA);
    let mut edns = Edns::default();
    edns.dnssec_ok = true;
    do_edns.edns = Some(edns);
    cases.push(("DO를 켠 EDNS", do_edns));

    let mut big = Message::query(4, name.clone(), RecordType::A);
    let mut edns = Edns::default();
    edns.udp_payload = 4096;
    big.edns = Some(edns);
    cases.push(("다른 UDP 크기", big));

    let mut padded = Message::query(5, name, RecordType::A);
    let mut edns = Edns::default();
    edns.options.push(EDNS_PADDING, &[0; 8]);
    padded.edns = Some(edns);
    cases.push(("패딩만 담긴 EDNS", padded));

    for (label, request) in cases {
        let packet = request.try_encode().unwrap();
        let scanned = crate::cache::wire::scan_query(&packet)
            .unwrap_or_else(|| panic!("{label}: 무할당 경로가 이 질의를 읽지 못했습니다"));
        let structured = RequestKey::from_request(&request)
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
        request.edns = Some(edns);
        let packet = request.try_encode().unwrap();
        let scanned = crate::cache::wire::scan_query(&packet).map(|scan| scan.key().to_vec());
        let structured = RequestKey::from_request(&request).map(|key| key.as_slice().to_vec());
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
            request.edns = Some(edns);
        }
        RequestKey::from_request(&request).unwrap()
    };
    let mut keys = std::collections::HashSet::new();
    for flags in 0..8 {
        let [rd, ad, cd] = [1, 2, 4].map(|bit| flags & bit != 0);
        assert!(keys.insert(key(rd, ad, cd, None)));
        assert!(keys.insert(key(rd, ad, cd, Some(true))));
        assert!(
            !keys.insert(key(rd, ad, cd, Some(false))),
            "OPT의 유무가 키를 나눕니다"
        );
    }
}

fn plain_query(packet: &[u8]) -> Option<(Message, RequestKey)> {
    let request = Message::parse(packet).ok()?;
    let mut encoded = request.try_encode().ok()?;
    if let Some(edns) = &request.edns {
        let unkept_flags = encoded.len() - edns.options.as_bytes().len() - 4;
        let kept = unkept_flags..unkept_flags + 2;
        encoded[kept.clone()].copy_from_slice(packet.get(kept)?);
    }
    // A compressed name, a byte after the message or a set Z bit changes the encoding.
    if encoded != packet {
        return None;
    }
    let key = RequestKey::from_request(&request)?;
    let question = request.asked();
    let padded_at_most = (request.edns.iter())
        .flat_map(|edns| edns.options.iter())
        .all(|(code, _)| code == EDNS_PADDING);
    let plain = padded_at_most
        && question.qclass == DnsClass::IN
        && !matches!(question.qtype.0, 0 | 41 | 250..=255)
        && key.as_slice().len() <= INLINE_REQUEST_KEY_CAPACITY;
    plain.then_some((request, key))
}

#[test]
fn the_wire_scanner_accepts_the_plain_queries_and_reads_them_as_the_parser_does() {
    let name = Name::from_str("Scan.Parity.test").unwrap();
    let plain = Message::query(1, name.clone(), RecordType::A)
        .try_encode()
        .unwrap();
    let mut padded = Message::query(2, name, RecordType::AAAA);
    let mut edns = Edns::default();
    edns.options.push(EDNS_PADDING, &[0; 4]);
    padded.edns = Some(edns);
    let padded = padded.try_encode().unwrap();

    let mut accepted = 0;
    let mut check = |packet: &[u8]| {
        let scanned = crate::cache::wire::scan_query(packet);
        let parsed = plain_query(packet);
        assert_eq!(scanned.is_some(), parsed.is_some(), "{packet:02x?}");
        let Some((scanned, (request, key))) = scanned.zip(parsed) else {
            return;
        };
        accepted += 1;
        let question = request.asked();
        assert_eq!(scanned.key(), key.as_slice(), "{packet:02x?}");
        assert_eq!(scanned.id, request.header.id.to_be_bytes());
        assert_eq!(scanned.qname(), question.name.as_uncompressed_wire());
        assert_eq!(
            scanned.canonical_qname(),
            scanned.qname().to_ascii_lowercase()
        );
        assert_eq!(scanned.qtype, question.qtype.0);
        assert_eq!(scanned.rd, request.header.recursion_desired);
        assert_eq!(scanned.cd, request.header.checking_disabled);
        assert_eq!(
            scanned
                .edns
                .map(|edns| (edns.udp_payload, edns.dnssec_ok, edns.has_options)),
            request
                .edns
                .map(|edns| (edns.udp_payload, edns.dnssec_ok, !edns.options.is_empty())),
            "{packet:02x?}"
        );
    };
    let qtype_at = plain.len() - 4;
    for base in [&plain, &padded] {
        for at in [2, qtype_at] {
            for value in 0..=u16::MAX {
                let mut packet = base.clone();
                packet[at..at + 2].copy_from_slice(&value.to_be_bytes());
                check(&packet);
            }
        }
        for at in 0..base.len() {
            for value in 0..=u8::MAX {
                let mut packet = base.clone();
                packet[at] = value;
                check(&packet);
            }
            check(&base[..at]);
        }
        check(&[base.as_slice(), &[0]].concat());
    }
    assert!(accepted > 0, "대조군이 무효입니다");
}
