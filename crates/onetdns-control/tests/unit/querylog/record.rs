use super::*;

fn diag() -> EventDiag<'static> {
    EventDiag {
        rcode: Rcode::Code(3),
        reason: "FILTER_BLOCKED",
        rule: "||ads.example^",
        list: "ads",
        client_id: "laptop",
        flags: flag::CACHE_HIT | flag::RD,
        response_size: 512,
        ..Default::default()
    }
}

fn encode_one(name: &str, diag: &EventDiag<'_>) -> Vec<u8> {
    let name = Name::from_str(name).unwrap();
    let mut out = Vec::new();
    encode(
        &mut out,
        &Entry {
            ts_us: 1_700_000_000_123_456,
            latency_us: 321,
            transport: Transport::DoH,
            action: Action::Blocked,
            client: "2001:db8::7".parse().unwrap(),
            qname: Some(name.as_uncompressed_wire()),
            qtype: Some(RecordType::AAAA),
            stat: true,
            diag,
        },
    );
    out
}

#[test]
fn a_record_keeps_the_client_entry_it_matched() {
    let diag = EventDiag {
        profile: Some(("Kids", ClientSource::Neighbor)),
        ..diag()
    };
    let mut bytes = encode_one("ads.example", &diag);
    let record = RecordView::parse(&bytes).unwrap();
    assert_eq!(
        (record.text(Tag::Profile), record.profile_by()),
        ("Kids", Some(ClientSource::Neighbor))
    );
    let found = |params: &str, record: &RecordView| {
        let (query, _) = crate::querylog::LogQuery::from_params(params).unwrap();
        query.matches(record, &mut String::new())
    };
    assert!(found("profile=Kids&profile_by=mac", &record));
    assert!(
        !found("profile=kids", &record),
        "항목 이름은 적은 그대로 찾아야 합니다"
    );
    assert!(!found("profile_by=addr", &record));
    assert!(
        found("q=KID", &record),
        "검색어는 질의가 맞은 정책 이름에서도 찾아야 합니다"
    );
    let unmatched = encode_one("ads.example", &self::diag());
    let unmatched = RecordView::parse(&unmatched).unwrap();
    assert!(!found("profile_by=mac", &unmatched));
    assert!(!found("q=KID", &unmatched));

    let by = [Tag::ProfileBy as u8, 1, 0, ClientSource::Neighbor.code()];
    let at = bytes.windows(4).position(|field| field == by).unwrap();
    bytes[at + 3] = 0;
    assert!(
        RecordView::parse(&bytes).is_none(),
        "모르는 출처를 담은 레코드는 읽지 않아야 합니다"
    );
}

#[test]
fn a_full_record_keeps_the_whole_policy_and_what_matched_it() {
    let long = "u".repeat(MAX_RECORD);
    let bare = encode_one("ads.example", &diag()).len();
    for fill in MAX_RECORD - bare - 40..=MAX_RECORD - bare {
        let diag = EventDiag {
            reason: &long[..fill],
            stage: &long,
            profile: Some(("Kids", ClientSource::Neighbor)),
            ..diag()
        };
        let bytes = encode_one("ads.example", &diag);
        let record = RecordView::parse(&bytes).unwrap();
        assert_eq!(
            (record.text(Tag::Profile), record.profile_by()),
            ("Kids", Some(ClientSource::Neighbor)),
            "이유 {fill}바이트"
        );
    }

    let bare = encode_one("ads.example", &EventDiag::default()).len();
    for len in MAX_RECORD - bare - 12..=MAX_RECORD - bare {
        let text = &long[..len];
        let policy = EventDiag {
            profile: Some((text, ClientSource::Neighbor)),
            ..Default::default()
        };
        let client = EventDiag {
            client_id: text,
            ..Default::default()
        };
        for diag in [policy, client] {
            let bytes = encode_one("ads.example", &diag);
            assert!(bytes.len() <= MAX_RECORD, "이름 {len}바이트");
            let record = RecordView::parse(&bytes).unwrap();
            let (policy, client) = (record.text(Tag::Profile), record.text(Tag::ClientId));
            assert!(
                [policy, client]
                    .iter()
                    .all(|kept| kept.is_empty() || *kept == text),
                "레코드에 다 들어가지 않는 이름은 잘라 쓰지 않아야 합니다"
            );
            assert_eq!(policy.is_empty(), record.profile_by().is_none());
        }
    }
}

#[test]
fn a_record_reads_back_what_was_written() {
    let bytes = encode_one("Ads.Example", &diag());
    let record = RecordView::parse(&bytes).expect("방금 쓴 레코드를 읽지 못했다");
    assert_eq!(record.bytes().len(), bytes.len());
    assert_eq!(record.ts_us(), 1_700_000_000_123_456);
    assert_eq!(record.latency_us(), 321);
    assert_eq!(record.transport(), Transport::DoH);
    assert!(matches!(record.action(), Action::Blocked));
    assert_eq!(record.client(), "2001:db8::7".parse::<IpAddr>().unwrap());
    assert_eq!(record.qtype(), Some(RecordType::AAAA));
    assert_eq!(record.rcode().name(), "NXDOMAIN");
    assert_eq!(
        record.flags(),
        flag::STAT | flag::CACHE_HIT | flag::RD,
        "플래그가 그대로 남지 않았다"
    );
    assert_eq!(record.name().unwrap().to_string(), "Ads.Example.");
    assert_eq!(record.text(Tag::Reason), "FILTER_BLOCKED");
    assert_eq!(record.text(Tag::Rule), "||ads.example^");
    assert_eq!(record.text(Tag::List), "ads");
    assert_eq!(record.text(Tag::ClientId), "laptop");
    assert_eq!(
        record.text(Tag::Upstream),
        "",
        "없는 필드는 빈 값이어야 한다"
    );
    assert_eq!(record.response_size(), 512);
}

fn wire(truncated: bool, rcode: u16, answered: bool) -> Vec<u8> {
    let mut response = onetdns_proto::Message::default();
    response.header.response = true;
    response.header.truncated = truncated;
    response.header.rcode = rcode;
    if answered {
        response.answers.push(Record::new(
            Name::from_str("a.example").unwrap(),
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        ));
    }
    response.try_encode().unwrap()
}

#[test]
fn the_record_shows_the_response_the_client_got() {
    let answers = [Record::new(
        Name::from_str("a.example").unwrap(),
        60,
        RData::A(Ipv4Addr::new(192, 0, 2, 1)),
    )];
    let complete = |rcode: u16, sent: &[Vec<u8>]| {
        let before = EventDiag {
            rcode: Rcode::Code(rcode),
            answers: Answers::Records(&answers),
            response_size: 0,
            ..diag()
        };
        let mut bytes = encode_one("a.example", &before);
        let mut delivery = Delivery::default();
        for wire in sent {
            delivery.add(wire);
        }
        add_response(&mut bytes, &delivery);
        let record = RecordView::parse(&bytes).expect("고친 레코드를 읽지 못했다");
        assert_eq!(record.bytes().len(), bytes.len());
        assert_eq!(record.text(Tag::Rule), "||ads.example^");
        assert_eq!(
            usize::from(record.response_size()),
            sent.iter().map(Vec::len).sum::<usize>()
        );
        (
            record.rcode(),
            record.flags() & flag::TRUNCATED != 0,
            record.field(Tag::Answers).is_some(),
        )
    };
    let nxdomain = Rcode::Code(3);
    assert_eq!(
        complete(3, &[wire(false, 3, true)]),
        (nxdomain, false, true),
        "그대로 나간 응답"
    );
    assert_eq!(
        complete(3, &[wire(true, 3, false)]),
        (nxdomain, true, false),
        "잘려 나간 응답"
    );
    assert_eq!(
        complete(3, &[wire(false, 2, false)]),
        (Rcode::Code(2), false, false),
        "SERVFAIL 로 바뀌어 나간 응답"
    );
    assert_eq!(
        complete(3, &[]),
        (Rcode::Dropped, false, false),
        "나가지 못한 응답"
    );
    let transfer = [
        wire(false, 0, true),
        wire(false, 2, false),
        wire(false, 0, true),
    ];
    assert_eq!(
        complete(0, &transfer),
        (Rcode::Code(2), false, true),
        "메시지 하나가 SERVFAIL 로 바뀐 영역 전송"
    );
    assert_eq!(
        complete(23, &[wire(false, 7, true)]),
        (Rcode::Code(23), false, true),
        "헤더에는 확장 rcode 의 하위 4비트만 실린다"
    );
}

#[test]
fn a_reader_skips_tags_it_does_not_know() {
    let mut bytes = encode_one("a.example", &diag());
    let at = HEADER_LEN + bytes[NAME_LEN] as usize;
    bytes.splice(at..at, [200u8, 3, 0, 1, 2, 3]);
    let len = bytes.len() as u16;
    bytes[LEN..LEN + 2].copy_from_slice(&len.to_le_bytes());
    let record = RecordView::parse(&bytes).expect("모르는 태그 때문에 레코드를 버렸다");
    assert_eq!(record.text(Tag::Reason), "FILTER_BLOCKED");
    assert_eq!(record.text(Tag::ClientId), "laptop");
}

#[test]
fn a_record_holding_a_value_only_a_later_version_knows_is_carried_not_shown() {
    let encoded = encode_one("a.example", &diag());
    let prefixes = AnonymizePrefixes { v4: 24, v6: 48 };
    for (field, value) in [(ACTION, Action::ALL.len()), (TRANSPORT, Transport::COUNT)] {
        let mut bytes = encoded.clone();
        bytes[field] = value as u8;
        let frame = Frame::parse(&bytes).expect("모르는 값 때문에 레코드를 버렸다");
        assert_eq!(frame.bytes().len(), bytes.len());
        assert_eq!(frame.ts_us(), RecordView::parse(&encoded).unwrap().ts_us());
        assert!(
            frame.view().is_none(),
            "모르는 값을 가진 레코드를 보여 주었다"
        );
        mask_client(&mut bytes, prefixes);
        assert_ne!(
            bytes[CLIENT..HEADER_LEN],
            encoded[CLIENT..HEADER_LEN],
            "모르는 값을 가진 레코드의 주소를 가리지 않았다"
        );
    }

    let mut later_family = encoded.clone();
    later_family[FAMILY] = 0;
    let before = later_family.clone();
    mask_client(&mut later_family, prefixes);
    assert_eq!(
        later_family[CLIENT..HEADER_LEN],
        [0; 16],
        "모르는 주소 체계의 주소를 남겼다"
    );
    assert_eq!(later_family[..CLIENT], before[..CLIENT]);
    assert_eq!(later_family[HEADER_LEN..], before[HEADER_LEN..]);
}

#[test]
fn malformed_bytes_are_refused_not_read() {
    let bytes = encode_one("a.example", &diag());
    for cut_at in 0..bytes.len() {
        assert!(
            RecordView::parse(&bytes[..cut_at]).is_none(),
            "{cut_at}바이트로 잘린 레코드를 받아들였다"
        );
    }
    let mut bad_name = bytes.clone();
    bad_name[HEADER_LEN] = 64;
    assert!(
        RecordView::parse(&bad_name).is_none(),
        "길이 64 레이블을 받아들였다"
    );
    let mut bad_text = bytes.clone();
    let at = field_span(&bytes, Tag::Reason).unwrap().start + FIELD_HEAD;
    bad_text[at] = 0xFF;
    assert!(
        RecordView::parse(&bad_text).is_none(),
        "UTF-8 이 아닌 텍스트를 받아들였다"
    );
    let mut bad_action = bytes;
    bad_action[ACTION] = 7;
    assert!(
        RecordView::parse(&bad_action).is_none(),
        "없는 동작을 받아들였다"
    );
}

#[test]
fn long_fields_are_cut_only_where_the_record_ends() {
    let long = "é".repeat(5_000);
    let long_answers: Vec<Record> = (0..9)
        .map(|_| {
            Record::new(
                Name::from_str("a.example").unwrap(),
                60,
                RData::Txt(vec![long.as_bytes().to_vec()]),
            )
        })
        .collect();
    let diag = EventDiag {
        reason: &long,
        stage: &long,
        detail: &long,
        upstream: &long,
        rule: &long,
        list: &long,
        client_id: &long,
        answers: Answers::Records(&long_answers),
        ..Default::default()
    };
    let bytes = encode_one("a.example", &diag);
    assert!(
        bytes.len() <= MAX_RECORD,
        "레코드가 {}바이트다",
        bytes.len()
    );
    let record = RecordView::parse(&bytes).expect("잘린 레코드가 깨졌다");
    for whole in [Tag::ClientId, Tag::Reason, Tag::Rule] {
        assert_eq!(record.text(whole), long, "{whole:?} 를 잘랐다");
    }
    let cut = record.text(Tag::Detail);
    assert!(!cut.is_empty() && cut.len() < long.len());
    assert!(cut.chars().all(|c| c == 'é'));
}

#[test]
fn answers_are_summarized_straight_into_the_record() {
    let records: Vec<Record> = (1..=7)
        .map(|i| {
            Record::new(
                Name::from_str("a.example").unwrap(),
                60,
                RData::A(Ipv4Addr::new(192, 0, 2, i)),
            )
        })
        .collect();
    let diag = EventDiag {
        answers: Answers::Records(&records),
        ..Default::default()
    };
    let bytes = encode_one("a.example", &diag);
    let record = RecordView::parse(&bytes).unwrap();
    let mut text = String::new();
    record.write_answers(&mut text);
    assert_eq!(
        text,
        "A 192.0.2.1 · A 192.0.2.2 · A 192.0.2.3 · A 192.0.2.4 · A 192.0.2.5 · +2 more"
    );
}

#[test]
fn stored_answers_read_as_the_summary_did() {
    let name = |text: &str| Name::from_str(text).unwrap();
    let rdatas = [
        RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        RData::Aaaa("2001:db8::1".parse().unwrap()),
        RData::Cname(name("Target.Example")),
        RData::Mx {
            preference: 10,
            exchange: name("MX.example"),
        },
        RData::Srv {
            priority: 1,
            weight: 2,
            port: 8443,
            target: name("svc.example"),
        },
        RData::Txt(vec!["x".repeat(70).into_bytes()]),
        RData::Txt(vec![Vec::new()]),
        RData::Ptr(name(".")),
        RData::Soa(Box::new(onetdns_proto::Soa {
            mname: name("ns1.Example"),
            rname: name("host.example"),
            serial: 1,
            refresh: 2,
            retry: 3,
            expire: 4,
            minimum: 5,
        })),
        RData::Unknown(65_280, vec![1, 2, 3]),
    ];
    let more_than_listed = vec![rdatas[0].clone(); MAX_LISTED + 2];
    for rdatas in rdatas
        .map(|rdata| vec![rdata])
        .into_iter()
        .chain([more_than_listed])
    {
        let record = |rdata: &RData| Record::new(name("a.example"), 60, rdata.clone());
        let records: Vec<Record> = rdatas.iter().map(record).collect();
        let mut expected = String::new();
        write_rdata_summary(
            &mut expected,
            records.iter().map(|record| (record.rtype, &record.rdata)),
        )
        .unwrap();
        let mut message = onetdns_proto::Message::query(1, name("a.example"), records[0].rtype);
        message.answers = records.clone();
        let wire = message.try_encode().unwrap();
        for answers in [Answers::Records(&records), Answers::Wire(&wire)] {
            let bytes = encode_one(
                "a.example",
                &EventDiag {
                    answers,
                    ..Default::default()
                },
            );
            let record = RecordView::parse(&bytes).expect("저장한 답을 읽지 못했다");
            let mut text = String::new();
            record.write_answers(&mut text);
            assert_eq!(text, expected, "{rdatas:?}");
        }
    }
}

#[test]
fn malformed_answers_are_refused() {
    let records = [Record::new(
        Name::from_str("a.example").unwrap(),
        60,
        RData::Cname(Name::from_str("b.example").unwrap()),
    )];
    let mut encoded = Vec::new();
    list_records(&mut encoded, &records);
    assert!(valid_answers(&encoded));
    let mut cut = encoded.clone();
    cut.pop();
    assert!(!valid_answers(&cut), "잘린 이름을 받아들였다");
    let mut wrong_type = encoded;
    wrong_type[2..4].copy_from_slice(&RecordType::A.0.to_le_bytes());
    assert!(
        !valid_answers(&wrong_type),
        "A인데 길이가 4가 아닌 값을 받아들였다"
    );
    assert!(!valid_answers(&[1]));
}

#[test]
fn masking_rewrites_only_the_client() {
    let mut bytes = encode_one("a.example", &diag());
    let before = bytes.clone();
    mask_client(&mut bytes, AnonymizePrefixes { v4: 24, v6: 48 });
    let record = RecordView::parse(&bytes).unwrap();
    assert_eq!(record.client().to_string(), "2001:db8::");
    assert_eq!(bytes[..CLIENT], before[..CLIENT]);
    assert_eq!(bytes[CLIENT + 16..], before[CLIENT + 16..]);
}

#[test]
fn name_text_reads_as_the_dashboard_shows_the_name() {
    for name in ["WWW.Example.COM.", r"My\032Printer.a\.b\200.test.", "."] {
        let name = Name::from_str(name).unwrap();
        let mut out = String::new();
        write_name_text(&mut out, name.as_uncompressed_wire());
        let shown = name.to_string().to_ascii_lowercase();
        let shown = if shown == "." {
            "."
        } else {
            shown.trim_end_matches('.')
        };
        assert_eq!(out, shown);
    }
    let mut out = String::new();
    write_name_text(&mut out, &[]);
    assert!(out.is_empty(), "질문이 없는 질의에 이름이 생겼다");
}
