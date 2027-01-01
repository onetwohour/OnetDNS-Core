use super::*;

use onetdns_proto::Name;
use onetdns_resolver::testing::{over, zone_layer};
use onetdns_zones::secondary::NotifySources;
use onetdns_zones::NotifyKick;

pub(super) mod wire;

#[test]
fn native_server_passes_authority_referral_to_client() {
    let root_text = "$TTL 3600\n. IN SOA ns.root. host.root. 1 3600 900 604800 3600\n. IN NS ns.root.\nns.root. IN A 127.0.1.1\ntest. IN NS ns.test.\nns.test. IN A 127.0.2.1\n";
    let zone = onetdns_authority::parse_zone(root_text, ".");
    let srv = server_over("", over(Arc::new(FailBackend), zone_layer(zone)));
    let resp = srv.handle(&q("a00.z0007.test"), &ctx()).expect("응답");
    assert_eq!(
        resp.header.rcode,
        ResponseCode::NoError.0,
        "위임 아래 이름은 SERVFAIL이 아니라 권한 리퍼럴이어야 함"
    );
    assert!(resp
        .authorities
        .iter()
        .any(|a| matches!(&a.rdata, RData::Ns(t) if t.eq_ignore_case(&Name::from_str("ns.test").unwrap()))));
}

#[test]
fn ddr_only_preempts_its_owner_in_the_authority_wire_lane() {
    let zone_text = "$ORIGIN resolver.arpa.\n$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\n_dns IN A 192.0.2.9\nwww IN A 192.0.2.10\n";
    let zone = onetdns_authority::parse_zone(zone_text, "resolver.arpa");
    let authority = over(Arc::new(FixedAnswer), zone_layer(zone));
    let endpoint = onetdns_resolver::layers::DdrEndpoint {
        priority: 1,
        alpn: &["dot"],
        port: 853,
        dohpath: None,
        ohttp: false,
    };
    let ddr = onetdns_resolver::layers::DdrLayer::new("dns.test", &[endpoint], Arc::default())
        .unwrap()
        .unwrap();
    let server = server_over("", over(authority, ddr));

    let special = Message::query(
        1,
        Name::from_str("_DNS.Resolver.ARPA").unwrap(),
        RecordType::A,
    )
    .try_encode()
    .unwrap();
    let mut output = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.handle_wire(&special, &ctx(), &mut output, onetdns_runtime::Now::read()),
        WireDisposition::Fallback,
        "DDR 계층이 NODATA로 닫아야 할 이름을 권한 A 레코드가 가로채면 안 됩니다"
    );

    let ordinary = Message::query(
        2,
        Name::from_str("www.resolver.arpa").unwrap(),
        RecordType::A,
    )
    .try_encode()
    .unwrap();
    assert_eq!(
        server.handle_wire(&ordinary, &ctx(), &mut output, onetdns_runtime::Now::read()),
        WireDisposition::Respond,
        "DDR 때문에 관계없는 권한 이름까지 느린 경로로 보내면 안 됩니다"
    );
}

#[test]
fn authoritative_external_alias_is_not_replaced_with_servfail() {
    let zone_text = "$ORIGIN alias.test.\n$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\nalias IN CNAME outside.example.\nold IN DNAME target.example.\n";
    let server = zone_server("alias.test", zone_text);

    let cname = server
        .handle(
            &Message::query(
                1,
                Name::from_str("alias.alias.test").unwrap(),
                RecordType::A,
            ),
            &ctx(),
        )
        .unwrap();
    assert_eq!(cname.header.rcode, ResponseCode::NoError.0);
    assert!(cname.header.authoritative);
    assert!(matches!(
        cname.answers.as_slice(),
        [Record {
            rdata: RData::Cname(target),
            ..
        }] if target.eq_ignore_case(&Name::from_str("outside.example").unwrap())
    ));

    let dname = server
        .handle(
            &Message::query(
                2,
                Name::from_str("host.old.alias.test").unwrap(),
                RecordType::A,
            ),
            &ctx(),
        )
        .unwrap();
    assert_eq!(dname.header.rcode, ResponseCode::NoError.0);
    assert!(dname.header.authoritative);
    assert!(dname
        .answers
        .iter()
        .any(|record| matches!(record.rdata, RData::Dname(_))));
    assert!(dname
        .answers
        .iter()
        .any(|record| matches!(record.rdata, RData::Cname(_))));
}

#[test]
#[ignore = "microbenchmark: run with --release -- --ignored --nocapture"]
fn bench_authoritative_exact_wire_vs_structured_path() {
    const ROUNDS: u32 = 500_000;
    let store = big_zone_store(100_000);
    let servers = [false, true].map(|direct| {
        let layer = onetdns_resolver::layers::AuthorityLayer::new(store.clone());
        let server = server_over("", over(Arc::new(FixedAnswer), layer));
        update_features(&server, |features| features.wire.lanes.authority = direct);
        server
    });
    let now = onetdns_runtime::Now::read();
    for name in [
        "host-99999-with-a-rather-long-owner-label.big.test",
        "deep.missing.big.test",
    ] {
        let packet = q(name).try_encode().unwrap();
        let mut out = onetdns_proto::Writer::with_limit(1232);
        let taken = [1, 0, 0, 1].map(|direct: usize| {
            let started = Instant::now();
            for _ in 0..ROUNDS {
                let packet = std::hint::black_box(&packet);
                servers[direct].answer_packet(packet, &ctx(), &mut out, now);
                std::hint::black_box(&out.buf);
            }
            started.elapsed() / ROUNDS
        });
        println!("{name}: direct, structured, structured, direct: {taken:?}");
    }
}

#[test]
/// RFC 8482 allows it only for a name that exists and holds no CNAME.
fn minimal_any_follows_the_standard_algorithm_inside_our_own_zones() {
    let zone_text = concat!(
        "$ORIGIN any.test.\n$TTL 300\n",
        "@ IN SOA ns admin 1 300 60 3600 60\n",
        "@ IN NS ns\n",
        "ns IN A 192.0.2.53\n",
        "host IN A 192.0.2.9\n",
        "host IN TXT \"two rrsets\"\n",
        "alias IN CNAME host\n",
    );
    let server = zone_server("any.test", zone_text);

    let query = |name: &str| Message::query(0x7788, Name::from_str(name).unwrap(), RecordType::ANY);
    let ask = |name: &str| -> Message { server.handle(&query(name), &ctx()).expect("응답") };

    let existing = ask("host.any.test");
    assert_eq!(existing.header.rcode, ResponseCode::NoError.0);
    assert!(
        existing.header.authoritative,
        "권한 표시를 설정하지 않았습니다"
    );
    assert_eq!(existing.answers.len(), 1);
    assert_eq!(
        existing.answers[0].rtype,
        RecordType(13),
        "합성 HINFO여야 합니다"
    );

    let missing = ask("nosuch.any.test");
    assert_eq!(
        missing.header.rcode,
        ResponseCode::NXDomain.0,
        "없는 이름에 NOERROR를 주면 있다고 알리는 것입니다"
    );
    assert!(missing.answers.is_empty());
    assert!(missing.header.authoritative);

    let aliased = ask("alias.any.test");
    assert!(
        aliased
            .answers
            .iter()
            .any(|record| record.rtype == RecordType::CNAME),
        "QNAME에 CNAME이 있으면 합성하지 않습니다"
    );

    let mut signed = query("host.any.test");
    let mut edns = Edns::default();
    edns.dnssec_ok = true;
    signed.edns = Some(edns);
    let conventional = server.handle(&signed, &ctx()).expect("응답");
    let mut types: Vec<_> = conventional.answers.iter().map(|r| r.rtype).collect();
    types.sort_unstable_by_key(|rtype| rtype.0);
    assert_eq!(
        types,
        [RecordType::A, RecordType::TXT],
        "DO 질의에 레코드를 모두 주지 않았습니다"
    );
}

#[test]
fn axfr_large_zone_streams_multiple_envelopes() {
    let srv = server("").with_xfr(big_zone_store(2000), vec!["127.0.0.0/8".parse().unwrap()]);
    let tcp = tcp_ctx();
    let axfr = Message::query(7, Name::from_str("BiG.test").unwrap(), RecordType(252));
    let msgs = srv.handle_multi(&axfr, &tcp).expect("AXFR 응답");
    assert!(msgs.len() > 1, "다중 envelope이어야: {}", msgs.len());

    let mut all: Vec<Record> = Vec::new();
    for (index, message) in msgs.iter().enumerate() {
        assert_eq!(message.header.id, axfr.header.id);
        assert!(message.header.authoritative);
        assert_eq!(
            message.question.is_some(),
            index == 0,
            "질문은 첫 envelope에만 있습니다"
        );
        if let Some(question) = message.question.as_ref() {
            assert_eq!(
                question.name.as_uncompressed_wire(),
                axfr.asked().name.as_uncompressed_wire(),
                "질문의 글자가 요청과 다릅니다"
            );
        }
        all.extend(message.answers.iter().cloned());
    }
    assert_eq!(all.first().unwrap().rtype, RecordType::SOA);
    assert_eq!(all.last().unwrap().rtype, RecordType::SOA);
    assert_eq!(all.len(), 2000 + 2 + 2);
    let rebuilt = onetdns_authority::Zone::from_records(all).expect("재조립 영역 구성");
    assert_eq!(rebuilt.soa().serial, 1);

    let mut offered = 0;
    let completed = srv.send_transfer(&axfr, &tcp, &mut |_| {
        offered += 1;
        false
    });
    assert!(!completed, "전송 중단을 즉시 전파");
    assert_eq!(offered, 1, "나머지 AXFR envelope을 미리 생성하지 않음");

    let outside = RequestCtx {
        src: "192.0.2.9:5555".parse().unwrap(),
        ..tcp.clone()
    };
    let doq = RequestCtx {
        transport: RtTransport::DoQ,
        ..tcp
    };
    for (refused, why) in [
        (outside, "허용하지 않은 주소"),
        (doq, "전송을 싣지 않는 DoQ"),
    ] {
        assert_eq!(
            srv.handle(&axfr, &refused).unwrap().header.rcode,
            ResponseCode::Refused.0,
            "{why} 의 영역 전송은 거절해야 합니다"
        );
    }
}

#[test]
fn a_transfer_is_recorded_once_as_whole_or_cut() {
    let mut srv = server("").with_xfr(big_zone_store(2000), vec!["127.0.0.0/8".parse().unwrap()]);
    let (recorder, stats) = onetdns_control::channel(
        8,
        8,
        60,
        onetdns_control::RecorderOpts::default(),
        onetdns_control::PersistOpts::default(),
    );
    srv.recorder = Some(recorder);
    let tcp = tcp_ctx();
    let axfr = Message::query(7, Name::from_str("big.test").unwrap(), RecordType(252));
    assert!(srv.handle_multi(&axfr, &tcp).is_some());
    let whole = wait_for_event(&stats, "big.test.");
    assert_eq!(whole.action, "resolved");
    assert_eq!(
        whole.flags & onetdns_control::flag::TRUNCATED,
        0,
        "끝까지 보낸 영역 전송을 잘렸다고 기록했습니다"
    );

    let mut frames = 0;
    let sent = srv.send_transfer(&axfr, &tcp, &mut |_| {
        frames += 1;
        frames == 1
    });
    assert!(!sent);
    onetdns_core::test_time::wait_until(
        "끊긴 영역 전송의 질의 기록이 없습니다",
        || stats.recent(8).len() == 2,
    );
    let recent = stats.recent(8);
    let cut = (recent.iter()).filter(|event| event.flags & onetdns_control::flag::TRUNCATED != 0);
    assert_eq!(
        cut.count(),
        1,
        "중간에 끊긴 영역 전송을 끝까지 보낸 것처럼 기록했습니다"
    );
}

#[test]
fn authority_wire_answers_are_recorded_like_the_structured_path() {
    let zone_text = "$ORIGIN rec.test.\n$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\nwww IN A 192.0.2.9\n";
    let (recorder, stats) = onetdns_control::channel(
        256,
        256,
        0,
        onetdns_control::RecorderOpts {
            querylog: true,
            anonymize: None,
            ignored: Vec::new(),
            stats_retention_secs: 0,
        },
        onetdns_control::PersistOpts::default(),
    );
    let local = vec!["127.0.0.0/8".parse().unwrap()];
    let server = zone_server("rec.test", zone_text)
        .behind(IpAcl::new(local, vec![], false))
        .with_recorder(Some(recorder));

    let mut output = onetdns_proto::Writer::with_limit(1232);
    let arrived = onetdns_runtime::Now::read();
    std::thread::sleep(Duration::from_millis(20));
    for (name, expected) in [
        ("www.rec.test", ResponseCode::NoError),
        ("nope.rec.test", ResponseCode::NXDomain),
    ] {
        let request = Message::query(0x1234, Name::from_str(name).unwrap(), RecordType::A);
        output.clear();
        assert_eq!(
            server.handle_wire(&request.try_encode().unwrap(), &ctx(), &mut output, arrived),
            WireDisposition::Respond,
            "{name}은 무할당 경로가 맡아야 합니다"
        );
        assert_eq!(
            Message::parse(&output.buf).unwrap().header.rcode,
            expected.0
        );
    }

    onetdns_core::test_time::wait_until(
        "무할당 경로로 답한 질의의 지표와 기록이 없습니다",
        || stats.metrics.snapshot().total >= 2 && stats.recent(8).len() >= 2,
    );
    let snapshot = stats.metrics.snapshot();
    assert_eq!(
        snapshot.total, 2,
        "무할당 경로로 답한 질의가 지표에 남지 않았습니다"
    );
    assert_eq!(
        snapshot.cache_lookups, 0,
        "영역의 답은 캐시의 답이 아닙니다"
    );
    assert!(
        snapshot.avg_latency_ms() >= Some(20.0),
        "무할당 경로가 받은 시각부터 잰 처리시간을 평균에 넣지 않았습니다: {:?}",
        snapshot.avg_latency_ms()
    );
    let recent = stats.recent(8);
    assert_eq!(recent.len(), 2, "무할당 경로의 질의 기록이 없습니다");
    for event in recent {
        assert!(
            event.latency_us >= 20_000,
            "무할당 경로의 질의 기록에 처리시간이 없습니다: {} us",
            event.latency_us
        );
    }
}

#[test]
fn notify_uses_the_secondary_specific_tsig_identity() {
    use onetdns_dnssec::tsig;

    let origin = Name::from_str("signed-secondary.test").unwrap();
    let key = tsig::TsigKey::new(
        Name::from_str("notify-key.test").unwrap(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let kick = Arc::new(NotifyKick::default());
    let srv = server("")
        .with_tsig(vec![key.clone()], false)
        .with_notify_secondaries(
            vec![(
                origin.clone(),
                "127.0.0.1".parse().unwrap(),
                Some(key.name.clone()),
            )],
            kick.clone(),
        );
    let mut request = Message::default();
    request.header.id = 0x5453;
    request.header.opcode = 4;
    request.header.authoritative = true;
    request.question = Some(onetdns_proto::Question {
        name: origin,
        qtype: RecordType::SOA,
        qclass: DnsClass::IN,
    });
    let unsigned_context = RequestCtx {
        src: "127.0.0.1:53000".parse().unwrap(),
        transport: RtTransport::Do53Udp,
        raw: None,
        auth_identity: None,
    };
    assert_eq!(
        srv.handle(&request, &unsigned_context)
            .expect("unsigned refusal")
            .header
            .rcode,
        ResponseCode::Refused.0
    );
    assert!(taken(&kick).is_empty());

    let request_mac =
        tsig::sign_message(&mut request, &key, onetdns_core::unix_now(), None).unwrap();
    let wire = request.try_encode().unwrap();
    let signed_context = RequestCtx {
        raw: Some(&wire),
        ..unsigned_context
    };
    let response = srv.handle(&request, &signed_context).expect("signed ACK");
    assert_eq!(response.header.rcode, ResponseCode::NoError.0);
    tsig::verify_message(
        &response,
        &key,
        onetdns_core::unix_now(),
        Some(&request_mac),
    )
    .expect("NOTIFY ACK TSIG 검증");
    assert!(taken(&kick).contains(&Name::from_str("signed-secondary.test").unwrap()));
}

#[test]
fn a_primary_of_several_catalogs_may_sign_with_any_of_their_keys() {
    use onetdns_dnssec::tsig;

    let key = |name: &str| {
        tsig::TsigKey::new(
            Name::from_str(name).unwrap(),
            b"0123456789abcdef0123456789abcdef".to_vec(),
        )
        .unwrap()
    };
    let (first, second, other) = (key("first.key"), key("second.key"), key("other.key"));
    let primary: std::net::IpAddr = "192.0.2.53".parse().unwrap();
    let srv = server("").with_tsig(vec![first.clone(), second.clone(), other.clone()], false);
    let catalogs = |keys: [Option<&tsig::TsigKey>; 2]| {
        srv.edit_authority(|authority| {
            authority.notify = NotifySources::new(
                [],
                keys.map(|key| (primary, key.map(|key| key.name.clone()))),
            );
        });
    };
    let notify = |signer: Option<&tsig::TsigKey>| {
        let mut request = Message::default();
        request.header.opcode = 4;
        request.header.authoritative = true;
        request.question = Some(onetdns_proto::Question {
            name: Name::from_str("member.test").unwrap(),
            qtype: RecordType::SOA,
            qclass: DnsClass::IN,
        });
        if let Some(key) = signer {
            tsig::sign_message(&mut request, key, onetdns_core::unix_now(), None).unwrap();
        }
        let wire = request.try_encode().unwrap();
        let context = RequestCtx {
            src: SocketAddr::new(primary, 53000),
            transport: RtTransport::Do53Udp,
            raw: Some(&wire),
            auth_identity: None,
        };
        srv.handle(&request, &context)
            .map(|response| response.header.rcode)
    };

    catalogs([Some(&first), Some(&second)]);
    assert_eq!(notify(Some(&first)), Some(ResponseCode::NoError.0));
    assert_eq!(
        notify(Some(&second)),
        Some(ResponseCode::NoError.0),
        "두 번째 카탈로그의 키로 서명한 NOTIFY 도 받아야 합니다"
    );
    assert_eq!(
        notify(Some(&other)),
        Some(9),
        "그 프라이머리의 카탈로그가 쓰지 않는 키는 NOTAUTH 로 거절해야 합니다"
    );
    assert_eq!(notify(None), Some(ResponseCode::Refused.0));

    catalogs([Some(&first), None]);
    assert_eq!(
        notify(None),
        Some(ResponseCode::NoError.0),
        "키 없는 카탈로그가 있으면 서명 없는 NOTIFY 도 받아야 합니다"
    );
}

#[test]
/// RFC 8945 answers a MAC shorter than half the hash output with FORMERR, not BADSIG.
fn an_unverifiable_tsig_is_a_format_error() {
    use onetdns_dnssec::tsig;

    let key = tsig::TsigKey::new(
        Name::from_str("query-key.test").unwrap(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let srv = server("").with_tsig(vec![key.clone()], false);
    let mut request = q("truncated.example");
    tsig::sign_message(&mut request, &key, onetdns_core::unix_now(), None).unwrap();
    let without_wire = RequestCtx {
        src: "127.0.0.1:53000".parse().unwrap(),
        transport: RtTransport::Do53Udp,
        raw: None,
        auth_identity: None,
    };
    assert_eq!(
        srv.handle(&request, &without_wire).unwrap().header.rcode,
        ResponseCode::FormErr.0,
        "원본 와이어가 없으면 서명을 검증할 수 없으므로 FORMERR 로 답합니다"
    );

    let Some(Record {
        rdata: RData::Unknown(_, rdata),
        ..
    }) = request.additionals.last_mut()
    else {
        panic!("서명한 요청은 TSIG 로 끝나야 합니다");
    };
    // The 32-octet MAC is followed by the original ID, error, and other length.
    let mac_at = rdata.len() - 6 - 32;
    rdata.drain(mac_at + 8..mac_at + 32);
    rdata[mac_at - 2..mac_at].copy_from_slice(&8u16.to_be_bytes());
    let wire = request.try_encode().unwrap();
    let truncated = RequestCtx {
        raw: Some(&wire),
        ..without_wire
    };
    assert_eq!(
        srv.handle(&request, &truncated).unwrap().header.rcode,
        ResponseCode::FormErr.0,
        "8바이트 MAC 은 BADSIG 가 아니라 FORMERR 로 답합니다"
    );
}

#[test]
fn a_signed_transfer_over_udp_keeps_its_signature() {
    use onetdns_dnssec::tsig;

    let key = tsig::TsigKey::new(
        Name::from_str("xfr-key.test").unwrap(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let zone = onetdns_authority::parse_zone(
        "$TTL 300\n@ IN SOA ns admin 5 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n",
        "sx.test",
    )
    .unwrap();
    let store = Arc::new(SnapshotCell::from_pointee(
        onetdns_authority::ZoneStore::from_iter([zone]),
    ));
    let srv = server("")
        .with_xfr(store, vec!["127.0.0.0/8".parse().unwrap()])
        .with_tsig(vec![key.clone()], false);
    update_features(&srv, |features| {
        let mut chains = Chains::default();
        chains.minimal_responses = true;
        features.chains = Arc::new(chains);
    });
    let origin = Name::from_str("sx.test").unwrap();
    let mut request = Message::query(9, origin.clone(), RecordType(251));
    request.authorities.push(Record::new(
        origin,
        300,
        RData::soa(onetdns_proto::Soa {
            mname: Name::from_str("ns.sx.test").unwrap(),
            rname: Name::from_str("admin.sx.test").unwrap(),
            serial: 5,
            refresh: 300,
            retry: 60,
            expire: 86400,
            minimum: 60,
        }),
    ));
    let request_mac =
        tsig::sign_message(&mut request, &key, onetdns_core::unix_now(), None).unwrap();
    let wire = request.try_encode().unwrap();
    let udp = RequestCtx {
        src: "127.0.0.1:53000".parse().unwrap(),
        transport: RtTransport::Do53Udp,
        raw: Some(&wire),
        auth_identity: None,
    };

    let response = srv.handle(&request, &udp).unwrap();
    assert_eq!(
        response.answers.len(),
        1,
        "대조군이 무효입니다: 최신 serial 의 IXFR 은 SOA 하나를 받습니다"
    );
    tsig::verify_message(
        &response,
        &key,
        onetdns_core::unix_now(),
        Some(&request_mac),
    )
    .expect("서명한 IXFR 응답은 서명이 맞아야 합니다");
}

#[test]
fn ra_follows_whether_the_server_offers_recursion() {
    let zones = onetdns_authority::ZoneStore::from_iter([onetdns_authority::parse_zone(
        "$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\n",
        "ra.test",
    )
    .unwrap()]);
    let store = Arc::new(SnapshotCell::new(Arc::new(zones)));
    let layer = onetdns_resolver::layers::AuthorityLayer::new(store.clone());
    let srv = server_over("", over(Arc::new(FixedAnswer), layer))
        .with_xfr(store, vec!["127.0.0.0/8".parse().unwrap()]);
    let tcp = tcp_ctx();
    let address = Message::query(1, Name::from_str("ns.ra.test").unwrap(), RecordType::A)
        .try_encode()
        .unwrap();
    let soa = Message::query(2, Name::from_str("ra.test").unwrap(), RecordType::SOA);
    let axfr = Message::query(3, Name::from_str("ra.test").unwrap(), RecordType(252));
    let stranger =
        onetdns_dnssec::tsig::TsigKey::new(Name::from_str("stranger.test").unwrap(), vec![7; 32])
            .unwrap();
    let mut unknown_key = q("x.ra.test");
    onetdns_dnssec::tsig::sign_message(&mut unknown_key, &stranger, onetdns_core::unix_now(), None)
        .unwrap();

    for offered in [false, true] {
        update_features(&srv, |features| features.recursion_offered = offered);
        let mut fast = onetdns_proto::Writer::with_limit(1232);
        assert_eq!(
            srv.handle_wire(&address, &ctx(), &mut fast, onetdns_runtime::Now::read()),
            WireDisposition::Respond,
            "대조군이 무효입니다: 권한 빠른 경로가 답해야 합니다"
        );
        let header = |response: Option<Message>| response.unwrap().header.recursion_available;
        let paths = [
            ("권한 빠른 경로", header(Message::parse(&fast.buf).ok())),
            ("일반 경로", header(srv.handle(&soa, &ctx()))),
            (
                "존 전송",
                header(srv.handle_multi(&axfr, &tcp).unwrap().into_iter().next()),
            ),
            ("TSIG 오류", header(srv.handle(&unknown_key, &ctx()))),
            (
                "해석할 수 없는 질의",
                header(srv.handle_unparsable(&[0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0], &ctx())),
            ),
        ];
        for (path, ra) in paths {
            assert_eq!(
                ra, offered,
                "{path} 의 RA 가 서버의 재귀 제공 여부({offered})와 다릅니다"
            );
        }
    }
}
