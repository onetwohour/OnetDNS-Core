//! Answers from local zones: the authority wire lane, referrals, ANY, transfers, and NOTIFY.

use super::*;

#[test]
fn native_server_passes_authority_referral_to_client() {
    let root_text = "$TTL 3600\n. IN SOA ns.root. host.root. 1 3600 900 604800 3600\n. IN NS ns.root.\nns.root. IN A 127.0.1.1\ntest. IN NS ns.test.\nns.test. IN A 127.0.2.1\n";
    let zone = onetdns_authority::parse_zone(root_text, ".").unwrap();
    let zs = onetdns_authority::ZoneStore::from_iter([zone]);
    let store = Arc::new(SnapshotCell::new(Arc::new(zs)));
    let authority = Arc::new(crate::resolver::layers::AuthorityLayer::new(
        Arc::new(FailBackend) as Arc<dyn Resolver>,
        store,
    ));
    let srv = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(onetdns_filter::build_from_str(
            "",
            "",
            BlockResponse::NxDomain,
        ))),
        Arc::new(IpAcl::allow_all()),
        vec![],
        authority,
        60,
    );
    let resp = srv.handle(&q("a00.z0007.test"), &ctx()).expect("응답");
    assert_eq!(
        resp.header.rcode,
        ResponseCode::NoError.0,
        "위임 아래 이름은 SERVFAIL이 아니라 권한 리퍼럴이어야 함"
    );
    assert!(resp
        .authorities
        .iter()
        .any(|a| matches!(&a.rdata, ApRData::Ns(t) if t.eq_ignore_case(&ApName::from_str("ns.test").unwrap()))));
}

#[test]
#[expect(clippy::too_many_lines)]
fn authoritative_wire_exact_address_is_direct_and_optional_features_fall_back() {
    let zone_text = "$ORIGIN fast.test.\n$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\nwww IN A 192.0.2.9\n*.wild IN A 192.0.2.99\n";
    let zones = onetdns_authority::ZoneStore::from_iter([onetdns_authority::parse_zone(
        zone_text,
        "fast.test",
    )
    .unwrap()]);
    let store = Arc::new(SnapshotCell::new(Arc::new(zones)));
    let authority = Arc::new(crate::resolver::layers::AuthorityLayer::new(
        Arc::new(FixedAnswer),
        store.clone(),
    ));
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        authority,
        60,
    )
    .with_authority_wire_path(Some(store))
    .with_features(recursive());
    let mut request = Message::query(
        0x4567,
        ApName::from_str("WWW.fast.test").unwrap(),
        RecordType::A,
    );
    request.header.checking_disabled = true;
    let packet = request.try_encode().unwrap();
    let mut output = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.handle_udp_wire(&packet, &ctx(), &mut output, onetdns_runtime::Now::read()),
        onetdns_runtime::WireDisposition::Respond
    );
    let response = Message::parse(&output.buf).unwrap();
    assert_eq!(response.header.id, 0x4567);
    assert!(response.header.authoritative);
    assert!(response.header.recursion_available);
    assert!(response.header.checking_disabled);
    assert!(matches!(
        response.answers.as_slice(),
        [ApRecord {
            rdata: ApRData::A(address),
            ..
        }] if *address == Ipv4Addr::new(192, 0, 2, 9)
    ));
    let direct_wire = output.buf.clone();
    let tcp_context = RequestCtx {
        transport: RtTransport::Do53Tcp,
        ..ctx()
    };
    output.clear();
    assert_eq!(
        server.handle_tcp_wire(
            &packet,
            &tcp_context,
            &mut output,
            onetdns_runtime::Now::read()
        ),
        onetdns_runtime::WireDisposition::Respond
    );
    assert_eq!(output.buf, direct_wire, "TCP와 UDP direct wire가 동일함");
    let structured = server.handle(&request, &ctx()).unwrap();
    let mut structured_wire = onetdns_proto::Writer::with_limit(1232);
    onetdns_runtime::encode_limited(&request, &structured, &mut structured_wire);
    assert_eq!(direct_wire, structured_wire.buf);

    let missing = Message::query(
        0x5678,
        ApName::from_str("missing.fast.test").unwrap(),
        RecordType::A,
    );
    let missing_packet = missing.try_encode().unwrap();
    output.clear();
    assert_eq!(
        server.handle_udp_wire(
            &missing_packet,
            &ctx(),
            &mut output,
            onetdns_runtime::Now::read()
        ),
        onetdns_runtime::WireDisposition::Respond
    );
    let negative = Message::parse(&output.buf).unwrap();
    assert_eq!(negative.header.rcode, ResponseCode::NXDomain.0);
    assert!(negative.header.authoritative);
    assert!(negative.answers.is_empty());
    assert!(matches!(
        negative.authorities.as_slice(),
        [ApRecord {
            rdata: ApRData::Soa(_),
            ..
        }]
    ));

    let wildcard = Message::query(
        0x6789,
        ApName::from_str("hit.wild.fast.test").unwrap(),
        RecordType::A,
    );
    let wildcard_packet = wildcard.try_encode().unwrap();
    output.clear();
    assert_eq!(
        server.handle_udp_wire(
            &wildcard_packet,
            &ctx(),
            &mut output,
            onetdns_runtime::Now::read()
        ),
        onetdns_runtime::WireDisposition::Respond
    );
    let wildcard_response = Message::parse(&output.buf).unwrap();
    assert!(matches!(
        wildcard_response.answers.as_slice(),
        [ApRecord {
            rdata: ApRData::A(address),
            ..
        }] if *address == Ipv4Addr::new(192, 0, 2, 99)
    ));

    // A query with one empty OPT is the fast path's, but its bytes must match the structured path
    // exactly; almost every real client asks this way.
    let mut with_edns = request.clone();
    with_edns
        .additionals
        .push(Edns::default().try_to_record().unwrap());
    let packet = with_edns.try_encode().unwrap();
    output.clear();
    assert_eq!(
        server.handle_udp_wire(&packet, &ctx(), &mut output, onetdns_runtime::Now::read()),
        onetdns_runtime::WireDisposition::Respond,
        "옵션 없는 EDNS 질의는 빠른 경로가 맡아야 합니다"
    );
    let edns_wire = output.buf.clone();
    let structured = server.handle(&with_edns, &ctx()).unwrap();
    let mut structured_wire = onetdns_proto::Writer::with_limit(1232);
    onetdns_runtime::encode_limited(&with_edns, &structured, &mut structured_wire);
    assert_eq!(
        edns_wire, structured_wire.buf,
        "EDNS 질의의 빠른 경로 응답이 구조적 경로와 다릅니다"
    );
    let edns_response = Message::parse(&edns_wire).unwrap();
    let opt = edns_response.opt().expect("응답에 OPT가 없습니다");
    let echoed = Edns::from_record(opt).expect("응답 OPT를 읽지 못했습니다");
    assert_eq!(echoed.version, 0);
    assert!(
        !echoed.dnssec_ok,
        "요청이 DO를 안 켰으면 응답도 꺼야 합니다"
    );
    assert!(echoed.options.is_empty());

    // Every shape that needs something in the response or the truncation ladder falls back.
    let mut with_do = request.clone();
    let mut do_edns = Edns::default();
    do_edns.dnssec_ok = true;
    with_do.additionals.push(do_edns.try_to_record().unwrap());
    output.clear();
    assert_eq!(
        server.handle_udp_wire(
            &with_do.try_encode().unwrap(),
            &ctx(),
            &mut output,
            onetdns_runtime::Now::read()
        ),
        onetdns_runtime::WireDisposition::Fallback,
        "DO를 켠 질의는 구조적 경로가 맡아야 합니다"
    );
    assert!(output.buf.is_empty());

    let mut with_option = request.clone();
    let mut padded = Edns::default();
    padded
        .options
        .push((onetdns_proto::EDNS_PADDING, vec![0; 4]));
    with_option
        .additionals
        .push(padded.try_to_record().unwrap());
    output.clear();
    assert_eq!(
        server.handle_udp_wire(
            &with_option.try_encode().unwrap(),
            &ctx(),
            &mut output,
            onetdns_runtime::Now::read()
        ),
        onetdns_runtime::WireDisposition::Fallback,
        "옵션이 붙은 질의는 구조적 경로가 맡아야 합니다"
    );
    assert!(output.buf.is_empty());

    let mut small_buffer = request;
    let mut tiny = Edns::default();
    tiny.udp_payload = 512;
    small_buffer.additionals.push(tiny.try_to_record().unwrap());
    output.clear();
    assert_eq!(
        server.handle_udp_wire(
            &small_buffer.try_encode().unwrap(),
            &ctx(),
            &mut output,
            onetdns_runtime::Now::read()
        ),
        onetdns_runtime::WireDisposition::Fallback,
        "이 서버의 상한보다 작게 알린 질의는 절단 사다리가 필요합니다"
    );
    assert!(output.buf.is_empty());

    update_features(&server, |features| features.lanes.authority = false);
    output.clear();
    assert_eq!(
        server.handle_udp_wire(
            &wildcard_packet,
            &ctx(),
            &mut output,
            onetdns_runtime::Now::read()
        ),
        onetdns_runtime::WireDisposition::Fallback,
        "권한 경로 조건이 닫히면 단순 질의도 구조적 경로가 맡아야 합니다"
    );
    assert_eq!(
        server.handle_tcp_wire(
            &wildcard_packet,
            &tcp_context,
            &mut output,
            onetdns_runtime::Now::read()
        ),
        onetdns_runtime::WireDisposition::Fallback,
        "권한 경로 조건이 닫히면 TCP 질의도 구조적 경로가 맡아야 합니다"
    );
    assert!(output.buf.is_empty());
}

#[test]
fn ddr_only_preempts_its_owner_in_the_authority_wire_lane() {
    let zone_text = "$ORIGIN resolver.arpa.\n$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\n_dns IN A 192.0.2.9\nwww IN A 192.0.2.10\n";
    let zones = onetdns_authority::ZoneStore::from_iter([onetdns_authority::parse_zone(
        zone_text,
        "resolver.arpa",
    )
    .unwrap()]);
    let store = Arc::new(SnapshotCell::new(Arc::new(zones)));
    let authority = Arc::new(crate::resolver::layers::AuthorityLayer::new(
        Arc::new(FixedAnswer),
        store.clone(),
    ));
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        authority,
        60,
    )
    .with_features(NativeFeatures {
        ddr_enabled: true,
        ..NativeFeatures::default()
    })
    .with_authority_wire_path(Some(store));

    let special = Message::query(
        1,
        ApName::from_str("_DNS.Resolver.ARPA").unwrap(),
        RecordType::A,
    )
    .try_encode()
    .unwrap();
    let mut output = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.handle_udp_wire(&special, &ctx(), &mut output, onetdns_runtime::Now::read()),
        onetdns_runtime::WireDisposition::Fallback,
        "DDR 계층이 NODATA로 닫아야 할 이름을 권한 A 레코드가 가로채면 안 됩니다"
    );

    let ordinary = Message::query(
        2,
        ApName::from_str("www.resolver.arpa").unwrap(),
        RecordType::A,
    )
    .try_encode()
    .unwrap();
    assert_eq!(
        server.handle_udp_wire(&ordinary, &ctx(), &mut output, onetdns_runtime::Now::read()),
        onetdns_runtime::WireDisposition::Respond,
        "DDR 때문에 관계없는 권한 이름까지 느린 경로로 보내면 안 됩니다"
    );
}

#[test]
/// A local-only layer blocking every name sits inside the authority layer, with NSID and padding
/// on. Queries without options get the same bytes from the fast path; queries asking for NSID or
/// TXT go to the structured path.
#[expect(clippy::too_many_lines)]
fn authority_lane_answers_ignore_settings_that_leave_it_open() {
    use onetdns_runtime::WireDisposition;

    let zones: onetdns_authority::ZoneStore = [
        (
            "lan",
            "$ORIGIN lan.\n$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\n@ IN A 192.0.2.10\nns IN A 192.0.2.53\n",
        ),
        (
            "home.arpa",
            "$ORIGIN home.arpa.\n$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\nnas IN A 192.0.2.11\n",
        ),
    ]
    .into_iter()
    .map(|(origin, text)| onetdns_authority::parse_zone(text, origin).unwrap())
    .collect();
    let store = Arc::new(SnapshotCell::new(Arc::new(zones)));
    let local_only = Arc::new(crate::resolver::layers::LocalOnlyLayer::new(
        Arc::new(FixedAnswer),
        Arc::new(crate::resolver::layers::LocalOnlyNames::new(
            true, true, true,
        )),
        Arc::new(std::sync::atomic::AtomicU32::new(60)),
    ));
    let authority = Arc::new(crate::resolver::layers::AuthorityLayer::new(
        local_only,
        store.clone(),
    ));
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        authority,
        60,
    )
    .with_features(NativeFeatures {
        nsid: Some(b"ns1".to_vec()),
        padding_block: 128,
        ..NativeFeatures::default()
    })
    .with_authority_wire_path(Some(store));

    let outside = Message::query(1, ApName::from_str("wpad").unwrap(), RecordType::A);
    assert_eq!(
        server.handle(&outside, &ctx()).unwrap().header.rcode,
        ResponseCode::NXDomain.0,
        "영역 밖의 점 없는 이름은 로컬 전용 계층이 막아야 합니다"
    );

    let mut output = onetdns_proto::Writer::with_limit(1232);
    for (id, name) in [(2, "lan"), (3, "nas.home.arpa")] {
        let mut request = Message::query(id, ApName::from_str(name).unwrap(), RecordType::A);
        request
            .additionals
            .push(Edns::default().try_to_record().unwrap());
        output.clear();
        assert_eq!(
            server.handle_udp_wire(
                &request.try_encode().unwrap(),
                &ctx(),
                &mut output,
                onetdns_runtime::Now::read()
            ),
            WireDisposition::Respond,
            "{name}: 옵션 없는 권한 질의는 빠른 경로가 맡아야 합니다"
        );
        let structured = server.handle(&request, &ctx()).unwrap();
        let mut structured_wire = onetdns_proto::Writer::with_limit(1232);
        onetdns_runtime::encode_limited(&request, &structured, &mut structured_wire);
        assert_eq!(
            output.buf, structured_wire.buf,
            "{name}: 빠른 경로의 답이 구조적 경로와 다릅니다"
        );
        assert_eq!(structured.header.rcode, ResponseCode::NoError.0);
        assert_eq!(
            structured.answers.len(),
            1,
            "{name}: 영역의 주소가 답이어야 합니다"
        );
    }

    let mut asks_nsid = Message::query(4, ApName::from_str("lan").unwrap(), RecordType::A);
    let mut edns = Edns::default();
    edns.options.push((OPT_NSID, Vec::new()));
    asks_nsid.additionals.push(edns.try_to_record().unwrap());
    output.clear();
    assert_eq!(
        server.handle_udp_wire(
            &asks_nsid.try_encode().unwrap(),
            &ctx(),
            &mut output,
            onetdns_runtime::Now::read()
        ),
        WireDisposition::Fallback,
        "NSID 를 묻는 질의는 구조적 경로가 맡아야 합니다"
    );
    let answered = server.handle(&asks_nsid, &ctx()).unwrap();
    let echoed = Edns::from_record(answered.opt().expect("응답에 OPT가 없습니다")).unwrap();
    assert!(echoed
        .options
        .iter()
        .any(|(code, value)| *code == OPT_NSID && value == b"ns1"));

    let challenge = Message::query(
        5,
        ApName::from_str("_acme-challenge.lan").unwrap(),
        RecordType::TXT,
    );
    output.clear();
    assert_eq!(
        server.handle_udp_wire(
            &challenge.try_encode().unwrap(),
            &ctx(),
            &mut output,
            onetdns_runtime::Now::read()
        ),
        WireDisposition::Fallback,
        "TXT 질의는 구조적 경로가 맡아야 합니다"
    );
}

#[test]
fn authoritative_external_alias_is_not_replaced_with_servfail() {
    let zone_text = "$ORIGIN alias.test.\n$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\nalias IN CNAME outside.example.\nold IN DNAME target.example.\n";
    let zones = onetdns_authority::ZoneStore::from_iter([onetdns_authority::parse_zone(
        zone_text,
        "alias.test",
    )
    .unwrap()]);
    let store = Arc::new(SnapshotCell::new(Arc::new(zones)));
    let authority = Arc::new(crate::resolver::layers::AuthorityLayer::new(
        Arc::new(FixedAnswer),
        store,
    ));
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        authority,
        60,
    );

    let cname = server
        .handle(
            &Message::query(
                1,
                ApName::from_str("alias.alias.test").unwrap(),
                RecordType::A,
            ),
            &ctx(),
        )
        .unwrap();
    assert_eq!(cname.header.rcode, ResponseCode::NoError.0);
    assert!(cname.header.authoritative);
    assert!(matches!(
        cname.answers.as_slice(),
        [ApRecord {
            rdata: ApRData::Cname(target),
            ..
        }] if target.eq_ignore_case(&ApName::from_str("outside.example").unwrap())
    ));

    let dname = server
        .handle(
            &Message::query(
                2,
                ApName::from_str("host.old.alias.test").unwrap(),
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
        .any(|record| matches!(record.rdata, ApRData::Dname(_))));
    assert!(dname
        .answers
        .iter()
        .any(|record| matches!(record.rdata, ApRData::Cname(_))));
}

#[test]
#[ignore = "microbenchmark: run with --release -- --ignored --nocapture"]
#[expect(clippy::too_many_lines)]
fn bench_authoritative_exact_wire_vs_structured_path() {
    fn authority_server(
        store: Arc<SnapshotCell<onetdns_authority::ZoneStore>>,
        direct: bool,
    ) -> NativeServer {
        let authority = Arc::new(crate::resolver::layers::AuthorityLayer::new(
            Arc::new(FixedAnswer),
            store.clone(),
        ));
        let server = NativeServer::new(
            shared_filter(SnapshotCell::from_pointee(
                onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
            )),
            Arc::new(IpAcl::allow_all()),
            vec![],
            authority,
            60,
        );
        if direct {
            server.with_authority_wire_path(Some(store))
        } else {
            server
        }
    }

    fn serve(
        server: &NativeServer,
        packet: &[u8],
        context: &RequestCtx<'_>,
        output: &mut onetdns_proto::Writer,
        now: onetdns_runtime::Now,
    ) {
        if server.handle_udp_wire(packet, context, output, now)
            == onetdns_runtime::WireDisposition::Fallback
        {
            let request = Message::parse(packet).unwrap();
            let response = server.handle(&request, context).unwrap();
            onetdns_runtime::encode_limited(&request, &response, output);
        }
    }

    let store = big_zone_store(100_000);
    let structured = authority_server(store.clone(), false);
    let direct = authority_server(store, true);
    let request = Message::query(
        0x1234,
        ApName::from_str("host-99999-with-a-rather-long-owner-label.big.test").unwrap(),
        RecordType::A,
    );
    let packet = request.try_encode().unwrap();
    let context = ctx();
    let now = onetdns_runtime::Now::read();
    let mut structured_out = onetdns_proto::Writer::with_limit(1232);
    let mut direct_out = onetdns_proto::Writer::with_limit(1232);
    serve(&structured, &packet, &context, &mut structured_out, now);
    serve(&direct, &packet, &context, &mut direct_out, now);
    assert_eq!(direct_out.buf, structured_out.buf);

    for _ in 0..10_000 {
        serve(&structured, &packet, &context, &mut structured_out, now);
        serve(&direct, &packet, &context, &mut direct_out, now);
    }
    const ITERATIONS: usize = 500_000;
    let measure = |server: &NativeServer, packet: &[u8], output: &mut onetdns_proto::Writer| {
        let started = Instant::now();
        for _ in 0..ITERATIONS {
            serve(server, std::hint::black_box(packet), &context, output, now);
            std::hint::black_box(&output.buf);
        }
        started.elapsed().as_nanos() as f64 / ITERATIONS as f64
    };
    let direct_1 = measure(&direct, &packet, &mut direct_out);
    let structured_1 = measure(&structured, &packet, &mut structured_out);
    let structured_2 = measure(&structured, &packet, &mut structured_out);
    let direct_2 = measure(&direct, &packet, &mut direct_out);
    println!(
        "authority exact end-to-end: structured={structured_1:.1}/{structured_2:.1}ns direct={direct_1:.1}/{direct_2:.1}ns"
    );

    let missing = Message::query(
        0x2345,
        ApName::from_str("deep.missing.big.test").unwrap(),
        RecordType::A,
    );
    let missing_packet = missing.try_encode().unwrap();
    serve(
        &structured,
        &missing_packet,
        &context,
        &mut structured_out,
        now,
    );
    serve(&direct, &missing_packet, &context, &mut direct_out, now);
    let structured_negative = Message::parse(&structured_out.buf).unwrap();
    let direct_negative = Message::parse(&direct_out.buf).unwrap();
    assert_eq!(
        direct_negative.header.rcode,
        structured_negative.header.rcode
    );
    assert_eq!(direct_negative.authorities.len(), 1);
    assert_eq!(
        direct_negative.authorities[0].rdata,
        structured_negative.authorities[0].rdata
    );
    let direct_1 = measure(&direct, &missing_packet, &mut direct_out);
    let structured_1 = measure(&structured, &missing_packet, &mut structured_out);
    let structured_2 = measure(&structured, &missing_packet, &mut structured_out);
    let direct_2 = measure(&direct, &missing_packet, &mut direct_out);
    println!(
        "authority nxdomain end-to-end: structured={structured_1:.1}/{structured_2:.1}ns direct={direct_1:.1}/{direct_2:.1}ns"
    );
}

struct ActivePermitLimiter;

impl RateLimiter for ActivePermitLimiter {
    fn check(&self, _client: &ClientInfo) -> RateDecision {
        RateDecision::Permit
    }

    fn refund(&self, _client: &ClientInfo) {}
}

/// Deterministically mimics `DynamicRateLimiter::replace` installing a limiter mid-dispatch, where
/// a control plane thread would cut in.
struct LateActivatingLimiter {
    asked: std::sync::atomic::AtomicUsize,
}

impl RateLimiter for LateActivatingLimiter {
    fn check(&self, _client: &ClientInfo) -> RateDecision {
        RateDecision::Permit
    }

    fn refund(&self, _client: &ClientInfo) {}

    /// Off only on the first call.
    fn is_active(&self) -> bool {
        self.asked.fetch_add(1, Ordering::Relaxed) != 0
    }
}

#[test]
fn authority_wire_survives_limiter_activating_mid_dispatch() {
    let zone_text = "$ORIGIN fast.test.\n$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\nwww IN A 192.0.2.9\n";
    let zones = onetdns_authority::ZoneStore::from_iter([onetdns_authority::parse_zone(
        zone_text,
        "fast.test",
    )
    .unwrap()]);
    let store = Arc::new(SnapshotCell::new(Arc::new(zones)));
    let authority = Arc::new(crate::resolver::layers::AuthorityLayer::new(
        Arc::new(FixedAnswer),
        store.clone(),
    ));
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![Arc::new(LateActivatingLimiter {
            asked: std::sync::atomic::AtomicUsize::new(0),
        })],
        authority,
        60,
    )
    .with_authority_wire_path(Some(store));
    let request = Message::query(
        0x4567,
        ApName::from_str("www.fast.test").unwrap(),
        RecordType::A,
    );
    let packet = request.try_encode().unwrap();
    let mut output = onetdns_proto::Writer::with_limit(1232);
    // The limiter came on after being seen off, so no client was built. This must fall back rather
    // than panic; falling back is always correct.
    assert_eq!(
        server.handle_udp_wire(&packet, &ctx(), &mut output, onetdns_runtime::Now::read()),
        onetdns_runtime::WireDisposition::Fallback
    );
    assert!(
        output.buf.is_empty(),
        "물러설 때 절반 쓴 응답을 남기면 안 됩니다"
    );
}

#[test]
/// RFC 8482 allows the minimal response only in the answer section and otherwise requires the
/// standard algorithms. Synthesizing before resolution would turn a missing name into NOERROR,
/// revealing existence, and set neither a negative cache nor AA. Synthesis is also skipped when
/// QNAME has a CNAME, per RFC 8482. The zone answers without the chain, whose answer would carry
/// every record of the name.
fn minimal_any_follows_the_standard_algorithm_inside_our_own_zones() {
    use std::sync::atomic::AtomicUsize;

    struct Counted(Arc<dyn Resolver>, Arc<AtomicUsize>);
    impl Resolver for Counted {
        fn resolve(&self, request: &Message) -> Option<Message> {
            self.1.fetch_add(1, Ordering::SeqCst);
            self.0.resolve(request)
        }
    }

    let zone_text = concat!(
        "$ORIGIN any.test.\n$TTL 300\n",
        "@ IN SOA ns admin 1 300 60 3600 60\n",
        "@ IN NS ns\n",
        "ns IN A 192.0.2.53\n",
        "host IN A 192.0.2.9\n",
        "host IN TXT \"two rrsets\"\n",
        "alias IN CNAME host\n",
    );
    let zones = onetdns_authority::ZoneStore::from_iter([onetdns_authority::parse_zone(
        zone_text, "any.test",
    )
    .unwrap()]);
    let store = Arc::new(SnapshotCell::new(Arc::new(zones)));
    let asked = Arc::new(AtomicUsize::new(0));
    let chain = Counted(
        Arc::new(crate::resolver::layers::AuthorityLayer::new(
            Arc::new(FixedAnswer),
            store.clone(),
        )),
        asked.clone(),
    );
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(chain),
        60,
    )
    .with_authority_wire_path(Some(store));

    let query = |name: &str| Message::query(0x7788, ApName::from_str(name).unwrap(), ApRt::ANY);
    let ask = |name: &str| -> Message { server.handle(&query(name), &ctx()).expect("응답") };

    let existing = ask("host.any.test");
    assert_eq!(existing.header.rcode, ResponseCode::NoError.0);
    assert!(
        existing.header.authoritative,
        "권한 표시를 설정하지 않았습니다"
    );
    assert_eq!(existing.answers.len(), 1);
    assert_eq!(existing.answers[0].rtype, ApRt(13), "합성 HINFO여야 합니다");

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
            .any(|record| record.rtype == ApRt::CNAME),
        "QNAME에 CNAME이 있으면 합성하지 않습니다"
    );
    assert_eq!(
        asked.load(Ordering::SeqCst),
        0,
        "영역이 답할 minimal ANY 를 체인에 물었습니다"
    );

    // DO asks for the conventional answer, which only the chain gives.
    let mut signed = query("host.any.test");
    let mut edns = Edns::default();
    edns.dnssec_ok = true;
    signed.additionals.push(edns.try_to_record().unwrap());
    let conventional = server.handle(&signed, &ctx()).expect("응답");
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    let mut types: Vec<_> = conventional.answers.iter().map(|r| r.rtype).collect();
    types.sort_unstable_by_key(|rtype| rtype.0);
    assert_eq!(
        types,
        [ApRt::A, ApRt::TXT],
        "DO 질의에 레코드를 모두 주지 않았습니다"
    );
}

#[test]
#[expect(clippy::too_many_lines)]
fn axfr_large_zone_streams_multiple_envelopes() {
    let store = big_zone_store(2000);
    let mut srv = server("").with_xfr(store, vec!["127.0.0.0/8".parse().unwrap()]);
    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };
    let axfr = Message::query(7, ApName::from_str("BiG.test").unwrap(), ApRt(252));
    let msgs = srv.handle_multi(&axfr, &tcp).expect("AXFR 응답");
    assert!(msgs.len() > 1, "다중 envelope이어야: {}", msgs.len());

    let mut all: Vec<ApRecord> = Vec::new();
    for (i, m) in msgs.iter().enumerate() {
        let wire = m.try_encode().unwrap();
        assert!(
            wire.len() <= 0xffff,
            "각 envelope은 64KB 이하: {}",
            wire.len()
        );
        assert!(m.header.authoritative);
        if i == 0 {
            assert_eq!(m.questions.len(), 1, "첫 envelope에만 질문");
        } else {
            assert!(m.questions.is_empty(), "후속 envelope은 질문 생략");
        }
        all.extend(m.answers.iter().cloned());
    }

    assert_eq!(all.first().unwrap().rtype, RecordType::SOA);
    assert_eq!(all.last().unwrap().rtype, RecordType::SOA);
    assert_eq!(all.len(), 2000 + 2 + 2);
    let rebuilt = onetdns_authority::Zone::from_records(all).expect("재조립 영역 구성");
    assert_eq!(rebuilt.soa().serial, 1);

    let mut closed = Stream::taking(0);
    let completed = srv.handle_stream(&axfr, &tcp, &mut closed);
    assert!(!completed, "전송 중단을 즉시 전파");
    assert_eq!(
        closed.offered, 1,
        "나머지 AXFR envelope을 미리 생성하지 않음"
    );

    let first = srv.handle(&axfr, &tcp).unwrap();
    assert_eq!(first.answers.first().unwrap().rtype, RecordType::SOA);

    let mut cached_writer = onetdns_proto::Writer::new();
    let mut cached_wires = Vec::new();
    assert_eq!(
        srv.handle_preencoded_stream(&axfr, &tcp, &mut cached_writer, &mut |wire| {
            cached_wires.push(wire.to_vec());
            true
        }),
        Some(true)
    );
    assert!(cached_wires.len() > 1);
    let mut cached_records = 0usize;
    for (index, wire) in cached_wires.iter().enumerate() {
        let message = Message::parse(wire).expect("cached AXFR wire parse");
        assert_eq!(message.header.id, axfr.header.id);
        assert!(message.header.authoritative);
        assert_eq!(message.questions.len(), usize::from(index == 0));
        if index == 0 {
            assert_eq!(
                message.questions[0].name.as_uncompressed_wire(),
                axfr.questions[0].name.as_uncompressed_wire(),
                "cached AXFR preserves question case"
            );
        }
        cached_records += message.answers.len();
    }
    assert_eq!(cached_records, 2000 + 2 + 2);
    let first_cached = cached_wires.clone();
    cached_wires.clear();
    assert_eq!(
        srv.handle_preencoded_stream(&axfr, &tcp, &mut cached_writer, &mut |wire| {
            cached_wires.push(wire.to_vec());
            true
        }),
        Some(true)
    );
    assert_eq!(cached_wires, first_cached, "lazy AXFR wire cache is reused");

    // The pre-encoded transfer is recorded as the one it stands in for; a transfer the transport
    // stopped partway is recorded as cut short.
    {
        let (recorder, stats) = onetdns_control::channel(
            8,
            8,
            60,
            onetdns_control::RecorderOpts::default(),
            onetdns_control::PersistOpts::default(),
        );
        srv.recorder = Some(recorder);
        cached_wires.clear();
        assert_eq!(
            srv.handle_preencoded_stream(&axfr, &tcp, &mut cached_writer, &mut |wire| {
                cached_wires.push(wire.to_vec());
                true
            }),
            Some(true),
            "기록기가 있다고 미리 만들어 둔 영역 전송 경로가 전부 죽었습니다"
        );
        assert_eq!(
            cached_wires, first_cached,
            "기록기가 응답 바이트를 바꿨습니다"
        );
        let whole = wait_for_event(&stats, "BiG.test.");
        assert_eq!(whole.action, "resolved");
        assert_eq!(
            whole.flags & onetdns_control::flag::TRUNCATED,
            0,
            "끝까지 보낸 영역 전송을 잘렸다고 기록했습니다"
        );

        let mut frames = 0;
        assert_eq!(
            srv.handle_preencoded_stream(&axfr, &tcp, &mut cached_writer, &mut |_| {
                frames += 1;
                frames == 1
            }),
            Some(false)
        );
        let deadline = Instant::now() + Duration::from_secs(3);
        while stats.recent(8).len() < 2 {
            assert!(
                Instant::now() < deadline,
                "끊긴 영역 전송의 질의 기록이 없습니다"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let cut = stats
            .recent(8)
            .iter()
            .filter(|event| event.flags & onetdns_control::flag::TRUNCATED != 0)
            .count();
        assert_eq!(
            cut, 1,
            "중간에 끊긴 영역 전송을 끝까지 보낸 것처럼 기록했습니다"
        );
    }

    let outside = RequestCtx {
        src: "192.0.2.9:5555".parse().unwrap(),
        ..tcp.clone()
    };
    assert_eq!(
        srv.handle_preencoded_stream(&axfr, &outside, &mut cached_writer, &mut |_| true),
        None,
        "허용하지 않은 주소에는 미리 만든 영역 전송을 보내지 않아야 합니다"
    );
    assert_eq!(
        srv.handle(&axfr, &outside).unwrap().header.rcode,
        ResponseCode::Refused.0,
        "허용하지 않은 주소의 영역 전송은 거절해야 합니다"
    );

    srv.rate_limiters.push(Arc::new(ActivePermitLimiter));
    assert_eq!(
        srv.handle_preencoded_stream(&axfr, &tcp, &mut cached_writer, &mut |_| true),
        None,
        "an active limiter keeps AXFR on the policy-aware Message path"
    );

    let doq = RequestCtx {
        transport: RtTransport::DoQ,
        ..tcp
    };
    let refused = srv.handle(&axfr, &doq).unwrap();
    assert_eq!(refused.header.rcode, ResponseCode::Refused.0);
}

#[test]
/// Records metrics like the structured path. Refusing the path whenever a recorder exists would
/// disable it in every deployment with a control plane, and answering without recording would drop
/// authoritative answers from the dashboard. The feature set is read once per query, even when the
/// ACL needs a client as in Personal mode.
fn authority_wire_answers_are_recorded_like_the_structured_path() {
    let zone_text = "$ORIGIN rec.test.\n$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\nwww IN A 192.0.2.9\n";
    let zones = onetdns_authority::ZoneStore::from_iter([onetdns_authority::parse_zone(
        zone_text, "rec.test",
    )
    .unwrap()]);
    let store = Arc::new(SnapshotCell::new(Arc::new(zones)));
    let authority = Arc::new(crate::resolver::layers::AuthorityLayer::new(
        Arc::new(FixedAnswer),
        store.clone(),
    ));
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
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::new(
            vec!["127.0.0.0/8".parse().unwrap()],
            vec![],
            false,
        )),
        vec![],
        authority,
        60,
    )
    .with_recorder(Some(recorder))
    .with_authority_wire_path(Some(store));

    let mut output = onetdns_proto::Writer::with_limit(1232);
    let arrived = onetdns_runtime::Now::read();
    std::thread::sleep(Duration::from_millis(20));
    for (name, expected) in [
        ("www.rec.test", ResponseCode::NoError),
        ("nope.rec.test", ResponseCode::NXDomain),
    ] {
        let request = Message::query(0x1234, ApName::from_str(name).unwrap(), RecordType::A);
        output.clear();
        server.features.take_test_loads();
        assert_eq!(
            server.handle_udp_wire(&request.try_encode().unwrap(), &ctx(), &mut output, arrived),
            onetdns_runtime::WireDisposition::Respond,
            "{name}은 무할당 경로가 맡아야 합니다"
        );
        assert_eq!(
            Message::parse(&output.buf).unwrap().header.rcode,
            expected.0
        );
        assert_eq!(
            server.features.take_test_loads(),
            1,
            "무할당 경로가 질의 하나에 기능 세트를 한 번만 읽어야 합니다"
        );
    }

    for _ in 0..200 {
        if stats.metrics.snapshot().total >= 2 && stats.recent(8).len() >= 2 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let snapshot = stats.metrics.snapshot();
    assert_eq!(
        snapshot.total, 2,
        "무할당 경로로 답한 질의가 지표에 남지 않았습니다"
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

    let origin = ApName::from_str("signed-secondary.test").unwrap();
    let key = tsig::TsigKey::new(
        ApName::from_str("notify-key.test").unwrap(),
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
    request.questions.push(onetdns_proto::Question {
        name: origin,
        qtype: ApRt::SOA,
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
    assert!(kick.take_pending().is_empty());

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
    assert!(kick
        .take_pending()
        .contains(&ApName::from_str("signed-secondary.test").unwrap()));
}

#[test]
/// Only the refresh task knows which catalog a member belongs to, so the primary of several
/// catalogs may sign with the key of any of them.
fn a_primary_of_several_catalogs_may_sign_with_any_of_their_keys() {
    use onetdns_dnssec::tsig;

    let key = |name: &str| {
        tsig::TsigKey::new(
            ApName::from_str(name).unwrap(),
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
        request.questions.push(onetdns_proto::Question {
            name: ApName::from_str("member.test").unwrap(),
            qtype: ApRt::SOA,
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
/// A TSIG the server cannot check must not pass as unsigned. RFC 8945 answers a MAC shorter than
/// half the hash output with FORMERR, not BADSIG.
fn an_unverifiable_tsig_is_a_format_error() {
    use onetdns_dnssec::tsig;

    let key = tsig::TsigKey::new(
        ApName::from_str("query-key.test").unwrap(),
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

    let Some(ApRecord {
        rdata: ApRData::Unknown(_, rdata),
        ..
    }) = request.additionals.last_mut()
    else {
        panic!("서명한 요청은 TSIG 로 끝나야 합니다");
    };
    // The 32-octet HMAC-SHA256 MAC is followed by the original ID, error, and other length.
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
/// A transfer over UDP is signed before the response passes the common post-processing, which must
/// leave it as signed: minimal responses would otherwise drop the TSIG.
fn a_signed_transfer_over_udp_keeps_its_signature() {
    use onetdns_dnssec::tsig;

    let key = tsig::TsigKey::new(
        ApName::from_str("xfr-key.test").unwrap(),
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
        .with_tsig(vec![key.clone()], false)
        .with_features(NativeFeatures {
            minimal_responses: true,
            ..NativeFeatures::default()
        });
    let origin = ApName::from_str("sx.test").unwrap();
    let mut request = Message::query(9, origin.clone(), ApRt(251));
    request.authorities.push(ApRecord::new(
        origin,
        300,
        ApRData::soa(onetdns_proto::Soa {
            mname: ApName::from_str("ns.sx.test").unwrap(),
            rname: ApName::from_str("admin.sx.test").unwrap(),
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
/// RA says whether the server resolves names outside its zones. Every way the native server answers
/// follows the current features, so an authoritative-only server never claims it and a hot apply
/// reaches the fast paths too.
fn ra_follows_whether_the_server_offers_recursion() {
    let zones = onetdns_authority::ZoneStore::from_iter([onetdns_authority::parse_zone(
        "$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\n",
        "ra.test",
    )
    .unwrap()]);
    let store = Arc::new(SnapshotCell::new(Arc::new(zones)));
    let srv = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(crate::resolver::layers::AuthorityLayer::new(
            Arc::new(FixedAnswer),
            store.clone(),
        )),
        60,
    )
    .with_authority_wire_path(Some(store.clone()))
    .with_xfr(store, vec!["127.0.0.0/8".parse().unwrap()]);
    let tcp = RequestCtx {
        transport: RtTransport::Do53Tcp,
        ..ctx()
    };
    let address = Message::query(1, ApName::from_str("ns.ra.test").unwrap(), RecordType::A)
        .try_encode()
        .unwrap();
    let soa = Message::query(2, ApName::from_str("ra.test").unwrap(), RecordType::SOA);
    let axfr = Message::query(3, ApName::from_str("ra.test").unwrap(), ApRt(252));
    let stranger =
        onetdns_dnssec::tsig::TsigKey::new(ApName::from_str("stranger.test").unwrap(), vec![7; 32])
            .unwrap();
    let mut unknown_key = q("x.ra.test");
    onetdns_dnssec::tsig::sign_message(&mut unknown_key, &stranger, onetdns_core::unix_now(), None)
        .unwrap();

    for offered in [false, true] {
        srv.features.store(Arc::new(NativeFeatures {
            recursion_offered: offered,
            ..NativeFeatures::default()
        }));
        let mut fast = onetdns_proto::Writer::with_limit(1232);
        assert_eq!(
            srv.handle_udp_wire(&address, &ctx(), &mut fast, onetdns_runtime::Now::read()),
            onetdns_runtime::WireDisposition::Respond,
            "대조군이 무효입니다: 권한 빠른 경로가 답해야 합니다"
        );
        let mut preencoded = Vec::new();
        srv.handle_preencoded_stream(
            &axfr,
            &tcp,
            &mut onetdns_proto::Writer::new(),
            &mut |wire| {
                preencoded.push(wire[3] & 0x80 != 0);
                true
            },
        )
        .expect("대조군이 무효입니다: 미리 인코딩한 존 전송이 답해야 합니다");
        let header = |response: Option<Message>| response.unwrap().header.recursion_available;
        let paths = [
            ("권한 빠른 경로", header(Message::parse(&fast.buf).ok())),
            ("일반 경로", header(srv.handle(&soa, &ctx()))),
            (
                "존 전송",
                header(srv.handle_multi(&axfr, &tcp).unwrap().into_iter().next()),
            ),
            ("미리 인코딩한 존 전송", preencoded[0]),
            ("TSIG 오류", header(srv.handle(&unknown_key, &ctx()))),
            (
                "해석할 수 없는 질의",
                header(srv.handle_unparsable(&[0, 1, 1, 0], &ctx())),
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
