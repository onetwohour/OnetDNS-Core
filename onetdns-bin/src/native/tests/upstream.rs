//! Upstream answers: what passes through unchanged, DNS64, and EDE for failures.

use super::*;

fn mock_upstream_authoritative() -> SocketAddr {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            if let Ok(req) = Message::parse(&buf[..n]) {
                let mut response = base_response(&req);
                response.header.authoritative = true;
                response.header.authentic_data = true;
                if let Some(q) = req.questions.first() {
                    response.answers.push(ApRecord::new(
                        q.name.clone(),
                        60,
                        ApRData::A(Ipv4Addr::new(7, 7, 7, 7)),
                    ));
                }
                let _ = sock.send_to(&response.try_encode().unwrap(), from);
            }
        }
    });
    addr
}

fn mock_upstream_with_untrusted_ad() -> SocketAddr {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        if let Ok((n, from)) = sock.recv_from(&mut buf) {
            let req = Message::parse(&buf[..n]).unwrap();
            let q = req.questions.first().unwrap();
            let mut response = base_response(&req);
            response.header.authentic_data = true;
            response.answers.push(ApRecord::new(
                q.name.clone(),
                60,
                ApRData::A(Ipv4Addr::new(7, 7, 7, 7)),
            ));
            response.answers.push(ApRecord::new(
                q.name.clone(),
                60,
                ApRData::Unknown(RecordType::RRSIG.0, vec![0; 32]),
            ));
            let _ = sock.send_to(&response.try_encode().unwrap(), from);
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    addr
}

#[test]
fn forward_backend_never_reasserts_unvalidated_ad() {
    let backend = NativeBackend::forward(Forwarder::new(
        vec![mock_upstream_with_untrusted_ad()],
        Duration::from_secs(2),
    ));
    let response = backend
        .resolve(&q("signed.example"))
        .expect("업스트림 응답");
    assert!(!response.header.authentic_data, "로컬 검증 전에는 AD=0");
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.rtype == RecordType::RRSIG),
        "클라이언트 자체 검증용 DNSSEC 레코드는 보존"
    );
}

#[test]
/// The upstream is the authority, not this server. Echoing it would claim authority for names this
/// server does not serve, and since cache hits lose the bit, two paths of one server would answer
/// differently. The authority layer above sets it for this server's zones.
fn the_forward_backend_does_not_echo_the_upstream_authoritative_bit() {
    let backend = NativeBackend::forward(Forwarder::new(
        vec![mock_upstream_authoritative()],
        Duration::from_secs(2),
    ));
    let request = Message::query(7, ApName::from_str("www.mock.test").unwrap(), ApRt::A);
    let outcome = backend.resolve_outcome(&request);
    let ResolveOutcome::Response(response) = outcome else {
        panic!("업스트림이 답하지 않았습니다");
    };
    assert!(
        !response.header.authoritative,
        "업스트림 응답의 AA 플래그를 그대로 전달하지 않아야 합니다"
    );
    assert!(!response.header.authentic_data);
}

fn mock_empty_upstream() -> SocketAddr {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            if let Ok(req) = Message::parse(&buf[..n]) {
                let mut response = base_response(&req);
                response.header.rcode = ResponseCode::NoError.0;
                let _ = sock.send_to(&response.try_encode().unwrap(), from);
            }
        }
    });
    addr
}

/// What real upstreams send when a CNAME chain ends without the requested type, such as AAAA for a
/// name with no IPv6 address; several public resolvers leave out the SOA.
fn mock_alias_only_upstream() -> SocketAddr {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            if let Ok(req) = Message::parse(&buf[..n]) {
                let mut response = base_response(&req);
                response.header.rcode = ResponseCode::NoError.0;
                if let Some(question) = req.questions.first() {
                    response.answers.push(ApRecord::new(
                        question.name.clone(),
                        60,
                        ApRData::Cname(ApName::from_str("target.example.").unwrap()),
                    ));
                }
                let _ = sock.send_to(&response.try_encode().unwrap(), from);
            }
        }
    });
    addr
}

fn mock_upstream_ede() -> SocketAddr {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            if let Ok(req) = Message::parse(&buf[..n]) {
                let mut m = base_response(&req);
                m.header.rcode = ResponseCode::NoError.0;
                if let Some(qq) = req.questions.first() {
                    m.answers.push(ApRecord::new(
                        qq.name.clone(),
                        60,
                        ApRData::A(Ipv4Addr::new(7, 7, 7, 7)),
                    ));
                }
                let mut e = onetdns_proto::Edns::default();
                e.push_ede(onetdns_proto::ede_code::STALE_ANSWER, "stale");
                m.additionals.push(e.try_to_record().unwrap());
                let _ = sock.send_to(&m.try_encode().unwrap(), from);
            }
        }
    });
    addr
}

#[test]
fn resolved_address_survives_client_wire_roundtrip() {
    let srv = server("");
    let mut request = q("wire.example.");
    request.header.checking_disabled = true;
    let response = srv.handle(&request, &ctx()).expect("응답");
    let parsed = Message::parse(&response.try_encode().unwrap()).expect("클라이언트 wire parse");

    assert_eq!(parsed.header.id, request.header.id);
    assert!(parsed.header.response);
    assert!(parsed.header.recursion_available);
    assert!(parsed.header.recursion_desired);
    assert!(parsed.header.checking_disabled);
    assert_eq!(parsed.questions.len(), 1);
    assert!(parsed.questions[0]
        .name
        .eq_ignore_case(&request.questions[0].name));
    assert_eq!(parsed.questions[0].qtype, request.questions[0].qtype);
    assert_eq!(parsed.questions[0].qclass, request.questions[0].qclass);
    assert!(parsed
        .answers
        .iter()
        .any(|record| { record.rdata == ApRData::A(Ipv4Addr::new(7, 7, 7, 7)) }));
}

#[test]
/// Upstreams answer such a chain with a CNAME and NOERROR, often without a negative SOA; failing it
/// would fail AAAA for every name behind a CNAME.
fn an_alias_only_answer_is_not_turned_into_a_failure() {
    let srv = server_with_upstream(mock_alias_only_upstream());
    let response = srv.handle(&q("alias.example."), &ctx()).expect("응답");
    assert_eq!(
        response.header.rcode,
        ResponseCode::NoError.0,
        "별칭만 온 응답을 실패로 바꿨습니다"
    );
    assert!(
        response
            .answers
            .iter()
            .any(|record| matches!(&record.rdata, ApRData::Cname(_))),
        "별칭을 그대로 전달해야 합니다"
    );
}

#[test]
/// RFC 2308 lists all-empty sections as one form of NODATA. Without an SOA the standard says not to
/// cache it, not to refuse it; the cache layer handles not caching
/// (`unproven_empty_noerror_is_not_cached`).
///
/// SERVFAIL here is the behavior RFC 4074 warns about: for AAAA of a name without IPv6, the client
/// cannot fall back to A and keeps retrying.
fn unproven_empty_noerror_is_passed_through_not_failed() {
    let srv = server_with_upstream(mock_empty_upstream());
    let response = srv.handle(&q("empty.example."), &ctx()).expect("응답");
    assert_eq!(
        response.header.rcode,
        ResponseCode::NoError.0,
        "규격이 인정한 NODATA를 실패로 바꿨습니다"
    );
    assert!(
        response.answers.is_empty(),
        "없는 레코드를 지어내면 안 됩니다"
    );
}

#[test]
/// RFC 7871 binds both directions: a server using ECS must not add the option when the query had
/// none, and must when it had one. A downstream forwarder sets its cache scope from it, so leaving
/// it out makes a cache that gives per-subnet answers to everyone.
///
/// SCOPE is 0: this server asks upstream with a fixed configured subnet, so every client gets the
/// same answer, and a nonzero value would make downstream cache it for that subnet only.
fn client_subnet_is_echoed_only_when_the_query_carried_one() {
    let with_ecs = |raw: Option<Vec<u8>>| {
        let mut request = q("a.example.");
        let mut edns = onetdns_proto::Edns::default();
        if let Some(raw) = raw {
            edns.set_client_subnet(raw);
        }
        request.additionals.push(edns.try_to_record().unwrap());
        request
    };
    let echoed = |response: &Message| {
        response
            .opt()
            .and_then(onetdns_proto::Edns::from_record)
            .and_then(|edns| edns.client_subnet().map(<[u8]>::to_vec))
    };
    let using = |on: bool| {
        server("").with_features(NativeFeatures {
            ecs_in_use: on,
            ..NativeFeatures::default()
        })
    };

    // FAMILY 1, SOURCE 24, SCOPE 0, 192.0.2.0
    let asked = vec![0, 1, 24, 0, 192, 0, 2];
    let response = using(true)
        .handle(&with_ecs(Some(asked.clone())), &ctx())
        .unwrap();
    assert_eq!(
        echoed(&response),
        Some(asked.clone()),
        "FAMILY, SOURCE, ADDRESS 는 질의의 것과 같고 SCOPE 는 0 입니다"
    );

    // Even with a wrong SCOPE from the client, this server's response carries 0.
    let bad_scope = vec![0, 1, 24, 24, 192, 0, 2];
    let response = using(true)
        .handle(&with_ecs(Some(bad_scope)), &ctx())
        .unwrap();
    assert_eq!(echoed(&response), Some(asked.clone()));

    let response = using(true).handle(&with_ecs(None), &ctx()).unwrap();
    assert_eq!(
        echoed(&response),
        None,
        "요청하지 않은 클라이언트에게는 넣지 않습니다"
    );

    let response = using(false).handle(&with_ecs(Some(asked)), &ctx()).unwrap();
    assert_eq!(
        echoed(&response),
        None,
        "대역 정보를 쓰지 않으면 그대로 돌려줄 것도 없습니다"
    );

    // SOURCE 24 with only two address octets is malformed; echoing it would pass a broken option
    // downstream.
    let short = vec![0, 1, 24, 0, 192, 0];
    let response = using(true).handle(&with_ecs(Some(short)), &ctx()).unwrap();
    assert_eq!(
        echoed(&response),
        None,
        "형식이 깨진 옵션은 그대로 돌려주지 않습니다"
    );
}

#[test]
fn ede_passthrough_from_upstream() {
    let srv = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(NativeBackend::forward(Forwarder::new(
            vec![mock_upstream_ede()],
            Duration::from_secs(2),
        ))),
        60,
    );

    let mut req = q("a.example.");
    req.additionals
        .push(onetdns_proto::Edns::default().try_to_record().unwrap());
    let resp = srv.handle(&req, &ctx()).unwrap();
    let opt = resp.opt().expect("EDNS 클라엔 OPT");
    let (code, _) = onetdns_proto::Edns::from_record(opt)
        .unwrap()
        .ede()
        .expect("EDE 전달");
    assert_eq!(code, onetdns_proto::ede_code::STALE_ANSWER);

    let resp2 = srv.handle(&q("b.example."), &ctx()).unwrap();
    assert!(resp2.opt().is_none(), "비EDNS 클라엔 OPT 강제 안 함");
}

#[test]
fn resolver_failure_carries_diagnostic_ede() {
    struct FailBackend(ResolveFailure);
    impl Resolver for FailBackend {
        fn resolve(&self, _req: &Message) -> Option<Message> {
            None
        }
        fn resolve_outcome(&self, _req: &Message) -> ResolveOutcome {
            ResolveOutcome::Failure(match self.0 {
                ResolveFailure::TransportExhausted => ResolveFailure::TransportExhausted,
                ResolveFailure::Permanent(code) => ResolveFailure::Permanent(code),
                ResolveFailure::Busy => ResolveFailure::Busy,
            })
        }
    }

    let srv = |failure: ResolveFailure| {
        NativeServer::new(
            shared_filter(SnapshotCell::from_pointee(
                onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
            )),
            Arc::new(IpAcl::allow_all()),
            vec![],
            Arc::new(FailBackend(failure)),
            60,
        )
    };
    let ede_of = |resp: &Message| -> Option<u16> {
        resp.opt()
            .and_then(onetdns_proto::Edns::from_record)
            .and_then(|e| e.ede())
            .map(|(code, _)| code)
    };

    let s = srv(ResolveFailure::Permanent(Some(
        onetdns_proto::ede_code::NO_REACHABLE_AUTHORITY,
    )));
    let mut req = q("fail.example.");
    req.additionals
        .push(onetdns_proto::Edns::default().try_to_record().unwrap());
    let resp = s.handle(&req, &ctx()).unwrap();
    assert_eq!(resp.header.rcode, ResponseCode::ServFail.0);
    assert_eq!(
        ede_of(&resp),
        Some(onetdns_proto::ede_code::NO_REACHABLE_AUTHORITY)
    );

    let s = srv(ResolveFailure::Permanent(Some(
        onetdns_proto::ede_code::DNSSEC_BOGUS,
    )));
    let resp = s.handle(&req, &ctx()).unwrap();
    assert_eq!(ede_of(&resp), Some(onetdns_proto::ede_code::DNSSEC_BOGUS));

    let s = srv(ResolveFailure::TransportExhausted);
    let resp = s.handle(&req, &ctx()).unwrap();
    assert_eq!(ede_of(&resp), Some(onetdns_proto::ede_code::NETWORK_ERROR));

    let s = srv(ResolveFailure::Busy);
    let resp = s.handle(&req, &ctx()).unwrap();
    assert_eq!(resp.header.rcode, ResponseCode::ServFail.0);
    assert_eq!(
        ede_of(&resp),
        None,
        "소켓이 없어 묻지 못한 것을 망 오류로 알리면 안 됩니다"
    );

    let s = srv(ResolveFailure::Permanent(Some(
        onetdns_proto::ede_code::OTHER,
    )));
    let resp = s.handle(&req, &ctx()).unwrap();
    let ede = resp
        .opt()
        .and_then(onetdns_proto::Edns::from_record)
        .and_then(|e| e.ede());
    assert_eq!(ede.as_ref().map(|(code, _)| *code), Some(0));
    assert_eq!(
        ede.map(|(_, text)| text),
        Some("recursion limit exceeded".to_string())
    );

    let s = srv(ResolveFailure::Permanent(None));
    let resp = s.handle(&q("fail.example."), &ctx()).unwrap();
    assert_eq!(resp.header.rcode, ResponseCode::ServFail.0);
    assert!(resp.opt().is_none());
}

#[test]
fn per_client_upstream_match_prefers_specific_resolver() {
    let default = mock_upstream();
    let specific = mock_upstream();
    let s = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(onetdns_filter::build_from_str(
            "",
            "",
            BlockResponse::NxDomain,
        ))),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(NativeBackend::forward(Forwarder::new(
            vec![default],
            Duration::from_secs(2),
        ))),
        60,
    )
    .with_client_upstreams(vec![ClientUpstream::new(
        vec!["127.0.0.1/32".parse().unwrap()],
        vec![],
        vec![specific.to_string()],
        Arc::new(NativeBackend::forward(Forwarder::new(
            vec![specific],
            Duration::from_secs(2),
        ))),
    )]);
    update_features(&s, |features| features.rrset_roundrobin = false);
    let resp = s.handle(&q("client-route.test"), &ctx()).unwrap();
    assert_eq!(resp.header.rcode, ResponseCode::NoError.0);
    assert_eq!(resp.answers.len(), 1);
}

#[test]
fn a_client_upstream_route_matches_its_clients_by_id_however_the_ids_were_written() {
    let s = server("").with_client_upstreams(vec![ClientUpstream::new(
        vec![],
        vec!["MTLS:04AB".to_string()],
        vec!["route".to_string()],
        Arc::new(FixedAnswer),
    )]);
    let answer = |name: &str, auth_identity: Option<&str>| {
        let ctx = RequestCtx {
            transport: RtTransport::DoT,
            auth_identity,
            ..ctx()
        };
        match &s.handle(&q(name), &ctx).unwrap().answers[0].rdata {
            ApRData::A(ip) => *ip,
            other => panic!("A 레코드를 예상했지만 실제 값은 {other:?}입니다"),
        }
    };
    assert_eq!(
        answer("route.test", Some("mtls:04ab")),
        Ipv4Addr::new(1, 2, 3, 4),
        "대문자로 적은 ID 도 인증서 신원과 맞아야 합니다"
    );
    assert_eq!(
        answer("default.test", None),
        Ipv4Addr::new(7, 7, 7, 7),
        "대조군이 무효입니다: 신원이 없는 클라이언트는 기본 업스트림으로 가야 합니다"
    );
}

#[test]
fn the_first_client_upstream_route_a_client_matches_takes_it() {
    struct Gives(Ipv4Addr);
    impl Resolver for Gives {
        fn resolve(&self, request: &Message) -> Option<Message> {
            let mut response = base_response(request);
            let name = request.questions.first()?.name.clone();
            response
                .answers
                .push(ApRecord::new(name, 300, ApRData::A(self.0)));
            Some(response)
        }
    }
    let route = |nets: &[&str], ids: &[&str], last: u8| {
        ClientUpstream::new(
            nets.iter().map(|net| net.parse().unwrap()).collect(),
            ids.iter().map(|id| id.to_string()).collect(),
            vec![format!("route-{last}")],
            Arc::new(Gives(Ipv4Addr::new(192, 0, 2, last))),
        )
    };
    let s = server("").with_client_upstreams(vec![
        route(&[], &["MTLS:04AB"], 1),
        route(&["127.0.0.0/8"], &[], 2),
        route(&["127.0.0.1/32"], &[], 3),
    ]);
    let answer = |name: &str, auth_identity: Option<&str>| {
        let ctx = RequestCtx {
            transport: RtTransport::DoT,
            auth_identity,
            ..ctx()
        };
        match &s.handle(&q(name), &ctx).unwrap().answers[0].rdata {
            ApRData::A(ip) => *ip,
            other => panic!("A 레코드를 예상했지만 실제 값은 {other:?}입니다"),
        }
    };
    assert_eq!(
        answer("one.test", Some("mtls:04ab")),
        Ipv4Addr::new(192, 0, 2, 1),
        "ID 로 맞는 앞 경로가 주소로 맞는 뒤 경로보다 이겨야 합니다"
    );
    assert_eq!(
        answer("two.test", None),
        Ipv4Addr::new(192, 0, 2, 2),
        "접두사가 더 긴 경로가 뒤에 있어도 앞 경로가 이겨야 합니다"
    );
}

#[test]
/// A client's policy comes from the first profile it matches, so a later profile's upstreams must
/// not reach it when that profile has none.
fn a_profile_without_upstreams_keeps_its_clients_on_the_servers_upstreams() {
    let s = server("").with_client_upstreams(vec![
        ClientUpstream::server_upstreams(vec!["127.0.0.1/32".parse().unwrap()], vec![]),
        ClientUpstream::new(
            vec!["127.0.0.0/8".parse().unwrap()],
            vec![],
            vec!["route".to_string()],
            Arc::new(FixedAnswer),
        ),
    ]);
    let answer = |name: &str, src: &str| {
        let ctx = RequestCtx {
            src: src.parse().unwrap(),
            ..ctx()
        };
        match &s.handle(&q(name), &ctx).unwrap().answers[0].rdata {
            ApRData::A(ip) => *ip,
            other => panic!("A 레코드를 예상했지만 실제 값은 {other:?}입니다"),
        }
    };
    assert_eq!(
        answer("profiled.test", "127.0.0.1:5555"),
        Ipv4Addr::new(7, 7, 7, 7),
        "업스트림이 없는 첫 프로필의 클라이언트는 서버의 업스트림으로 가야 합니다"
    );
    assert_eq!(
        answer("routed.test", "127.0.0.2:5555"),
        Ipv4Addr::new(1, 2, 3, 4),
        "대조군이 무효입니다: 뒤 프로필에만 맞는 클라이언트는 그 프로필의 업스트림으로 가야 합니다"
    );
}

#[test]
fn allowed_forwards_to_upstream() {
    let s = server("||blocked.test^\n");
    let resp = s.handle(&q("allowed.test"), &ctx()).unwrap();
    assert_eq!(resp.header.rcode, ResponseCode::NoError.0);
    assert_eq!(resp.answers.len(), 1);
    match &resp.answers[0].rdata {
        ApRData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(7, 7, 7, 7)),
        _ => panic!("A 기대"),
    }
}

fn dns64_upstream() -> SocketAddr {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            if let Ok(req) = Message::parse(&buf[..n]) {
                let mut m = base_response(&req);
                m.header.rcode = ResponseCode::NoError.0;
                if let Some(q) = req.questions.first() {
                    if q.qtype == RecordType::A {
                        m.answers.push(ApRecord::new(
                            q.name.clone(),
                            60,
                            ApRData::A(Ipv4Addr::new(7, 7, 7, 7)),
                        ));
                    } else {
                        m.authorities.push(ApRecord::new(
                            q.name.clone(),
                            60,
                            ApRData::soa(onetdns_proto::Soa {
                                mname: ApName::from_str("ns.v4only.test").unwrap(),
                                rname: ApName::from_str("hostmaster.v4only.test").unwrap(),
                                serial: 1,
                                refresh: 3600,
                                retry: 600,
                                expire: 86400,
                                minimum: 60,
                            }),
                        ));
                    }
                }
                let _ = sock.send_to(&m.try_encode().unwrap(), from);
            }
        }
    });
    addr
}

#[test]
fn dns64_synthesizes_aaaa() {
    let engine = onetdns_filter::build_from_str("", "", BlockResponse::NxDomain);
    let s = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(engine)),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(NativeBackend::forward(Forwarder::new(
            vec![dns64_upstream()],
            Duration::from_secs(2),
        ))),
        60,
    );

    let mut prefix = [0u8; 16];
    prefix[0] = 0x00;
    prefix[1] = 0x64;
    prefix[2] = 0xff;
    prefix[3] = 0x9b;
    update_features(&s, |features| features.dns64_prefix = Some(prefix));
    let mut query = q("v4only.test");
    query.questions[0].qtype = RecordType::AAAA;
    let resp = s.handle(&query, &ctx()).unwrap();

    assert_eq!(resp.answers.len(), 1);
    match &resp.answers[0].rdata {
        ApRData::Aaaa(ip) => {
            let o = ip.octets();
            assert_eq!(&o[0..4], &[0x00, 0x64, 0xff, 0x9b]);
            assert_eq!(&o[12..16], &[7, 7, 7, 7]);
        }
        _ => panic!("합성 AAAA 기대"),
    }
}

/// Answers A for 60 seconds and AAAA for 300.
fn dual_stack_upstream() -> SocketAddr {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            if let Ok(req) = Message::parse(&buf[..n]) {
                let mut m = base_response(&req);
                if let Some(q) = req.questions.first() {
                    let (ttl, rdata) = if q.qtype == RecordType::A {
                        (60, ApRData::A(Ipv4Addr::new(7, 7, 7, 7)))
                    } else {
                        (300, ApRData::Aaaa("2001:db8::7".parse().unwrap()))
                    };
                    m.answers.push(ApRecord::new(q.name.clone(), ttl, rdata));
                }
                let _ = sock.send_to(&m.try_encode().unwrap(), from);
            }
        }
    });
    addr
}

#[test]
/// RFC 2181 gives an RRset one TTL, and the synthesized records join the ones the upstream sent.
fn dns64_synthall_gives_the_aaaa_records_one_ttl() {
    let engine = onetdns_filter::build_from_str("", "", BlockResponse::NxDomain);
    let s = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(engine)),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(NativeBackend::forward(Forwarder::new(
            vec![dual_stack_upstream()],
            Duration::from_secs(2),
        ))),
        60,
    );
    let mut prefix = [0u8; 16];
    prefix[1..4].copy_from_slice(&[0x64, 0xff, 0x9b]);
    update_features(&s, |features| {
        features.dns64_prefix = Some(prefix);
        features.dns64_synthall = true;
    });
    let mut query = q("dual.test");
    query.questions[0].qtype = RecordType::AAAA;
    let resp = s.handle(&query, &ctx()).unwrap();
    let ttls: Vec<u32> = resp.answers.iter().map(|record| record.ttl).collect();
    assert_eq!(ttls, [60, 60], "{:?}", resp.answers);
}

fn dns64_servfail_aaaa_upstream() -> SocketAddr {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            if let Ok(req) = Message::parse(&buf[..n]) {
                let mut m = base_response(&req);
                if let Some(q) = req.questions.first() {
                    if q.qtype == RecordType::A {
                        m.header.rcode = ResponseCode::NoError.0;
                        m.answers.push(ApRecord::new(
                            q.name.clone(),
                            60,
                            ApRData::A(Ipv4Addr::new(7, 7, 7, 7)),
                        ));
                    } else {
                        m.header.rcode = ResponseCode::ServFail.0;
                    }
                }
                let _ = sock.send_to(&m.try_encode().unwrap(), from);
            }
        }
    });
    addr
}

#[test]
fn dns64_does_not_mask_servfail() {
    let engine = onetdns_filter::build_from_str("", "", BlockResponse::NxDomain);
    let s = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(engine)),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(NativeBackend::forward(Forwarder::new(
            vec![dns64_servfail_aaaa_upstream()],
            Duration::from_secs(2),
        ))),
        60,
    );

    let mut prefix = [0u8; 16];
    prefix[0] = 0x00;
    prefix[1] = 0x64;
    prefix[2] = 0xff;
    prefix[3] = 0x9b;
    update_features(&s, |features| features.dns64_prefix = Some(prefix));
    let mut query = q("v4only.test");
    query.questions[0].qtype = RecordType::AAAA;
    let resp = s.handle(&query, &ctx()).unwrap();

    assert_eq!(
        resp.header.rcode,
        ResponseCode::ServFail.0,
        "상류 SERVFAIL 은 보존돼야 한다"
    );
    assert!(
        resp.answers.is_empty(),
        "SERVFAIL 에 AAAA 를 합성하면 안 된다"
    );
}
