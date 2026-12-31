use super::*;
use crate::cache::testing::{address, addresses, keep, rrsig, OLD};
use crate::resolver::testing::over;
use onetdns_core::test_sockets::udp_server;
use onetdns_core::FilterVerdict;
use onetdns_recurse::Recursor;

fn server_local_only(domain_needed: bool, bogus_priv: bool, empty_zones: bool) -> NativeServer {
    let names = Arc::new(crate::resolver::layers::LocalOnlyNames::new(
        domain_needed,
        bogus_priv,
        empty_zones,
    ));
    let ttl = Arc::new(std::sync::atomic::AtomicU32::new(60));
    let layer = crate::resolver::layers::LocalOnlyLayer::new(names, ttl);
    server_over("", over(forwarding_to(mock_upstream()), layer))
}

fn mock_private_upstream() -> SocketAddr {
    crate::testing::upstream_answering(Ipv4Addr::new(10, 0, 0, 7))
}

#[test]
fn rebind_filter_never_leaves_empty_success() {
    let srv = server_with_upstream(mock_private_upstream()).with_features(NativeFeatures {
        rebind_protection: true,
        ..NativeFeatures::default()
    });
    let mut request = q("private.example.");
    request
        .additionals
        .push(onetdns_proto::Edns::default().try_to_record().unwrap());
    let response = srv.handle(&request, &ctx()).expect("응답");
    assert_eq!(response.header.rcode, ResponseCode::NXDomain.0);
    assert!(response.answers.is_empty());
    assert_eq!(negative_soa_ttl(&response), 60);
    let ede = response
        .opt()
        .and_then(onetdns_proto::Edns::from_record)
        .and_then(|edns| edns.ede());
    assert!(ede.is_some(), "필터 이유를 EDE로 전달");
}

#[test]
fn ede_on_filter_block() {
    let srv = server("||blocked.test^\n");

    let mut req = q("blocked.test.");
    req.additionals
        .push(onetdns_proto::Edns::default().try_to_record().unwrap());
    let resp = srv.handle(&req, &ctx()).unwrap();
    assert_eq!(resp.header.rcode, ResponseCode::NXDomain.0);
    let opt = resp.opt().expect("EDNS 클라엔 OPT 에코");
    let (code, text) = onetdns_proto::Edns::from_record(opt)
        .unwrap()
        .ede()
        .expect("EDE");
    assert_eq!(code, onetdns_proto::ede_code::BLOCKED);
    assert_eq!(text, "blocked by filter");

    let resp2 = srv.handle(&q("blocked.test."), &ctx()).unwrap();
    assert_eq!(resp2.header.rcode, ResponseCode::NXDomain.0);
    assert!(resp2.opt().is_none(), "비EDNS 클라엔 OPT 강제 안 함");
}

#[test]
fn rpz_ip_blocks_resolved_answer_unless_a_higher_trigger_matched() {
    let mut parts = onetdns_filter::EngineParts::default();
    onetdns_filter::parse_rpz_text(
        "32.7.7.7.7.rpz-ip CNAME .\n\
         ok.example CNAME rpz-passthru.\n\
         32.9.2.0.192.rpz-client-ip CNAME rpz-passthru.\n",
        &mut parts,
    );
    let engine = onetdns_filter::BlockEngine::new(parts, BlockResponse::NxDomain);
    let srv = NativeServer::over(
        shared_filter(SnapshotCell::from_pointee(engine)),
        Base::from(Forwarder::new(
            vec![mock_upstream()],
            Duration::from_secs(2),
        )),
        60,
    );
    let resp = srv.handle(&q("anything.example."), &ctx()).unwrap();
    assert_eq!(
        resp.header.rcode,
        ResponseCode::NXDomain.0,
        "응답 IP가 rpz-ip 트리거에 걸려 NXDOMAIN"
    );
    let passed = srv.handle(&q("ok.example."), &ctx()).unwrap();
    assert_eq!(
        passed.header.rcode,
        ResponseCode::NoError.0,
        "rpz-passthru 로 푼 이름의 답은 답 주소 규칙에 막히지 않아야 합니다"
    );
    let exempt = RequestCtx {
        src: "192.0.2.9:5555".parse().unwrap(),
        ..ctx()
    };
    let passed = srv.handle(&q("anything.example."), &exempt).unwrap();
    assert_eq!(
        passed.header.rcode,
        ResponseCode::NoError.0,
        "주소 트리거가 맞은 클라이언트의 답은 답 주소 규칙에 막히지 않아야 합니다"
    );

    let resp2 = server("").handle(&q("anything.example."), &ctx()).unwrap();
    assert_eq!(resp2.header.rcode, ResponseCode::NoError.0);
    assert!(resp2
        .answers
        .iter()
        .any(|r| r.rdata == ApRData::A(Ipv4Addr::new(7, 7, 7, 7))));
}

fn ruled_name_server(asked: Arc<AtomicUsize>) -> SocketAddr {
    udp_server(([127, 0, 0, 1], 0), move |request| {
        asked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut answer = parity_answer(request)?;
        let name = &request.questions[0].name;
        let under = |zone| name.ends_with_ignore_case(&ApName::from_str(zone).unwrap());
        if under("passthru") || under("garden") {
            answer.answers[0].rdata = ApRData::A(Ipv4Addr::new(192, 0, 2, 81));
        }
        Some(answer)
    })
}

fn ns_ruled_server(action: &str) -> (NativeServer, Arc<AtomicUsize>) {
    let mut parts = onetdns_filter::EngineParts::default();
    onetdns_filter::parse_rpz_text(
        &format!(
            "32.1.0.0.127.rpz-nsip CNAME {action}\n\
             32.9.2.0.192.rpz-client-ip CNAME rpz-passthru.\n\
             32.81.2.0.192.rpz-ip CNAME rpz-passthru.\n"
        ),
        &mut parts,
    );
    let engine =
        onetdns_filter::BlockEngine::new(parts, BlockResponse::NxDomain).with_clients(vec![
            onetdns_filter::ClientPolicy::with_options(
                vec!["192.0.2.10/32".parse().unwrap()],
                vec![],
                vec![],
                &[],
                &[],
                true,
                None,
            ),
        ]);
    let filter = shared_filter(SnapshotCell::from_pointee(engine));
    let asked = Arc::new(AtomicUsize::new(0));
    let root = ruled_name_server(asked.clone());
    let recursor = Recursor::new(vec![root], Duration::from_secs(2))
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    let layer = over(
        Base::Recurse(recursion(recursor, Some(filter.clone()))),
        crate::cache::CacheLayer::new(64, 1, 0, 86_400, 0, 86_400),
    );
    let acl = IpAcl::allow_all();
    let server = NativeServer::over(filter, layer, 60)
        .behind(acl)
        .with_features(recursive());
    (server, asked)
}

fn ctx_from(ip: &str) -> RequestCtx<'static> {
    RequestCtx {
        src: SocketAddr::new(ip.parse().unwrap(), 5555),
        ..ctx()
    }
}

#[test]
fn a_nameserver_rule_applies_per_client_whoever_filled_the_cache() {
    let (server, asked) = ns_ruled_server(".");
    let exempt = ctx_from("192.0.2.9");
    let unfiltered = ctx_from("192.0.2.10");
    let other = ctx();
    for (name, clients) in [
        (
            "exempt-first",
            [(&exempt, true), (&other, false), (&unfiltered, true)],
        ),
        (
            "other-first",
            [(&other, false), (&exempt, true), (&unfiltered, true)],
        ),
        (
            "passthru",
            [(&other, true), (&exempt, true), (&unfiltered, true)],
        ),
    ] {
        for (client, answered) in clients {
            let response = server.handle(&q(name), client).unwrap();
            if answered {
                assert!(
                    response.header.rcode == ResponseCode::NoError.0 && response.answers.len() == 1,
                    "{name}: {} 는 규칙에서 빠져 답을 받아야 합니다: {response:?}",
                    client.src
                );
            } else {
                assert_eq!(
                    response.header.rcode,
                    ResponseCode::NXDomain.0,
                    "{name}: {} 에게는 NS 규칙이 적용돼야 합니다",
                    client.src
                );
            }
        }
    }
    assert_eq!(
        asked.load(std::sync::atomic::Ordering::Relaxed),
        3,
        "이름마다 한 번만 해석해야 합니다"
    );
}

#[test]
fn an_answer_under_a_nameserver_rule_lives_no_longer_than_what_the_rule_makes_of_it() {
    let authority = spawn_parity_authority();
    for (action, ttl) in [(".", 7), ("garden.example.", 5), ("rpz-passthru.", 60)] {
        let mut parts = onetdns_filter::EngineParts::default();
        let zone = format!("32.1.0.0.127.rpz-nsip CNAME {action}");
        onetdns_filter::parse_rpz_text(&zone, &mut parts);
        let engine = onetdns_filter::BlockEngine::new(parts, BlockResponse::NxDomain);
        let backend = Base::Recurse(Arc::new(Recursion {
            recursor: Recursor::new(vec![authority], Duration::from_secs(2))
                .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
            ns_rpz: Some(shared_filter(SnapshotCell::from_pointee(engine))),
            block_ttl: Arc::new(AtomicU32::new(7)),
            local_ttl: Arc::new(AtomicU32::new(5)),
        }));
        let outcome = Chain::from(backend).resolve_outcome(&q("ok."));
        let Ok((answer, rule)) = outcome.into_answer() else {
            panic!("{action}: 답을 받지 못했습니다");
        };
        assert_eq!(answer.answers[0].ttl, ttl, "{action}");
        assert_eq!(rule.is_some(), action != "rpz-passthru.", "{action}");
    }
}

#[test]
fn a_nameserver_rewrite_chases_the_garden_like_the_other_rpz_rewrites() {
    let (server, _) = ns_ruled_server("*.garden.");
    let (recorder, stats) = querylog_recorder();
    let server = server.with_recorder(Some(recorder));
    let garden = ApName::from_str("www.bad.test.garden").unwrap();

    let response = server.handle(&q("www.bad.test"), &ctx()).unwrap();
    assert!(
        matches!(&response.answers[..], [cname, a]
            if matches!(&cname.rdata, ApRData::Cname(to) if to.eq_ignore_case(&garden))
                && a.name.eq_ignore_case(&garden)),
        "질의 이름을 앞에 붙인 가든 CNAME과 가든을 해석한 답이 와야 합니다: {:?}",
        response.answers
    );
    let event = wait_for_event(&stats, "www.bad.test.");
    assert_eq!((event.action, event.rule.as_str()), ("rewritten", "rpz-ns"));
}

#[test]
fn a_nameserver_block_keeps_the_answer_for_the_clients_it_does_not_apply_to() {
    let (server, _) = ns_ruled_server("rpz-drop.");
    let (recorder, stats) = querylog_recorder();
    let server = server.with_recorder(Some(recorder));

    let blocked = server.handle(&q("dropped"), &ctx()).unwrap();
    assert_eq!(blocked.header.rcode, ResponseCode::NXDomain.0);
    let event = wait_for_event(&stats, "dropped.");
    assert_eq!((event.action, event.rule.as_str()), ("blocked", "rpz-ns"));
    assert_eq!(
        server
            .handle(&q("dropped"), &ctx_from("192.0.2.9"))
            .unwrap()
            .answers
            .len(),
        1,
        "규칙에서 빠진 클라이언트는 같은 캐시 항목에서 답을 받아야 합니다"
    );
}

#[test]
fn dns64_keeps_the_nameserver_rule_of_the_a_answer() {
    let (server, _) = ns_ruled_server(".");
    let mut prefix = [0u8; 16];
    prefix[..4].copy_from_slice(&[0x00, 0x64, 0xff, 0x9b]);
    update_features(&server, |features| features.dns64_prefix = Some(prefix));
    let mut query = q("v4only");
    query.questions[0].qtype = RecordType::AAAA;

    assert_eq!(
        server.handle(&query, &ctx()).unwrap().header.rcode,
        ResponseCode::NXDomain.0,
        "규칙이 적용되는 클라이언트는 합성한 AAAA를 받으면 안 됩니다"
    );
    let exempt = server.handle(&query, &ctx_from("192.0.2.9")).unwrap();
    assert!(
        matches!(&exempt.answers[..], [aaaa]
            if matches!(&aaaa.rdata, ApRData::Aaaa(ip) if ip.octets()[12..] == [192, 0, 2, 1])),
        "규칙에서 빠진 클라이언트는 합성한 AAAA를 받아야 합니다: {:?}",
        exempt.answers
    );
}

#[test]
fn an_rpz_wildcard_target_puts_the_query_name_before_the_garden() {
    let mut parts = onetdns_filter::EngineParts::default();
    onetdns_filter::parse_rpz_text("*.bad.test CNAME *.garden.example.\n", &mut parts);
    let engine = onetdns_filter::BlockEngine::new(parts, BlockResponse::NxDomain);
    let s = NativeServer::over(
        shared_filter(SnapshotCell::from_pointee(engine)),
        Base::from(Forwarder::new(
            vec![mock_upstream()],
            Duration::from_secs(2),
        )),
        60,
    );
    let garden = ApName::from_str("www.bad.test.garden.example").unwrap();
    let response = s.handle(&q("www.bad.test"), &ctx()).unwrap();
    assert_eq!(response.header.rcode, ResponseCode::NoError.0);
    assert!(
        matches!(&response.answers[0].rdata, ApRData::Cname(to) if to.eq_ignore_case(&garden)),
        "{:?}",
        response.answers
    );
    assert!(
        response.answers[1].name.eq_ignore_case(&garden),
        "가든 이름을 해석한 답이 CNAME 뒤에 와야 합니다"
    );

    // 243 octets asked, 258 with the garden appended.
    let long = format!(
        "{}.{}.bad.test",
        vec!["x".repeat(63); 3].join("."),
        "y".repeat(40)
    );
    let response = s.handle(&q(&long), &ctx()).unwrap();
    assert_eq!(response.header.rcode, ResponseCode::YXDomain.0);
    assert!(response.answers.is_empty());
}

#[test]
fn rpz_ip_check_reads_every_answer_address() {
    let mut parts = onetdns_filter::EngineParts::default();
    for (net, response) in [
        ("192.0.2.0/24", BlockResponse::NxDomain),
        ("198.51.100.7/32", BlockResponse::Refused),
    ] {
        parts.rpz_ip.push(onetdns_filter::RpzIpRule::new(
            net.parse().unwrap(),
            FilterVerdict::Block(response),
            0,
        ));
    }
    let engine = onetdns_filter::BlockEngine::new(parts, BlockResponse::NxDomain);
    let name = ApName::from_str("www.example.").unwrap();
    let answers = ["192.0.2.1", "198.51.100.7"]
        .map(|ip| ApRecord::new(name.clone(), 60, ApRData::A(ip.parse().unwrap())));
    let client = ClientInfo {
        source_ip: "127.0.0.1".parse().unwrap(),
        client_id: None,
        transport: onetdns_core::Transport::Do53Udp,
        authenticated: false,
    };

    assert!(
        matches!(
            NativeServer::rpz_ip_check(&engine.client(client), &name, &answers),
            Some(FilterVerdict::Block(BlockResponse::Refused))
        ),
        "뒤의 답 주소에 맞은 /32 규칙이 앞 주소의 /24 규칙보다 앞서야 합니다"
    );
}

#[test]
fn a_client_policy_blocks_only_for_the_clients_it_lists() {
    let engine =
        onetdns_filter::build_from_str("", "", BlockResponse::NxDomain).with_clients(vec![
            onetdns_filter::ClientPolicy::new(
                vec!["10.0.0.0/8".parse().unwrap()],
                &["ads.test".to_string()],
                &[],
                false,
            ),
        ]);
    let s = NativeServer::over(
        shared_filter(SnapshotCell::from_pointee(engine)),
        Arc::new(FixedAnswer),
        60,
    );
    let listed = RequestCtx {
        src: "10.0.0.1:5555".parse().unwrap(),
        ..ctx()
    };
    let blocked = s.handle(&q("x.ads.test"), &listed).unwrap();
    assert_eq!(blocked.header.rcode, ResponseCode::NXDomain.0);
    let answered = s.handle(&q("x.ads.test"), &ctx()).unwrap();
    assert_eq!(
        answered.header.rcode,
        ResponseCode::NoError.0,
        "정책에 없는 클라이언트는 답을 받아야 합니다"
    );
}

#[test]
fn blocked_returns_nxdomain() {
    let s = server("||blocked.test^\n");
    let resp = s.handle(&q("blocked.test"), &ctx()).unwrap();
    assert_eq!(resp.header.rcode, ResponseCode::NXDomain.0);
    assert!(resp.answers.is_empty());
}

#[test]
fn filter_block_records_the_subscription_list() {
    let dir = onetdns_core::test_scratch::ScratchDir::new();
    let list = dir.join("ads.list");
    std::fs::write(&list, "||listed.test^\n").unwrap();
    let sources = onetdns_filter::FilterSources {
        subscriptions: &[onetdns_filter::Subscription {
            name: "https://lists.example/ads.txt",
            path: &list,
            is_rpz: false,
        }],
        block_rules: &["||typed.test^"],
        ..Default::default()
    };
    let parts = onetdns_filter::load_parts(&sources, usize::MAX, None, &|| false);
    let parts = parts.expect("구독 규칙");
    let (recorder, stats) = querylog_recorder();
    let upstream = udp_server(([127, 0, 0, 1], 0), |request| {
        let listed = ApName::from_str("listed.test").unwrap();
        crate::testing::answer_for(request, ApRData::Cname(listed))
    });
    let server = NativeServer::over(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::new(parts, BlockResponse::NxDomain),
        )),
        forwarding_to(upstream),
        60,
    )
    .with_recorder(Some(recorder));

    for (name, rule, list) in [
        (
            "listed.test",
            "listed.test",
            "https://lists.example/ads.txt",
        ),
        ("alias.test", "listed.test", "https://lists.example/ads.txt"),
        ("typed.test", "typed.test", ""),
    ] {
        let response = server.handle(&q(name), &ctx()).unwrap();
        assert_eq!(response.header.rcode, ResponseCode::NXDomain.0, "{name}");
        let event = wait_for_event(&stats, &format!("{name}."));
        assert_eq!(event.action, "blocked", "{name}");
        assert_eq!(event.rule, rule, "{name}");
        assert_eq!(event.list, list, "{name}");
    }
}

#[test]
fn rewrite_uses_local_ttl_instead_of_block_ttl() {
    let mut parts = onetdns_filter::EngineParts::default();
    parts.block = onetdns_filter::DomainSet::of_domains(["blocked.test"]);
    parts.rewrites.add_exact(
        "rewrite.test",
        RewriteTarget::ip(Ipv4Addr::new(192, 0, 2, 17).into()),
    );
    let engine = onetdns_filter::BlockEngine::new(parts, BlockResponse::NxDomain);
    let block_ttl = Arc::new(AtomicU32::new(60));
    let local_ttl = Arc::new(AtomicU32::new(17));
    let s = NativeServer::over(
        shared_filter(SnapshotCell::from_pointee(engine)),
        Base::from(Forwarder::new(
            vec![mock_upstream()],
            Duration::from_secs(2),
        )),
        60,
    )
    .with_ttl_sources(block_ttl.clone(), local_ttl.clone());

    let response = s.handle(&q("rewrite.test"), &ctx()).unwrap();
    assert_eq!(response.answers[0].ttl, 17);
    local_ttl.store(23, Ordering::Release);
    let response = s.handle(&q("rewrite.test"), &ctx()).unwrap();
    assert_eq!(response.answers[0].ttl, 23, "로컬 TTL 핫 변경");

    let blocked = s.handle(&q("blocked.test"), &ctx()).unwrap();
    assert_eq!(blocked.authorities[0].ttl, 60, "차단 TTL은 독립 설정");
    block_ttl.store(29, Ordering::Release);
    let blocked = s.handle(&q("blocked.test"), &ctx()).unwrap();
    assert_eq!(blocked.authorities[0].ttl, 29, "차단 TTL 핫 변경");
}

#[test]
fn a_static_alias_answers_its_target_as_a_query_for_it_would() {
    let name = |text: &str| ApName::from_str(text).unwrap();
    let mut zone = onetdns_filter::StaticZone::new("corp.test");
    let www = RewriteTarget::Records(vec![
        ApRData::A(Ipv4Addr::new(192, 0, 2, 10)),
        ApRData::Aaaa("2001:db8::10".parse().unwrap()),
    ]);
    for (owner, target) in [
        ("www.corp.test", www),
        (
            "mail.corp.test",
            RewriteTarget::cname(name("www.corp.test")),
        ),
        (
            "gone.corp.test",
            RewriteTarget::cname(name("none.corp.test")),
        ),
        (
            "out.corp.test",
            RewriteTarget::cname(name("nodata.example")),
        ),
        (
            "loop.corp.test",
            RewriteTarget::cname(name("loop.corp.test")),
        ),
    ] {
        zone.insert(owner, target).unwrap();
    }
    let mut parts = onetdns_filter::EngineParts::default();
    parts
        .local_zones
        .insert("corp.test", onetdns_filter::LocalZoneAction::Static(zone))
        .unwrap();
    let engine = onetdns_filter::BlockEngine::new(parts, BlockResponse::NxDomain);
    let s = NativeServer::over(
        shared_filter(SnapshotCell::from_pointee(engine)),
        Arc::new(ShapedAnswer),
        60,
    )
    .with_features(NativeFeatures {
        allow_any: true,
        ..recursive()
    });
    let ask = |qname: &str, qtype| {
        let request = Message::query(0x1234, name(qname), qtype);
        s.handle(&request, &ctx()).unwrap()
    };
    let addresses = |response: &Message| {
        response
            .answers
            .iter()
            .filter_map(|record| match &record.rdata {
                ApRData::A(ip) => Some(ip.to_string()),
                ApRData::Aaaa(ip) => Some(ip.to_string()),
                _ => None,
            })
            .collect::<Vec<_>>()
    };

    let alias = ask("mail.corp.test", RecordType::A);
    assert_eq!(
        addresses(&alias),
        ["192.0.2.10"],
        "별칭이 영역의 주소를 쓰지 않았습니다"
    );
    assert_eq!(
        addresses(&ask("www.corp.test", RecordType::ANY)),
        ["192.0.2.10", "2001:db8::10"],
        "ANY 가 정적 주소를 모두 빼먹었습니다"
    );

    let gone = ask("gone.corp.test", RecordType::A);
    assert_eq!(gone.header.rcode, ResponseCode::NXDomain.0);
    assert_eq!(gone.answers.len(), 1, "별칭이 빠졌습니다");

    let nodata = ask("out.corp.test", RecordType::A);
    assert_eq!(
        nodata.header.rcode,
        ResponseCode::NoError.0,
        "NODATA 가 실패로 바뀌었습니다"
    );
    assert_eq!(nodata.answers.len(), 1);
    assert!(nodata
        .authorities
        .iter()
        .any(|r| r.rtype == RecordType::SOA));

    assert_eq!(
        ask("loop.corp.test", RecordType::A).header.rcode,
        ResponseCode::ServFail.0
    );
}

#[test]
fn an_alias_from_a_rule_with_conditions_answers_like_one_without() {
    let rules = "||plain.test^$dnsrewrite=target.test\n\
         ||typed.test^$dnsrewrite=target.test,dnstype=A\n\
         ||chain.test^$dnsrewrite=typed.test,client=127.0.0.0/8\n\
         ||target.test^$dnsrewrite=192.0.2.10,dnstype=A\n";
    let s = server(rules);
    let answers = |asked: &str| {
        let response = s.handle(&q(asked), &ctx()).unwrap();
        let answers = response.answers.into_iter();
        let answers = answers.map(|record| match record.rdata {
            ApRData::A(ip) => ip.to_string(),
            ApRData::Cname(name) => name.to_string(),
            other => format!("{other:?}"),
        });
        answers.collect::<Vec<_>>()
    };
    assert_eq!(answers("plain.test"), ["target.test.", "192.0.2.10"]);
    assert_eq!(answers("typed.test"), ["target.test.", "192.0.2.10"]);
    assert_eq!(
        answers("chain.test"),
        ["typed.test.", "target.test.", "192.0.2.10"]
    );
}

#[test]
fn safe_search_cname_uses_local_ttl() {
    let s = server("");
    s.local_ttl.store(41, Ordering::Release);
    s.safe_search.store(true, Ordering::Release);

    let response = s.handle(&q("google.com"), &ctx()).unwrap();
    let cname = response
        .answers
        .iter()
        .find(|record| record.rtype == RecordType::CNAME)
        .expect("safe-search CNAME");
    assert_eq!(cname.ttl, 41);
}

#[test]
fn an_answer_for_another_name_is_not_passed_off_as_validated() {
    let cache = fixed_answer_cache();
    let asked = q("strict.bing.com");
    let mut answer = address(&asked, 300, OLD);
    answer.header.authentic_data = true;
    let signature = rrsig("strict.bing.com", RecordType::A, 300, 3600);
    answer.answers.push(signature);
    keep(&cache, &asked, answer, Duration::ZERO);

    let rules = "||aliased.example^$dnsrewrite=strict.bing.com";
    let engine = onetdns_filter::build_from_str(rules, "", BlockResponse::NxDomain);
    let filter = shared_filter(SnapshotCell::from_pointee(engine));
    let server = NativeServer::over(filter, cache, 60);
    server.safe_search.store(true, Ordering::Release);
    for (name, validated) in [
        ("strict.bing.com", true),
        ("www.bing.com", false),
        ("aliased.example", false),
    ] {
        let response = server.handle(&q(name), &ctx()).unwrap();
        assert_eq!(addresses(&response), [OLD], "{name}");
        assert_eq!(response.header.authentic_data, validated, "{name}");
    }
}

#[test]
fn query_policy_block_uses_blocked_response_ttl() {
    let rules = onetdns_policy::RuleEngine::new(vec![onetdns_policy::Rule {
        suffixes: vec![ApName::from_str("policy-block.test").unwrap()],
        ..onetdns_policy::Rule::new(onetdns_policy::Action::Block)
    }])
    .unwrap();
    let s = server("").with_policy(Arc::new(GatedSwap::from_pointee(
        onetdns_policy::PolicyEngine::new(rules, vec![]),
    )));
    s.block_ttl.store(71, Ordering::Release);

    let response = s.handle(&q("policy-block.test"), &ctx()).unwrap();
    assert_eq!(response.header.rcode, ResponseCode::NXDomain.0);
    assert_eq!(negative_soa_ttl(&response), 71);
}

#[test]
fn a_name_that_is_not_text_is_still_judged_by_policy() {
    let rules = onetdns_policy::RuleEngine::new(vec![onetdns_policy::Rule {
        suffixes: vec![ApName::from_str("policy-block.test").unwrap()],
        ..onetdns_policy::Rule::new(onetdns_policy::Action::Block)
    }])
    .unwrap();
    let s = server("").with_policy(Arc::new(GatedSwap::from_pointee(
        onetdns_policy::PolicyEngine::new(rules, vec![]),
    )));
    let response = s.handle(&q("\\255.policy-block.test"), &ctx()).unwrap();
    assert_eq!(response.header.rcode, ResponseCode::NXDomain.0);
}

#[test]
fn query_policy_block_answers_with_the_configured_block_response() {
    let rules = onetdns_policy::RuleEngine::new(vec![onetdns_policy::Rule {
        suffixes: vec![ApName::from_str("policy-block.test").unwrap()],
        ..onetdns_policy::Rule::new(onetdns_policy::Action::Block)
    }])
    .unwrap();
    let s = server("").with_policy(Arc::new(GatedSwap::from_pointee(
        onetdns_policy::PolicyEngine::new(rules, vec![]),
    )));
    s.filter.store(Arc::new(onetdns_filter::build_from_str(
        "",
        "",
        BlockResponse::ZeroIp,
    )));
    let response = s.handle(&q("policy-block.test"), &ctx()).unwrap();
    assert_eq!(response.header.rcode, ResponseCode::NoError.0);
    assert!(
        matches!(response.answers[..], [ref only] if only.rdata == ApRData::A(Ipv4Addr::UNSPECIFIED)),
        "zero_ip 이면 정책 차단도 0.0.0.0 으로 답해야 합니다: {:?}",
        response.answers
    );

    s.filter.store(Arc::new(onetdns_filter::build_from_str(
        "",
        "",
        BlockResponse::Refused,
    )));
    let response = s.handle(&q("policy-block.test"), &ctx()).unwrap();
    assert_eq!(response.header.rcode, ResponseCode::Refused.0);
}

#[test]
fn view_local_overrides_for_matching_client() {
    let s = server("").with_views(Views::new(vec![NativeView {
        nets: vec!["127.0.0.1/32".parse().unwrap()],
        ids: Default::default(),
        local_a: vec![(
            ApName::from_str("printer.lan").unwrap().canonical_key(),
            Ipv4Addr::new(192, 168, 1, 5),
        )],
        local_aaaa: vec![],
    }]));
    s.local_ttl.store(27, Ordering::Release);

    let resp = s.handle(&q("printer.lan"), &ctx()).unwrap();
    assert_eq!(resp.header.rcode, ResponseCode::NoError.0);
    assert_eq!(resp.answers[0].ttl, 27);
    match &resp.answers[0].rdata {
        ApRData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(192, 168, 1, 5)),
        other => panic!("A 레코드를 예상했지만 실제 값은 {other:?}입니다"),
    }
    s.local_ttl.store(33, Ordering::Release);
    assert_eq!(
        s.handle(&q("printer.lan"), &ctx()).unwrap().answers[0].ttl,
        33,
        "뷰도 로컬 TTL 핫 변경을 공유"
    );

    let resp = s.handle(&q("other.example"), &ctx()).unwrap();
    match &resp.answers[0].rdata {
        ApRData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(7, 7, 7, 7)),
        other => panic!("A 레코드를 예상했지만 실제 값은 {other:?}입니다"),
    }
}

#[test]
fn a_view_answers_only_address_queries() {
    let s = server("").with_views(Views::new(vec![NativeView {
        nets: vec!["127.0.0.1/32".parse().unwrap()],
        local_aaaa: vec![(
            ApName::from_str("nas.lan").unwrap().canonical_key(),
            "fd00::5".parse().unwrap(),
        )],
        ..NativeView::default()
    }]));
    let ask = |qtype| {
        s.handle(
            &Message::query(1, ApName::from_str("nas.lan").unwrap(), qtype),
            &ctx(),
        )
        .unwrap()
    };
    assert!(matches!(
        ask(RecordType::AAAA).answers[0].rdata,
        ApRData::Aaaa(ip) if ip == "fd00::5".parse::<Ipv6Addr>().unwrap()
    ));
    assert!(
        !ask(RecordType::MX)
            .answers
            .iter()
            .any(|record| matches!(record.rdata, ApRData::Aaaa(_))),
        "뷰는 주소가 아닌 질의에 주소로 답하지 않아야 합니다"
    );
}

#[test]
fn view_local_key_preserves_raw_name_octets() {
    let configured = ApName::from_str("�").unwrap();
    let s = server("").with_views(Views::new(vec![NativeView {
        nets: vec!["127.0.0.1/32".parse().unwrap()],
        ids: Default::default(),
        local_a: vec![(configured.canonical_key(), Ipv4Addr::new(192, 168, 1, 5))],
        local_aaaa: vec![],
    }]));

    let configured_query = Message::query(1, configured, RecordType::A);
    let configured_response = s.handle(&configured_query, &ctx()).unwrap();
    assert!(matches!(
        configured_response.answers[0].rdata,
        ApRData::A(ip) if ip == Ipv4Addr::new(192, 168, 1, 5)
    ));

    let raw_query = Message::query(
        2,
        ApName::from_labels(vec![vec![0xff]]).unwrap(),
        RecordType::A,
    );
    let raw_response = s.handle(&raw_query, &ctx()).unwrap();
    assert!(matches!(
        raw_response.answers[0].rdata,
        ApRData::A(ip) if ip == Ipv4Addr::new(7, 7, 7, 7)
    ));
}

#[test]
fn a_view_matches_its_clients_by_id_however_the_ids_were_written() {
    let mut cfg = onetdns_config::Config::default();
    cfg.views.push(onetdns_config::ViewConfig {
        name: "kids".to_string(),
        clients: vec!["AA-BB-CC-DD-EE-0F".to_string()],
        local_a: vec![("printer.lan".to_string(), "192.168.1.5".parse().unwrap())],
        local_aaaa: vec![],
    });
    let neighbors = crate::os::mac::MacCache::fixed(std::collections::HashMap::from([(
        "127.0.0.1".parse().unwrap(),
        onetdns_core::mac::MacText::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f]),
    )]));
    neighbors.follow(&cfg).unwrap();
    let s = server("")
        .with_views(crate::native::config::build_views(&cfg).unwrap())
        .with_mac_cache(neighbors);
    let answer = |src: &str| {
        let ctx = RequestCtx {
            src: src.parse().unwrap(),
            ..ctx()
        };
        match &s.handle(&q("printer.lan"), &ctx).unwrap().answers[0].rdata {
            ApRData::A(ip) => *ip,
            other => panic!("A 레코드를 예상했지만 실제 값은 {other:?}입니다"),
        }
    };
    assert_eq!(
        answer("127.0.0.1:5555"),
        Ipv4Addr::new(192, 168, 1, 5),
        "하이픈으로 적은 MAC 도 이웃 표의 주소와 맞아야 합니다"
    );
    assert_eq!(
        answer("127.0.0.2:5555"),
        Ipv4Addr::new(7, 7, 7, 7),
        "대조군이 무효입니다: 이웃 표에 없는 클라이언트는 뷰 밖이어야 합니다"
    );
}

#[test]
fn cname_to_a_noresponse_name_answers_nothing() {
    let with_rules = |rules: &str| {
        NativeServer::over(
            shared_filter(SnapshotCell::from_pointee(onetdns_filter::build_from_str(
                rules,
                "",
                BlockResponse::NxDomain,
            ))),
            Arc::new(ShapedAnswer),
            60,
        )
    };
    let blocked = with_rules("||target.example^\n")
        .handle(&q("alias.example"), &ctx())
        .expect("대조군이 무효입니다: 별칭 뒤의 일반 차단은 차단 응답으로 답해야 합니다");
    assert_eq!(blocked.header.rcode, ResponseCode::NXDomain.0);

    let (recorder, stats) = querylog_recorder();
    let s = with_rules("||target.example^$dnsrewrite=NORESPONSE\n").with_recorder(Some(recorder));
    assert!(
        s.handle(&q("alias.example"), &ctx()).is_none(),
        "별칭 뒤에 숨은 무응답 이름에 답했습니다"
    );
    let event = wait_for_event(&stats, "alias.example.");
    assert_eq!(event.action, "blocked");
    assert_eq!(event.rcode, "DROPPED");
}

#[test]
fn block_aaaa_returns_nodata() {
    let s = server("");
    update_features(&s, |features| features.block_aaaa = true);
    let mut query = q("ipv6.test");
    query.questions[0].qtype = RecordType::AAAA;
    let resp = s.handle(&query, &ctx()).unwrap();
    assert_eq!(resp.header.rcode, ResponseCode::NoError.0);
    assert!(resp.answers.is_empty(), "AAAA 비활성 → NODATA");
    assert!(
        resp.authorities
            .iter()
            .any(|record| matches!(&record.rdata, ApRData::Soa(_))),
        "정책 NODATA에는 음성 캐시용 SOA가 필요"
    );
}

#[test]
fn response_hook_verdict_blocks_final_answer() {
    const HOOK_WAT: &str = r#"
        (module
          (memory (export "memory") 1)
          (global $next (mut i32) (i32.const 1024))
          (func (export "alloc") (param $len i32) (result i32)
            (local $p i32)
            (local.set $p (global.get $next))
            (global.set $next (i32.add (global.get $next) (local.get $len)))
            (local.get $p))
          (func (export "evaluate") (param i32 i32) (result i32) (i32.const 0))
          (func (export "on_response") (param $ptr i32) (param $len i32) (result i32)
            (local $addr0 i32)
            (if (result i32)
                (i32.eqz (i32.load8_u (i32.add (local.get $ptr) (i32.const 6))))
              (then (i32.const 0))
              (else
                (local.set $addr0
                  (i32.add (i32.add (local.get $ptr) (i32.const 10))
                           (i32.load16_u (i32.add (local.get $ptr) (i32.const 8)))))
                (if (result i32)
                    (i32.eq (i32.load8_u (i32.add (local.get $addr0) (i32.const 1)))
                            (i32.const 7))
                  (then (i32.const 2))
                  (else (i32.const 0)))))))
    "#;
    let wasm = wat::parse_str(HOOK_WAT).unwrap();
    let plugin = onetdns_policy::WasmPolicy::from_wasm(&wasm).unwrap();
    let engine =
        onetdns_policy::PolicyEngine::new(onetdns_policy::RuleEngine::default(), vec![plugin]);
    let s = server("");
    s.policy.store(Arc::new(engine));

    let mut req = q("hooked.example.");
    req.additionals
        .push(onetdns_proto::Edns::default().try_to_record().unwrap());
    let resp = s.handle(&req, &ctx()).expect("응답");
    assert_eq!(resp.header.rcode, ResponseCode::NXDomain.0, "verdict 차단");
    assert_eq!(negative_soa_ttl(&resp), 60);
    let ede = resp
        .opt()
        .and_then(onetdns_proto::Edns::from_record)
        .and_then(|e| e.ede())
        .map(|(code, _)| code);
    assert_eq!(ede, Some(onetdns_proto::ede_code::FILTERED));

    s.filter.store(Arc::new(onetdns_filter::build_from_str(
        "",
        "",
        BlockResponse::ZeroIp,
    )));
    let resp = s.handle(&q("hooked2.example."), &ctx()).expect("응답");
    assert!(
        matches!(resp.answers[..], [ref only] if only.rdata == ApRData::A(Ipv4Addr::UNSPECIFIED)),
        "zero_ip 이면 응답 정책 차단도 0.0.0.0 으로 답해야 합니다: {:?}",
        resp.answers
    );
}

#[test]
fn an_answer_that_lost_a_private_address_is_not_passed_off_as_validated() {
    let public = Ipv4Addr::new(9, 9, 9, 9);
    let cache = fixed_answer_cache();
    let mut answer = address(&q("mixed.example"), 300, public);
    let private = address(&q("mixed.example"), 300, Ipv4Addr::new(10, 0, 0, 7));
    answer.answers.extend(private.answers);
    answer.header.authentic_data = true;
    let signature = rrsig("mixed.example", RecordType::A, 300, 3600);
    answer.answers.push(signature);
    keep(&cache, &q("mixed.example"), answer, Duration::ZERO);

    let server = server_over("", cache);
    for (protected, validated) in [(false, true), (true, false)] {
        update_features(&server, |features| features.rebind_protection = protected);
        let response = server.handle(&q("mixed.example"), &ctx()).unwrap();
        assert_eq!(addresses(&response)[0], public);
        assert_eq!(addresses(&response).len(), 2 - usize::from(protected));
        assert_eq!(response.header.authentic_data, validated);
    }
}

#[test]
fn rebind_protection_strips_private() {
    let s = server("");
    update_features(&s, |features| features.rebind_protection = true);
    let resp = s.handle(&q("pub.test"), &ctx()).unwrap();
    assert_eq!(resp.answers.len(), 1, "공인 IP는 보존");
}

#[test]
fn configured_exceptions_let_an_internal_answer_through() {
    let answered = |config: &str, name: &str| {
        let cfg = onetdns_config::Config::from_toml_str(config).unwrap();
        let features = crate::native::config::build_native_features(&cfg, None).unwrap();
        let server = server_with_upstream(mock_private_upstream()).with_features(features);
        server.handle(&q(name), &ctx()).unwrap().answers.len() == 1
    };
    let rebind = "rebind_protection = true\nrebind_allow = ['*.Home.example']";
    let denied = "recurse_deny_answers = ['10.0.0.0/8']";
    let but_one = format!("{denied}\nrecurse_allow_answers = ['10.0.0.7/32']");
    for (config, name, passes) in [
        (rebind, "nas.home.example", true),
        (rebind, "home.example", true),
        (rebind, "nothome.example", false),
        (denied, "nas.home.example", false),
        (&but_one, "nas.home.example", true),
        ("bogus_nxdomain = ['10.0.0.7']", "nas.home.example", false),
    ] {
        assert_eq!(answered(config, name), passes, "{config} {name}");
    }
}

#[test]
fn response_address_blocks_use_blocked_response_ttl() {
    let bogus = server("");
    bogus.block_ttl.store(73, Ordering::Release);
    update_features(&bogus, |features| {
        features.bogus_nxdomain = onetdns_core::NetIndex::new(&["7.7.7.7/32".parse().unwrap()])
    });
    let response = bogus.handle(&q("bogus-address.test"), &ctx()).unwrap();
    assert_eq!(response.header.rcode, ResponseCode::NXDomain.0);
    assert_eq!(negative_soa_ttl(&response), 73);

    let denied = server("");
    denied.block_ttl.store(79, Ordering::Release);
    update_features(&denied, |features| {
        features.recurse_deny_answers =
            onetdns_core::NetIndex::new(&["7.7.7.7/32".parse().unwrap()])
    });
    let response = denied.handle(&q("denied-address.test"), &ctx()).unwrap();
    assert_eq!(response.header.rcode, ResponseCode::NXDomain.0);
    assert_eq!(negative_soa_ttl(&response), 79);
}

#[test]
fn domain_needed_and_bogus_priv_predicates() {
    assert!(is_single_label(&ApName::from_str("wpad").unwrap()));
    assert!(!is_single_label(&ApName::from_str("foo.bar").unwrap()));

    assert!(is_private_reverse(
        &ApName::from_str("1.0.168.192.in-addr.arpa").unwrap()
    ));
    assert!(is_private_reverse(
        &ApName::from_str("5.10.in-addr.arpa").unwrap()
    ));
    assert!(is_private_reverse(
        &ApName::from_str("20.172.in-addr.arpa").unwrap()
    ));
    assert!(!is_private_reverse(
        &ApName::from_str("8.8.8.8.in-addr.arpa").unwrap()
    ));
    assert!(!is_private_reverse(
        &ApName::from_str("40.172.in-addr.arpa").unwrap()
    ));
    assert!(is_private_reverse(
        &ApName::from_str("d.f.ip6.arpa").unwrap()
    ));
    assert!(!is_private_reverse(
        &ApName::from_str("1.0.0.2.ip6.arpa").unwrap()
    ));
}

#[test]
fn empty_zone_predicate_and_block() {
    assert!(is_empty_zone(&ApName::from_str("home.arpa").unwrap()));
    assert!(is_empty_zone(&ApName::from_str("foo.home.arpa").unwrap()));
    assert!(is_empty_zone(
        &ApName::from_str("1.2.0.192.in-addr.arpa").unwrap()
    ));
    assert!(is_empty_zone(
        &ApName::from_str("5.10.in-addr.arpa").unwrap()
    ));
    assert!(!is_empty_zone(&ApName::from_str("example.com").unwrap()));
    assert!(!is_empty_zone(
        &ApName::from_str("8.8.8.8.in-addr.arpa").unwrap()
    ));

    let s = server_local_only(false, false, true);
    let resp = s.handle(&q("nas.home.arpa"), &ctx()).unwrap();
    assert_eq!(
        resp.header.rcode,
        ResponseCode::NXDomain.0,
        "home.arpa는 업스트림 미전달 NXDOMAIN"
    );
    assert_eq!(negative_soa_ttl(&resp), 60);
}

#[test]
fn cgnat_reverse_never_reaches_upstream() {
    let s = server_local_only(false, false, true);
    let ptr = |name: &str| Message::query(0x1234, ApName::from_str(name).unwrap(), RecordType::PTR);
    for name in [
        "1.0.64.100.in-addr.arpa",
        "9.8.100.100.in-addr.arpa",
        "255.255.127.100.in-addr.arpa",
        "127.100.in-addr.arpa",
        "b._dns-sd._udp.0.0.65.100.in-addr.arpa",
        "lb._dns-sd._udp.0.1.168.192.in-addr.arpa",
        "db._dns-sd._udp.0.0.20.172.in-addr.arpa",
    ] {
        let resp = s.handle(&ptr(name), &ctx()).unwrap();
        assert_eq!(
            resp.header.rcode,
            ResponseCode::NXDomain.0,
            "{name} 의 질의가 업스트림으로 나갔습니다"
        );
    }
    for name in [
        "1.0.63.100.in-addr.arpa",
        "1.0.128.100.in-addr.arpa",
        "100.in-addr.arpa",
        "lb._dns-sd._udp.0.0.8.8.in-addr.arpa",
    ] {
        let resp = s.handle(&ptr(name), &ctx()).unwrap();
        assert_eq!(
            resp.header.rcode,
            ResponseCode::NoError.0,
            "대조군이 무효입니다: 영역 밖인 {name} 은 업스트림이 답해야 합니다"
        );
    }
}

#[test]
fn rfc6303_ipv6_reverse_zones_are_empty_zones() {
    fn reverse(address: &str) -> ApName {
        let address: std::net::Ipv6Addr = address.parse().unwrap();
        let mut name = String::new();
        for byte in address.octets().iter().rev() {
            name.push_str(&format!("{:x}.{:x}.", byte & 0x0f, byte >> 4));
        }
        name.push_str("ip6.arpa");
        ApName::from_str(&name).unwrap()
    }
    for address in ["::", "::1", "2001:db8::1", "2001:db8:ffff:ffff::"] {
        assert!(
            is_empty_zone(&reverse(address)),
            "{address} 의 역방향 이름을 빈 영역으로 보지 않습니다"
        );
    }
    for address in ["::2", "2001:db9::1", "2001:4860::8888"] {
        assert!(
            !is_empty_zone(&reverse(address)),
            "{address} 는 빈 영역이 아닙니다"
        );
    }
}

#[test]
fn local_answers_win_over_the_local_only_cut() {
    let text = "@ 60 IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\n@ IN A 192.168.1.50\n";
    let zone = onetdns_authority::parse_zone(text, "nas.home.arpa").unwrap();
    let zones = onetdns_authority::ZoneStore::from_iter([zone]);
    let zones = Arc::new(SnapshotCell::from_pointee(zones));
    let names = Arc::new(crate::resolver::layers::LocalOnlyNames::new(
        true, true, true,
    ));
    let ttl = Arc::new(std::sync::atomic::AtomicU32::new(60));
    let cut = crate::resolver::layers::LocalOnlyLayer::new(names, ttl);
    let cut = over(forwarding_to(mock_upstream()), cut);
    let chain = over(cut, crate::resolver::layers::AuthorityLayer::new(zones));
    let engine = onetdns_filter::build_from_str("", "", BlockResponse::NxDomain);
    let server = NativeServer::over(shared_filter(SnapshotCell::from_pointee(engine)), chain, 60);

    let answered = server.handle(&q("nas.home.arpa"), &ctx()).unwrap();
    assert_eq!(
        answered.header.rcode,
        ResponseCode::NoError.0,
        "로컬 권한 영역이 있는 이름은 로컬 답이 나가야 합니다"
    );
    assert_eq!(answered.answers.len(), 1);

    let cut_off = server.handle(&q("other.home.arpa"), &ctx()).unwrap();
    assert_eq!(
        cut_off.header.rcode,
        ResponseCode::NXDomain.0,
        "로컬이 답하지 못하면 업스트림으로 새지 않고 NXDOMAIN이어야 합니다"
    );
}

#[test]
fn domain_needed_blocks_dotless_forward() {
    let s = server_local_only(true, false, false);
    let resp = s.handle(&q("wpad"), &ctx()).unwrap();
    assert_eq!(
        resp.header.rcode,
        ResponseCode::NXDomain.0,
        "점 없는 이름은 NXDOMAIN(업스트림 미전달)"
    );
    assert_eq!(negative_soa_ttl(&resp), 60);
}

#[test]
fn each_answered_query_counts_its_rule_once() {
    let backend = fixed_answer_cache();
    let engine = onetdns_filter::build_from_str(
        "||blocked.example^\n@@||allowed.example^",
        "",
        BlockResponse::NxDomain,
    )
    .with_hit_tracking(true);
    let server = NativeServer::over(
        shared_filter(SnapshotCell::from_pointee(engine)),
        backend,
        60,
    );
    let hits = |rule: &str| {
        server
            .filter
            .load()
            .top_rule_hits(10)
            .into_iter()
            .find(|top| top.rule == rule)
            .map_or(0, |top| top.hits)
    };
    let wire = |name: &str| {
        let request = Message::query(0x0202, ApName::from_str(name).unwrap(), ApRt::A);
        let mut out = onetdns_proto::Writer::with_limit(1232);
        let disposition = server.handle_wire(
            &request.try_encode().unwrap(),
            &ctx(),
            &mut out,
            onetdns_runtime::Now::read(),
        );
        (request, disposition)
    };

    let (blocked, disposition) = wire("blocked.example");
    assert_eq!(
        disposition,
        WireDisposition::Respond,
        "the fast path answers the block itself"
    );
    assert_eq!(hits("blocked.example"), 1);
    let response = server.handle(&blocked, &ctx()).unwrap();
    assert_eq!(response.header.rcode, ResponseCode::NXDomain.0);
    assert_eq!(hits("blocked.example"), 2);

    let (allowed, disposition) = wire("allowed.example");
    assert_eq!(disposition, WireDisposition::Fallback);
    server.handle(&allowed, &ctx()).unwrap();
    assert_eq!(hits("allowed.example"), 1);
    assert_eq!(
        wire("allowed.example").1,
        WireDisposition::Respond,
        "the stored answer is sent from the fast path"
    );
    assert_eq!(hits("allowed.example"), 2);
}

#[test]
fn a_rule_on_a_name_behind_an_alias_counts_once_an_answer() {
    for (rule, name) in [
        ("||target.example^", "target.example"),
        ("@@||target.example^", "target.example"),
    ] {
        let engine = onetdns_filter::build_from_str(rule, "", BlockResponse::NxDomain);
        let engine = engine.with_hit_tracking(true);
        let filter = shared_filter(SnapshotCell::from_pointee(engine));
        let server = NativeServer::over(filter, Arc::new(ShapedAnswer), 60);
        for asked in 1..=2 {
            server.handle(&q("alias.example"), &ctx()).unwrap();
            let counted = server.filter.load().top_rule_hits(10);
            let hits = counted.iter().find(|top| top.rule == name);
            assert_eq!(hits.map(|top| top.hits), Some(asked), "{rule}");
        }
    }
}
