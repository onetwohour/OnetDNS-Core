use super::*;

use std::net::Ipv4Addr;
use std::sync::Arc;

use onetdns_core::poll::Poller;
use onetdns_core::Transport;
use onetdns_dnssec::tsig;
use onetdns_proto::{DnsClass, Edns, Message, Name, RData, Record, RecordType, ResponseCode};
use onetdns_resolver::answer::base_response;
use onetdns_resolver::chain::Chains;
use onetdns_resolver::testing::{q, Resolver};
use onetdns_runtime::RequestCtx;
use onetdns_security::CookieKeeper;

use crate::testing::{
    ctx, fixed_answer_cache, server_over, shaped_server, update_features, TestLane, WireDisposition,
};
use crate::CookiePolicy;

#[test]
fn client_hop_edns_is_stripped_before_resolver_and_semantic_options_remain() {
    fn request(client: u8) -> Message {
        let mut request = q("edns-hop.example");
        let mut edns = Edns {
            udp_payload: 1232,
            dnssec_ok: true,
            ..Default::default()
        };
        edns.options.push((OPT_COOKIE, vec![client; 8]));
        edns.options.push((OPT_NSID, Vec::new()));
        edns.options.push((
            onetdns_proto::EDNS_CLIENT_MAC,
            vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, client],
        ));
        edns.options
            .push((onetdns_proto::EDNS_TCP_KEEPALIVE, vec![0, 10]));
        edns.options
            .push((onetdns_proto::EDNS_PADDING, vec![0; 32]));
        edns.options.push((8, vec![0, 1, 24, 0, 192, 0, 2]));
        request.additionals.push(edns.try_to_record().unwrap());
        request.additionals.push(Record {
            name: Name::from_str("client-key").unwrap(),
            rtype: RecordType(250),
            class: DnsClass(255),
            ttl: 0,
            rdata: RData::Unknown(250, vec![1, 2, 3]),
        });
        request
    }

    let name = Name::from_str("edns-hop.example").unwrap();
    let (first, second) = (request(1), request(2));
    let (first, second) = (for_resolver(&first, &name), for_resolver(&second, &name));

    assert_eq!(
        first.try_encode().unwrap(),
        second.try_encode().unwrap(),
        "client cookies and relayed MAC addresses must not split cache keys"
    );
    let edns = first.opt().and_then(Edns::from_record).unwrap();
    assert!(edns.dnssec_ok, "DO is resolver-semantic");
    assert_eq!(edns.udp_payload, 1232);
    assert_eq!(edns.options, vec![(8, vec![0, 1, 24, 0, 192, 0, 2])]);
    assert!(first
        .additionals
        .iter()
        .all(|record| record.rtype != RecordType(250)));
    let again = for_resolver(&first, &name);
    assert!(matches!(again, Cow::Borrowed(_)), "{again:?}");

    let mut signed = request(1);
    signed.additionals.remove(0);
    assert!(for_resolver(&signed, &name).additionals.is_empty());
}

fn read_cookie(response: &Message) -> Option<Vec<u8>> {
    Edns::options_in(response.opt()?)
        .find(|(code, _)| *code == OPT_COOKIE)
        .map(|(_, cookie)| cookie.to_vec())
}

#[test]
fn lenient_cookie_keeps_plain_wire_and_handles_cookie_requests_structurally() {
    let server = shaped_server(true);
    update_features(&server, |features| {
        features.cookies = CookiePolicy {
            keeper: Some(Arc::new(CookieKeeper::from_secret(&[2; 16]))),
            strict: false,
        };
    });

    let plain = q("cookie-wire.example");
    let mut output = onetdns_proto::Writer::with_limit(1232);
    let packet = plain.try_encode().unwrap();
    server.answer_packet(&packet, &ctx(), &mut output, onetdns_runtime::Now::read());
    assert_eq!(
        server.handle_wire(&packet, &ctx(), &mut output, onetdns_runtime::Now::read()),
        WireDisposition::Respond,
        "쿠키를 보내지 않은 질의는 기존 wire 레인을 유지합니다"
    );

    let client_cookie = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let mut cookie_request = q("cookie-wire.example");
    let mut edns = Edns::default();
    edns.options.push((OPT_COOKIE, client_cookie.to_vec()));
    cookie_request
        .additionals
        .push(edns.try_to_record().unwrap());
    output.clear();
    assert_eq!(
        server.handle_wire(
            &cookie_request.try_encode().unwrap(),
            &ctx(),
            &mut output,
            onetdns_runtime::Now::read()
        ),
        WireDisposition::Fallback,
        "COOKIE 옵션은 서버 쿠키를 만들 수 있는 구조적 경로가 맡습니다"
    );

    let response = server
        .handle(&cookie_request, &ctx())
        .expect("lenient 쿠키 응답");
    let returned = read_cookie(&response).expect("응답 COOKIE 옵션");
    assert_eq!(returned.len(), 24, "client 8 + RFC 9018 server 16");
    assert_eq!(&returned[..8], &client_cookie);

    update_features(&server, |features| features.cookies.strict = true);
    let strict = server
        .handle(&plain, &ctx())
        .expect("strict 쿠키 없는 질의 응답");
    assert!(
        strict.header.truncated && strict.opt().is_none(),
        "OPT 없는 질의에는 OPT 없이 TC 로 답해 TCP 로 보냅니다"
    );
    let mut edns_only = q("cookie-wire.example");
    edns_only
        .additionals
        .push(Edns::default().try_to_record().unwrap());
    let strict = server
        .handle(&edns_only, &ctx())
        .expect("strict 쿠키 없는 EDNS 질의 응답");
    assert!(
        strict.header.truncated && strict.opt().is_some(),
        "쿠키 없는 EDNS 질의에도 TC 로 답하되 OPT 는 싣습니다"
    );
    let strict = server
        .handle(&cookie_request, &ctx())
        .expect("strict BADCOOKIE 응답");
    assert_eq!(strict.header.rcode, ResponseCode::BadCookie.0);
    let returned = read_cookie(&strict).expect("BADCOOKIE 에 실은 서버 쿠키");
    assert_eq!(
        returned.len(),
        24,
        "클라이언트는 받은 서버 쿠키로 다시 묻습니다"
    );
}

#[test]
/// RFC 7873: a COOKIE is 8 or 16 to 40 octets long.
fn malformed_cookie_is_formerr_that_still_carries_opt() {
    let server = shaped_server(true);
    update_features(&server, |features| {
        features.cookies = CookiePolicy {
            keeper: Some(Arc::new(CookieKeeper::from_secret(&[3; 16]))),
            strict: false,
        };
    });

    for length in [1usize, 7, 9, 15, 41, 64] {
        let mut request = q("bad-cookie.example");
        let mut edns = Edns::default();
        edns.udp_payload = 1232;
        edns.options.push((OPT_COOKIE, vec![0x5a; length]));
        request.additionals.push(edns.try_to_record().unwrap());

        let response = server
            .handle(&request, &ctx())
            .expect("규격에 어긋난 COOKIE 응답");
        assert_eq!(
            response.header.rcode,
            ResponseCode::FormErr.0,
            "COOKIE 길이 {length}"
        );
        assert!(
            response.opt().is_some(),
            "COOKIE 길이 {length}: 요청 OPT를 그대로 돌려줘야 합니다"
        );
        assert!(
            read_cookie(&response).is_none(),
            "COOKIE 길이 {length}: 규격에 어긋난 요청에는 서버 쿠키를 주지 않습니다"
        );
    }

    let mut valid = q("bad-cookie.example");
    let mut edns = Edns::default();
    edns.udp_payload = 1232;
    edns.options.push((OPT_COOKIE, vec![0x5a; 8]));
    valid.additionals.push(edns.try_to_record().unwrap());
    let response = server.handle(&valid, &ctx()).expect("정상 COOKIE 응답");
    assert_ne!(
        response.header.rcode,
        ResponseCode::FormErr.0,
        "8바이트 클라이언트 쿠키는 규격에 맞습니다"
    );
}

#[test]
fn only_a_tcp_or_dot_client_learns_how_long_an_idle_connection_stays() {
    let features = NativeFeatures {
        tcp_keepalive_100ms: Some(300),
        ..NativeFeatures::default()
    };
    let told = |transport, options: &[(u16, Vec<u8>)]| {
        let mut request = q("keepalive.example");
        let edns = Edns {
            options: options.to_vec(),
            ..Edns::default()
        };
        request.additionals.push(edns.try_to_record().unwrap());
        let client = ClientInfo {
            source_ip: ctx().src.ip(),
            client_id: None,
            transport,
            authenticated: false,
        };
        let edns = answer_edns(&features, &request, &client).unwrap().unwrap();
        edns.options
    };
    let asking = [(onetdns_proto::EDNS_TCP_KEEPALIVE, Vec::new())];
    let timeout = vec![(
        onetdns_proto::EDNS_TCP_KEEPALIVE,
        300u16.to_be_bytes().to_vec(),
    )];
    for transport in [Transport::Do53Tcp, Transport::DoT] {
        assert_eq!(told(transport, &asking), timeout, "{transport:?}");
        assert!(told(transport, &[]).is_empty(), "{transport:?}: 묻지 않음");
    }
    for transport in [
        Transport::Do53Udp,
        Transport::DoH,
        Transport::DoH3,
        Transport::DoQ,
        Transport::DnsCrypt,
    ] {
        assert!(told(transport, &asking).is_empty(), "{transport:?}");
    }
}

#[test]
fn an_answer_that_became_servfail_goes_out_empty() {
    let server = server_over("", fixed_answer_cache());
    update_features(&server, |features| features.padding_block = 1 << 17);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let mut edns = Edns::default();
    edns.options.push((onetdns_proto::EDNS_PADDING, Vec::new()));
    let mut request = q("padded.example");
    request.additionals.push(edns.try_to_record().unwrap());
    lane.submit(&request);
    lane.finish();
    let sent = lane.out.sent.remove(0);
    assert_eq!(sent.header.rcode, ResponseCode::ServFail.0);
    assert!(sent.answers.is_empty(), "캐시에 담긴 답을 냈습니다");
}

#[test]
fn a_tsig_of_the_upstream_reaches_no_client() {
    struct Signs;
    impl Resolver for Signs {
        fn resolve(&self, request: &Message) -> Option<Message> {
            let mut answer = base_response(request);
            answer.header.recursion_available = false;
            let signature = RData::Unknown(250, vec![0; 16]);
            let signature = Record::new(Name::root(), 0, signature);
            answer.additionals.push(signature);
            Some(answer)
        }
    }
    let key = tsig::TsigKey::new(Name::from_str("k").unwrap(), vec![7; 32]).unwrap();
    let server = server_over("", Arc::new(Signs)).with_tsig(vec![key.clone()], false);
    let plain = server.handle(&q("a.example"), &ctx()).unwrap();
    assert!(plain.additionals.is_empty());
    assert!(
        plain.header.recursion_available,
        "서명된 응답으로 보고 그대로 보냈습니다"
    );

    let mut request = q("a.example");
    let now = onetdns_core::unix_now();
    let mac = tsig::sign_message(&mut request, &key, now, None).unwrap();
    let raw = request.try_encode().unwrap();
    let signed = RequestCtx {
        raw: Some(&raw),
        ..ctx()
    };
    let signed = server.handle(&request, &signed).unwrap();
    assert_eq!(signed.additionals.len(), 1);
    tsig::verify_message(&signed, &key, onetdns_core::unix_now(), Some(&mac)).unwrap();
}

#[test]
fn an_upstream_opt_gives_way_to_this_servers_but_for_its_reasons() {
    use onetdns_proto::EDE_OPTION;

    let upstream = |options: Vec<(u16, Vec<u8>)>| {
        let mut answer = Message::default();
        let edns = Edns {
            udp_payload: 4096,
            dnssec_ok: true,
            options,
            ..Edns::default()
        };
        answer.additionals.push(edns.try_to_record().unwrap());
        answer
    };
    let reason = (EDE_OPTION, vec![0, 22, b'r']);
    let cookie = (OPT_COOKIE, vec![7; 24]);
    let answer = finalize_answer(upstream(vec![reason.clone()]), None);
    assert!(
        answer.opt().is_none(),
        "OPT 없는 질의에 업스트림 OPT를 담아 보냈습니다"
    );

    let ours = Edns {
        udp_payload: 1232,
        options: vec![(OPT_NSID, vec![1])],
        ..Edns::default()
    };
    let sent = |options| {
        let answer = finalize_answer(upstream(options), Some(ours.clone()));
        let edns = answer.opt().and_then(Edns::from_record).unwrap();
        assert_eq!((edns.udp_payload, edns.dnssec_ok), (1232, false));
        edns.options
    };
    assert_eq!(
        sent(vec![cookie, reason.clone()]),
        [ours.options[0].clone(), reason.clone()]
    );
    let long = |spare: usize| (EDE_OPTION, vec![0; usize::from(u16::MAX) - 5 - 4 - spare]);
    assert_eq!(sent(vec![long(0)]).len(), 2);
    assert_eq!(
        sent(vec![long(7), reason.clone()]),
        [ours.options[0].clone(), long(7), reason.clone()]
    );
    assert_eq!(
        sent(vec![long(6), reason]),
        [ours.options[0].clone(), long(6)],
        "OPT 에 들어가지 않는 사유가 답을 SERVFAIL 로 만듭니다"
    );
}

fn minimal_responses() -> NativeFeatures {
    let mut chains = Chains::default();
    chains.minimal_responses = true;
    NativeFeatures {
        chains: Arc::new(chains),
        ..NativeFeatures::default()
    }
}

#[test]
fn postprocess_minimal_responses_and_padding() {
    let mut f = NativeFeatures {
        padding_block: 128,
        ..minimal_responses()
    };

    let mut msg = Message::query(9, Name::from_str("x.test").unwrap(), RecordType::A);
    msg.header.response = true;
    msg.answers.push(Record::new(
        Name::from_str("x.test").unwrap(),
        60,
        RData::A(Ipv4Addr::new(1, 2, 3, 4)),
    ));
    msg.authorities.push(Record::new(
        Name::from_str("ns.test").unwrap(),
        60,
        RData::A(Ipv4Addr::new(9, 9, 9, 9)),
    ));
    msg.additionals
        .push(Edns::default().try_to_record().unwrap());

    let mut req = Message::query(9, Name::from_str("x.test").unwrap(), RecordType::A);
    let mut e = Edns::default();
    e.options.push((onetdns_proto::EDNS_PADDING, vec![]));
    req.additionals.push(e.try_to_record().unwrap());

    postprocess(&f, &mut msg, &req);
    assert!(
        msg.authorities.is_empty(),
        "minimal-responses가 권한 섹션 제거"
    );
    assert_eq!(
        msg.try_encode().unwrap().len() % 128,
        0,
        "padding으로 block 배수 정렬"
    );

    let mut msg2 = Message::query(9, Name::from_str("x.test").unwrap(), RecordType::A);
    msg2.header.response = true;
    msg2.additionals
        .push(Edns::default().try_to_record().unwrap());
    let plain = Message::query(9, Name::from_str("x.test").unwrap(), RecordType::A);
    f.chains = Arc::default();
    let before = msg2.try_encode().unwrap().len();
    postprocess(&f, &mut msg2, &plain);
    assert_eq!(
        msg2.try_encode().unwrap().len(),
        before,
        "padding 미요청 시 변화 없음"
    );
}

#[test]
fn minimal_responses_keep_what_the_answer_needs() {
    let f = minimal_responses();
    let name = |text: &str| Name::from_str(text).unwrap();
    let request = Message::query(9, name("x.test"), RecordType::A);
    let response = |answer: RData, authorities: Vec<RData>| {
        let mut msg = request.clone();
        msg.header.response = true;
        msg.answers.push(Record::new(name("x.test"), 60, answer));
        for rdata in authorities {
            msg.authorities.push(Record::new(name("test"), 60, rdata));
        }
        msg
    };
    let soa = RData::soa(onetdns_proto::Soa {
        mname: name("ns.test"),
        rname: name("admin.test"),
        serial: 1,
        refresh: 300,
        retry: 60,
        expire: 86400,
        minimum: 60,
    });
    for (authority, ends_in) in [
        (soa, "NODATA 의 SOA"),
        (RData::Ns(name("ns.y.test")), "위임의 NS"),
    ] {
        let mut alias = response(RData::Cname(name("y.test")), vec![authority]);
        postprocess(&f, &mut alias, &request);
        assert_eq!(
            alias.authorities.len(),
            1,
            "별칭 뒤 {ends_in} 를 지웠습니다"
        );
    }

    let covering =
        |covered: RecordType| RData::Unknown(RecordType::RRSIG.0, covered.0.to_be_bytes().to_vec());
    let mut wildcard = response(
        RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        vec![
            RData::Unknown(RecordType::NSEC.0, vec![0]),
            covering(RecordType::NSEC),
            RData::Ns(name("ns.test")),
            covering(RecordType::NS),
        ],
    );
    postprocess(&f, &mut wildcard, &request);
    let kept: Vec<_> = wildcard.authorities.iter().map(|kept| kept.rtype).collect();
    let proof = [RecordType::NSEC, RecordType::RRSIG];
    assert_eq!(kept, proof, "와일드카드 답의 증명만 남겨야 합니다");
}
