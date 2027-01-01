use super::*;

use std::net::Ipv4Addr;
use std::sync::Arc;

use onetdns_core::poll::Poller;
use onetdns_core::Transport;
use onetdns_dnssec::tsig;
use onetdns_proto::{DnsClass, RData, Record};
use onetdns_resolver::answer::base_response;
use onetdns_resolver::chain::Chains;
use onetdns_resolver::testing::{q, Resolver};
use onetdns_runtime::RequestCtx;
use onetdns_security::CookieKeeper;

use crate::testing::{
    ctx, fixed_answer_cache, server_over, shaped_server, tcp_ctx, update_features, TestLane,
};

#[test]
fn client_hop_edns_is_stripped_before_resolver_and_semantic_options_remain() {
    const SUBNET: [u8; 7] = [0, 1, 24, 0, 192, 0, 2];
    fn request(client: u8) -> Message {
        let mut request = q("edns-hop.example");
        let mut edns = Edns {
            udp_payload: 1232,
            dnssec_ok: true,
            ..Default::default()
        };
        edns.options.push(EDNS_COOKIE, &[client; 8]);
        edns.options.push(EDNS_NSID, &[]);
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, client];
        edns.options.push(EDNS_CLIENT_MAC, &mac);
        edns.options.push(EDNS_TCP_KEEPALIVE, &[0, 10]);
        edns.options.push(EDNS_PADDING, &[0; 32]);
        edns.options.push(EDNS_CLIENT_SUBNET, &SUBNET);
        request.edns = Some(edns);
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
    let edns = first.edns.clone().unwrap();
    assert!(edns.dnssec_ok, "DO is resolver-semantic");
    assert_eq!(edns.udp_payload, 1232);
    let kept: Vec<_> = edns.options.iter().collect();
    assert_eq!(kept, [(EDNS_CLIENT_SUBNET, &SUBNET[..])]);
    assert!(first.additionals.is_empty());
    let again = for_resolver(&first, &name);
    assert!(matches!(again, Cow::Borrowed(_)), "{again:?}");

    let mut optioned = request(1);
    optioned.additionals.clear();
    assert_eq!(for_resolver(&optioned, &name).edns, first.edns);

    let mut signed = request(1);
    signed.edns = None;
    let unsigned = for_resolver(&signed, &name);
    assert!(unsigned.additionals.is_empty() && unsigned.edns.is_none());
}

fn read_cookie(response: &Message) -> Option<Vec<u8>> {
    response.option(EDNS_COOKIE).map(<[u8]>::to_vec)
}

#[test]
fn only_the_first_of_a_repeated_option_counts() {
    let mut sent = EdnsOptions::default();
    for value in [1, 2] {
        for code in [EDNS_COOKIE, EDNS_CLIENT_SUBNET, EDNS_CLIENT_MAC] {
            assert!(sent.push(code, &[value; 8]));
        }
    }
    let read = ClientOptions::read(sent.iter());
    let first = [read.cookie, read.subnet, read.mac];
    assert_eq!(first, [Some(&[1; 8][..]); 3]);
}

#[test]
fn a_client_gets_a_server_cookie_and_strict_mode_wants_it_back() {
    let server = shaped_server(true);
    let keeper = Arc::new(CookieKeeper::from_secret(&[2; 16]));
    update_features(&server, |features| {
        features.cookies.keeper = Some(keeper.clone());
    });
    let plain = q("cookie-wire.example");
    let client_cookie = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let mut cookie_request = q("cookie-wire.example");
    let mut edns = Edns::default();
    edns.options.push(EDNS_COOKIE, &client_cookie);
    cookie_request.edns = Some(edns);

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
        strict.header.truncated && strict.edns.is_none(),
        "OPT 없는 질의에는 OPT 없이 TC 로 답해 TCP 로 보냅니다"
    );
    let mut edns_only = q("cookie-wire.example");
    edns_only.edns = Some(Edns::default());
    let strict = server
        .handle(&edns_only, &ctx())
        .expect("strict 쿠키 없는 EDNS 질의 응답");
    assert!(
        strict.header.truncated && strict.edns.is_some(),
        "쿠키 없는 EDNS 질의에도 TC 로 답하되 OPT 는 싣습니다"
    );
    let strict = server
        .handle(&cookie_request, &ctx())
        .expect("strict BADCOOKIE 응답");
    assert_eq!(strict.header.rcode, ResponseCode::BadCookie.0);
    let returned = read_cookie(&strict).expect("BADCOOKIE 에 실은 서버 쿠키");
    let options = &mut cookie_request.edns.as_mut().unwrap().options;
    options.set(EDNS_COOKIE, &returned);
    let answered = server.handle(&cookie_request, &ctx()).unwrap();
    assert!(
        answered.header.rcode == ResponseCode::NoError.0 && !answered.header.truncated,
        "받은 서버 쿠키로 다시 물은 클라이언트를 거절했습니다"
    );
    let over_tcp = server.handle(&plain, &tcp_ctx()).unwrap();
    assert!(!over_tcp.header.truncated);
}

#[test]
/// RFC 7873: a COOKIE is 8 or 16 to 40 octets long.
fn malformed_cookie_is_formerr_that_still_carries_opt() {
    let server = shaped_server(true);
    update_features(&server, |features| {
        features.cookies.keeper = Some(Arc::new(CookieKeeper::from_secret(&[3; 16])));
    });

    for length in [1usize, 7, 9, 15, 41, 64] {
        let mut request = q("bad-cookie.example");
        let mut edns = Edns::default();
        edns.udp_payload = 1232;
        edns.options.push(EDNS_COOKIE, &vec![0x5a; length]);
        request.edns = Some(edns);

        let response = server
            .handle(&request, &ctx())
            .expect("규격에 어긋난 COOKIE 응답");
        assert_eq!(
            response.header.rcode,
            ResponseCode::FormErr.0,
            "COOKIE 길이 {length}"
        );
        assert!(
            response.edns.is_some(),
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
    edns.options.push(EDNS_COOKIE, &[0x5a; 8]);
    valid.edns = Some(edns);
    let response = server.handle(&valid, &ctx()).expect("정상 COOKIE 응답");
    assert_ne!(
        response.header.rcode,
        ResponseCode::FormErr.0,
        "8바이트 클라이언트 쿠키는 규격에 맞습니다"
    );
}

fn client(transport: Transport) -> ClientInfo<'static> {
    ClientInfo {
        source_ip: ctx().src.ip(),
        client_id: None,
        transport,
        authenticated: false,
    }
}

#[test]
fn only_a_tcp_or_dot_client_learns_how_long_an_idle_connection_stays() {
    let features = NativeFeatures {
        tcp_keepalive_100ms: Some(300),
        ..NativeFeatures::default()
    };
    let told = |transport, asks: bool| {
        let mut request = q("keepalive.example");
        let edns = request.edns.get_or_insert_default();
        if asks {
            edns.options.push(EDNS_TCP_KEEPALIVE, &[]);
        }
        let mut told = EdnsOptions::default();
        let sent = ClientOptions::read(request.options());
        sent.push_replies(&features, &client(transport), |code, data| {
            assert!(told.push_parts(code, data));
        });
        told
    };
    let mut timeout = EdnsOptions::default();
    timeout.push(EDNS_TCP_KEEPALIVE, &300u16.to_be_bytes());
    for transport in [Transport::Do53Tcp, Transport::DoT] {
        assert_eq!(told(transport, true), timeout, "{transport:?}");
        assert!(
            told(transport, false).is_empty(),
            "{transport:?}: 묻지 않음"
        );
    }
    for transport in [
        Transport::Do53Udp,
        Transport::DoH,
        Transport::DoH3,
        Transport::DoQ,
        Transport::DnsCrypt,
    ] {
        assert!(told(transport, true).is_empty(), "{transport:?}");
    }
}

#[test]
fn a_padded_answer_grows_only_as_far_as_the_message_may() {
    let server = server_over("", fixed_answer_cache());
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let mut request = q("padded.example");
    let edns = request.edns.get_or_insert_default();
    edns.options.push(EDNS_PADDING, &[]);
    let longest = usize::from(edns.udp_payload);
    let packet = request.try_encode().unwrap();
    let sealed = RequestCtx {
        transport: onetdns_runtime::Transport::DnsCryptUdp,
        ..ctx()
    };
    lane.writer = onetdns_proto::Writer::with_limit(longest);
    for (block, len) in [
        (128, 128),
        (1000, 1000),
        (1233, longest),
        (u16::MAX, longest),
    ] {
        update_features(&server, |features| features.padding_block = block);
        lane.submit_packet(&packet, &sealed);
        lane.finish();
        let sent = lane.out.sent.pop().unwrap();
        assert_eq!(sent.answers.len(), 1, "{block}");
        assert_eq!(sent.try_encode().unwrap().len(), len, "{block}");
    }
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
    let options = |options: &[(u16, &[u8])]| {
        let mut held = EdnsOptions::default();
        for (code, data) in options {
            assert!(held.push(*code, data));
        }
        held
    };
    let upstream = |sent: &[(u16, &[u8])]| {
        let mut answer = Message::default();
        answer.edns = Some(Edns {
            udp_payload: 4096,
            dnssec_ok: true,
            options: options(sent),
            ..Edns::default()
        });
        answer
    };
    let reason = (EDE_OPTION, &[0, 22, b'r'][..]);
    let cookie = (EDNS_COOKIE, &[7; 24][..]);
    let nsid = (EDNS_NSID, &[1][..]);
    let answer = finalize_answer(upstream(&[reason]), None);
    assert!(
        answer.edns.is_none(),
        "OPT 없는 질의에 업스트림 OPT를 담아 보냈습니다"
    );

    let ours = Edns {
        options: options(&[nsid]),
        ..Edns::default()
    };
    let sent = |sent: &[(u16, &[u8])], left: &[(u16, &[u8])]| {
        let answer = finalize_answer(upstream(sent), Some(ours.clone()));
        let expected = Edns {
            options: options(left),
            ..Edns::default()
        };
        assert_eq!(answer.edns, Some(expected));
    };
    sent(&[cookie, reason], &[nsid, reason]);
    let zeros = vec![0; usize::from(u16::MAX) - (4 + 1) - 4];
    let long = |spare| (EDE_OPTION, &zeros[spare..]);
    sent(&[long(0)], &[nsid, long(0)]);
    sent(&[long(7), reason], &[nsid, long(7), reason]);
    sent(&[long(6), reason], &[nsid, long(6)]);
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
    msg.additionals.clone_from(&msg.authorities);
    msg.edns = Some(Edns::default());

    let mut req = Message::query(9, Name::from_str("x.test").unwrap(), RecordType::A);
    let mut e = Edns::default();
    e.options.push(EDNS_PADDING, &[]);
    req.edns = Some(e);

    let encrypted = client(Transport::DoT);
    postprocess(&f, &mut msg, &req, &encrypted);
    assert!(
        msg.authorities.is_empty() && msg.additionals.is_empty(),
        "minimal-responses가 권한 섹션 제거"
    );
    assert_eq!(
        msg.try_encode().unwrap().len() % 128,
        0,
        "padding으로 block 배수 정렬"
    );

    let mut msg2 = Message::query(9, Name::from_str("x.test").unwrap(), RecordType::A);
    msg2.header.response = true;
    msg2.edns = Some(Edns::default());
    let plain = Message::query(9, Name::from_str("x.test").unwrap(), RecordType::A);
    f.chains = Arc::default();
    let before = msg2.try_encode().unwrap().len();
    postprocess(&f, &mut msg2, &plain, &encrypted);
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
        postprocess(&f, &mut alias, &request, &client(Transport::Do53Udp));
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
    postprocess(&f, &mut wildcard, &request, &client(Transport::Do53Udp));
    let kept: Vec<_> = wildcard.authorities.iter().map(|kept| kept.rtype).collect();
    let proof = [RecordType::NSEC, RecordType::RRSIG];
    assert_eq!(kept, proof, "와일드카드 답의 증명만 남겨야 합니다");
}
