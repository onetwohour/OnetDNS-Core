use super::*;
use crate::native::testing::{ctx, q, shaped_server, update_features, WireDisposition};
use std::sync::Arc;

use onetdns_core::Transport;
use onetdns_proto::{
    DnsClass, Edns, Message, Name as ApName, RData as ApRData, Record as ApRecord,
    RecordType as ApRt, ResponseCode,
};
use onetdns_runtime::Transport as RtTransport;
use onetdns_security::CookieKeeper;

use crate::native::{CookiePolicy, OPT_COOKIE, OPT_NSID};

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
        request.additionals.push(ApRecord {
            name: ApName::from_str("client-key").unwrap(),
            rtype: ApRt(250),
            class: DnsClass(255),
            ttl: 0,
            rdata: ApRData::Unknown(250, vec![1, 2, 3]),
        });
        request
    }

    let name = ApName::from_str("edns-hop.example").unwrap();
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
        .all(|record| record.rtype != ApRt(250)));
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
fn encrypted_runtime_transport_is_preserved() {
    use onetdns_control::DnstapProtocol as Tap;
    for (runtime, core, tap) in [
        (RtTransport::DoT, Transport::DoT, Tap::Dot),
        (RtTransport::DoH, Transport::DoH, Tap::Doh),
        (RtTransport::DoH3, Transport::DoH3, Tap::Doh3),
        (RtTransport::DoQ, Transport::DoQ, Tap::Doq),
        (
            RtTransport::DnsCryptUdp,
            Transport::DnsCrypt,
            Tap::DnscryptUdp,
        ),
        (
            RtTransport::DnsCryptTcp,
            Transport::DnsCrypt,
            Tap::DnscryptTcp,
        ),
    ] {
        assert_eq!(
            (Transport::from(runtime), dnstap_proto(runtime)),
            (core, tap),
            "{runtime:?} 의 전송 구분이 바뀌었습니다"
        );
    }
}
