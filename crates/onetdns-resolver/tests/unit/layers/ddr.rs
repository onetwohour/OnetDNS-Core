use super::*;

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use onetdns_proto::{Message, Name, RData, RecordType, ResponseCode};

use crate::layers::testing::*;

fn ddr_layer(backend: Arc<impl Resolver>) -> Over<DdrLayer> {
    ddr_layer_with_ttl(backend, Arc::new(AtomicU32::new(300)))
}

fn ddr_layer_with_ttl(backend: Arc<impl Resolver>, local_ttl: Arc<AtomicU32>) -> Over<DdrLayer> {
    let layer = DdrLayer::new(
        "dns.example.net",
        &[
            DdrEndpoint {
                priority: 1,
                alpn: &["h2"],
                port: 443,
                dohpath: Some("/dns-query{?dns}".to_string()),
                ohttp: true,
            },
            DdrEndpoint {
                priority: 3,
                alpn: &["dot"],
                port: 853,
                dohpath: None,
                ohttp: false,
            },
        ],
        local_ttl,
    )
    .expect("DDR 계층 생성")
    .expect("알릴 전송이 있으면 계층이 생김");
    over(backend, layer)
}

#[test]
fn ddr_answers_follow_local_ttl() {
    let local_ttl = Arc::new(AtomicU32::new(60));
    let layer = ddr_layer_with_ttl(Mock::new(9, 2), local_ttl.clone());
    let ask = |qtype| {
        let name = Name::from_str("_dns.resolver.arpa").unwrap();
        layer.resolve(&Message::query(1, name, qtype)).unwrap()
    };
    for ttl in [60, 30] {
        local_ttl.store(ttl, Ordering::Release);
        let svcb = ask(RecordType::SVCB);
        assert!(
            svcb.answers.iter().all(|record| record.ttl == ttl),
            "SVCB 레코드의 TTL 이 local_ttl {ttl} 을 따르지 않습니다"
        );
        let nodata = ask(RecordType::A);
        let soa = &nodata.authorities[0];
        let RData::Soa(fields) = &soa.rdata else {
            panic!("NODATA 에 SOA 가 없습니다");
        };
        assert_eq!((soa.ttl, fields.minimum), (ttl, ttl));
    }
}

#[test]
fn ddr_layer_answers_resolver_arpa_with_encrypted_endpoints() {
    let backend = Mock::new(9, 2);
    let layer = ddr_layer(backend.clone());
    let q = Message::query(
        0x1234,
        Name::from_str("_dns.resolver.arpa").unwrap(),
        RecordType::SVCB,
    );
    let resp = layer.resolve(&q).expect("DDR 응답");
    assert_eq!(resp.header.id, 0x1234);
    assert_eq!(resp.header.rcode, ResponseCode::NoError.0);
    assert!(resp.header.authoritative);
    assert_eq!(
        backend.calls.load(Ordering::SeqCst),
        0,
        "resolver.arpa는 업스트림으로 새지 않아야 합니다"
    );
    assert_eq!(resp.answers.len(), 2);

    let target = Name::from_str("dns.example.net").unwrap();
    let doh = match &resp.answers[0].rdata {
        RData::Svcb {
            priority,
            target: t,
            params,
        } => {
            assert_eq!(*priority, 1);
            assert!(t.eq_ignore_case(&target));
            params.clone()
        }
        other => panic!("SVCB가 아님: {other:?}"),
    };
    // alpn (1) is a length-prefixed list, port (3) a big-endian u16, ohttp (8) empty.
    assert_eq!(doh[0], (1, Box::from(&b"\x02h2"[..])));
    assert_eq!(doh[1], (3, Box::from(&443u16.to_be_bytes()[..])));
    assert_eq!(doh[2], (7, Box::from(&b"/dns-query{?dns}"[..])));
    assert_eq!(doh[3], (8, Box::default()));
    assert_eq!(doh.len(), 4);
    assert!(
        doh.windows(2).all(|pair| pair[0].0 < pair[1].0),
        "SVCB 매개변수 키는 오름차순이어야 합니다"
    );

    let wire = resp.try_encode().expect("DDR 응답 인코딩");
    let parsed = Message::parse(&wire).expect("DDR 응답 재파싱");
    assert_eq!(parsed.answers.len(), 2);
}

#[test]
fn ddr_layer_closes_other_types_on_resolver_arpa() {
    let backend = Mock::new(9, 2);
    let layer = ddr_layer(backend.clone());
    let apex = Name::from_str("resolver.arpa").unwrap();
    for qtype in [RecordType::A, RecordType::AAAA, RecordType::TXT] {
        let q = Message::query(1, Name::from_str("_DNS.Resolver.ARPA").unwrap(), qtype);
        let resp = layer.resolve(&q).expect("NODATA 응답");
        assert_eq!(resp.header.rcode, ResponseCode::NoError.0);
        assert!(resp.answers.is_empty(), "{qtype:?}에는 답이 없어야 합니다");
        assert!(
            resp.authorities.iter().any(|record| {
                matches!(&record.rdata, RData::Soa(_)) && record.name.eq_ignore_case(&apex)
            }),
            "{qtype:?} 부정 응답에 영역 꼭대기 SOA가 있어야 합니다"
        );
    }
    assert_eq!(
        backend.calls.load(Ordering::SeqCst),
        0,
        "특수 용도 이름은 업스트림으로 새지 않아야 합니다"
    );
}

#[test]
fn ddr_layer_passes_other_names_through() {
    let backend = Mock::new(9, ResponseCode::NoError.0);
    let layer = ddr_layer(backend.clone());
    let q = Message::query(1, Name::from_str("example.com").unwrap(), RecordType::SVCB);
    layer.resolve(&q).expect("안쪽 응답");
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn ddr_layer_is_absent_without_encrypted_listeners() {
    let absent = DdrLayer::new("dns.example.net", &[], Arc::default());
    assert!(absent.expect("빈 목록은 오류가 아님").is_none());
}

#[test]
fn the_endpoints_follow_the_configured_encrypted_listeners() {
    let announced = |cfg: &Config| {
        let endpoints = encrypted_endpoints(cfg).into_iter();
        endpoints.map(|(endpoint, _)| endpoint).collect::<Vec<_>>()
    };
    let mut cfg = Config::default();
    assert!(
        announced(&cfg).is_empty(),
        "열린 암호화 수신 주소가 없으면 알릴 것도 없습니다"
    );

    cfg.doh_path = "/q".to_string();
    cfg.listen_doh = vec![
        "127.0.0.1:443".parse().unwrap(),
        "[::1]:443".parse().unwrap(),
        "127.0.0.1:8443".parse().unwrap(),
    ];
    cfg.listen_dot = vec!["127.0.0.1:853".parse().unwrap()];
    let endpoints = announced(&cfg);

    let doh: Vec<_> = endpoints.iter().filter(|e| e.alpn == ["h2"]).collect();
    assert_eq!(doh.len(), 2);
    assert_eq!(doh[0].port, 443);
    assert_eq!(doh[1].port, 8443);
    let listening: Vec<Vec<IpAddr>> = encrypted_endpoints(&cfg)
        .into_iter()
        .filter(|(endpoint, _)| endpoint.alpn == ["h2"])
        .map(|(_, addrs)| addrs)
        .collect();
    assert_eq!(
        listening,
        [
            vec![
                IpAddr::from(Ipv4Addr::LOCALHOST),
                IpAddr::from(Ipv6Addr::LOCALHOST)
            ],
            vec![IpAddr::from(Ipv4Addr::LOCALHOST)],
        ]
    );
    assert!(doh.iter().all(|e| e.dohpath.as_deref() == Some("/q{?dns}")));
    assert!(
        endpoints.iter().all(|e| !e.ohttp),
        "ohttp is announced only with the gateway on"
    );

    let dot: Vec<_> = endpoints.iter().filter(|e| e.alpn == ["dot"]).collect();
    assert_eq!(dot.len(), 1);
    assert_eq!(dot[0].port, 853);
    assert!(dot[0].dohpath.is_none(), "DoT에는 dohpath가 없습니다");

    assert!(
        endpoints.iter().all(|e| e.priority != 0),
        "우선순위 0은 별칭 형식이라 승격 안내로 쓸 수 없습니다"
    );
    assert!(
        doh[0].priority < dot[0].priority,
        "지원 폭이 넓은 전송을 먼저 권합니다"
    );

    // DNSCrypt has no ALPN for SVCB.
    cfg.listen_dnscrypt = vec!["127.0.0.1:5443".parse().unwrap()];
    assert_eq!(announced(&cfg).len(), endpoints.len());

    cfg.ohttp_gateway = true;
    cfg.listen_doh3 = vec!["127.0.0.1:443".parse().unwrap()];
    for endpoint in announced(&cfg) {
        assert_eq!(endpoint.ohttp, endpoint.alpn != ["dot"], "{endpoint:?}");
    }
}
