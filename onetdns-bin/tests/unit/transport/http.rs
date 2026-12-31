use std::net::Ipv4Addr;

use onetdns_proto::{Message, Name, RData, Record, Soa};

use super::*;
use onetdns_forward::odoh::{PublicConfig, TargetKey};
use onetdns_tls::hpke::PrivateKey;

fn freshness_of(message: &Message) -> u32 {
    http_freshness_secs(&message.try_encode().unwrap())
}

fn soa(minimum: u32) -> RData {
    RData::Soa(Box::new(Soa {
        mname: Name::from_str("ns.example.com").unwrap(),
        rname: Name::from_str("hostmaster.example.com").unwrap(),
        serial: 1,
        refresh: 7200,
        retry: 3600,
        expire: 1_209_600,
        minimum,
    }))
}

#[test]
fn http_freshness_never_outlives_the_dns_answer() {
    let name = Name::from_str("host.example.com").unwrap();

    let mut positive = Message::default();
    positive.answers.push(Record::new(
        name.clone(),
        900,
        RData::A(Ipv4Addr::new(192, 0, 2, 1)),
    ));
    positive.answers.push(Record::new(
        name.clone(),
        120,
        RData::A(Ipv4Addr::new(192, 0, 2, 2)),
    ));
    assert_eq!(freshness_of(&positive), 120, "답변부 최소 TTL");

    let mut negative = Message::default();
    negative
        .authorities
        .push(Record::new(name.clone(), 3600, soa(300)));
    assert_eq!(freshness_of(&negative), 300, "SOA MINIMUM을 넘지 못한다");

    let mut shorter_soa_ttl = Message::default();
    shorter_soa_ttl
        .authorities
        .push(Record::new(name.clone(), 60, soa(300)));
    assert_eq!(freshness_of(&shorter_soa_ttl), 60);

    let mut beside_ns = negative.clone();
    let ns = RData::Ns(name.clone());
    beside_ns.authorities.push(Record::new(name.clone(), 5, ns));
    assert_eq!(
        freshness_of(&beside_ns),
        300,
        "NS 는 부정 응답의 수명이 아니다"
    );

    let mut behind_alias = Message::default();
    behind_alias.answers.push(Record::new(
        name.clone(),
        120,
        RData::Cname(Name::from_str("gone.example.com").unwrap()),
    ));
    behind_alias
        .authorities
        .push(Record::new(name, 3600, soa(5)));
    assert_eq!(
        freshness_of(&behind_alias),
        5,
        "별칭 뒤 부정 응답도 SOA MINIMUM 을 넘지 못한다"
    );

    assert_eq!(
        freshness_of(&Message::default()),
        0,
        "근거가 없으면 신선하다고 말하지 않는다"
    );
}

#[test]
fn a_web_request_that_ends_without_an_answer_ends_its_stream() {
    let peer = SocketAddr::from(([192, 0, 2, 9], 4000));
    let (tell, told) = mpsc::channel();
    drop(tell);
    let answer = Envelope::Web(told).seal(&[], peer);
    assert!(matches!(answer, AppResponse::Reset));
}

#[test]
fn a_kept_query_goes_only_to_the_stream_it_came_on() {
    let target = TargetKey::new(PrivateKey::generate());
    let config = PublicConfig::from_configs(&target.configs()).unwrap();
    let query = crate::testing::query(7, "kept.test");
    let (message, _) = config.seal_query(&query).unwrap();
    for (asks, found) in [(4, true), (8, false)] {
        let peer = SocketAddr::from(([192, 0, 2, 9], 4000));
        let Ok(opened) = Sealed::Odoh(&target, &message).open("/dns-query", peer) else {
            panic!("질의를 열지 못했습니다");
        };
        let mut kept = Kept::default();
        kept.keep(4, opened);
        assert!(kept.held() >= size_of::<(u32, Opened)>() + query.len());
        let taken = kept.take(asks).map(|opened| opened.query.to_vec());
        assert_eq!(taken, found.then(|| query.clone()));
        assert_eq!(kept.held(), 0);
    }
}
