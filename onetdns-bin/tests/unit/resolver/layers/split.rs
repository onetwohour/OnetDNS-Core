use super::*;
use crate::resolver::layers::testing::*;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use onetdns_proto::{RData, Record, RecordType, ResponseCode};

use crate::resolver::layers::local_address::{LocalAddressLayer, LocalAddressTable};

#[test]
fn the_longest_listed_suffix_picks_the_route() {
    let fwd = Mock::new(3, ResponseCode::NoError.0);
    let rec = Mock::new(4, ResponseCode::NoError.0);
    let split = SplitResolver::new(
        fwd,
        rec,
        Route::Forward,
        &["corp.internal".to_string(), "CORP.internal.".to_string()],
        &["public.corp.internal".to_string()],
    )
    .expect("한 목록 안의 반복은 오류가 아닙니다");
    let ttl = |name| split.resolve(&query(name, RecordType::A)).unwrap().answers[0].ttl;
    assert_eq!(ttl("db.corp.internal"), 4);
    assert_eq!(ttl("www.Public.corp.internal"), 3);
    assert_eq!(ttl("example.com"), 3);
}

#[test]
fn split_local_and_routing() {
    let fwd = Mock::new(3, ResponseCode::NoError.0);
    let rec = Mock::new(4, ResponseCode::NoError.0);
    let local_ttl = Arc::new(AtomicU32::new(17));
    let split = SplitResolver::new(
        fwd.clone(),
        rec.clone(),
        Route::Forward,
        &["corp.internal".to_string()],
        &[],
    )
    .unwrap();
    let cached = crate::cache::CacheLayer::new(Arc::new(split), 8, 1, 0, 3_600, 0, 3_600);
    let addresses = Arc::new(
        LocalAddressTable::new(
            &[("router.lan".to_string(), Ipv4Addr::new(192, 168, 0, 1))],
            &[],
            local_ttl.clone(),
        )
        .unwrap(),
    );
    let split = LocalAddressLayer::new(Arc::new(cached), addresses, None);

    let r0 = split.resolve(&query("router.lan", RecordType::A)).unwrap();
    match &r0.answers[0].rdata {
        RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(192, 168, 0, 1)),
        _ => panic!("로컬 A 기대"),
    }
    assert_eq!(r0.answers[0].ttl, 17, "설정한 로컬 TTL");
    local_ttl.store(23, Ordering::Release);
    assert_eq!(
        split
            .resolve(&query("router.lan", RecordType::A))
            .unwrap()
            .answers[0]
            .ttl,
        23,
        "응답 캐시가 있어도 핫 적용한 로컬 TTL"
    );
    local_ttl.store(0, Ordering::Release);
    assert_eq!(
        split
            .resolve(&query("router.lan", RecordType::A))
            .unwrap()
            .answers[0]
            .ttl,
        0,
        "TTL 0을 숨은 하한 없이 보존"
    );
    local_ttl.store(u32::MAX, Ordering::Release);
    assert_eq!(
        split
            .resolve(&query("router.lan", RecordType::A))
            .unwrap()
            .answers[0]
            .ttl,
        u32::MAX,
        "TTL 상한값을 잘라내지 않음"
    );
    let nodata = split
        .resolve(&query("router.lan", RecordType::TXT))
        .unwrap();
    assert!(nodata.answers.is_empty());
    assert!(
        matches!(
            nodata.authorities.as_slice(),
            [Record {
                ttl: u32::MAX,
                rdata: RData::Soa(soa),
                ..
            }] if soa.minimum == u32::MAX
        ),
        "등록된 로컬 이름의 다른 타입은 SOA가 증명하는 NODATA"
    );

    let r1 = split
        .resolve(&query("host.corp.internal", RecordType::A))
        .unwrap();
    assert_eq!(r1.answers[0].ttl, 4, "recurse로 라우팅");

    let r2 = split.resolve(&query("example.com", RecordType::A)).unwrap();
    assert_eq!(r2.answers[0].ttl, 3, "기본 forward");
}
