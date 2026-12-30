use crate::resolver::layers::testing::*;
use std::net::Ipv4Addr;
use std::sync::atomic::AtomicU32;
use std::sync::Arc;

use onetdns_proto::{Message, Name, RData, RecordType, ResponseCode};

use crate::native::Resolver;
use crate::resolver::layers::ipset::IpsetLayer;
use crate::resolver::layers::local_address::{LocalAddressLayer, LocalAddressTable};
use crate::resolver::layers::split::{Route, SplitResolver};
use crate::resolver::layers::stub::StubLayer;

#[test]
fn configured_route_names_cannot_disappear_or_conflict() {
    let forward = Mock::new(1, ResponseCode::NoError.0) as Arc<dyn Resolver>;
    let recurse = Mock::new(2, ResponseCode::NoError.0) as Arc<dyn Resolver>;

    assert!(StubLayer::new(
        forward.clone(),
        vec![("bad..stub".to_string(), recurse.clone())],
    )
    .is_err());
    assert!(SplitResolver::new(
        forward.clone(),
        recurse.clone(),
        Route::Forward,
        &["bad..recurse".to_string()],
        &[],
    )
    .is_err());
    assert!(SplitResolver::new(
        forward.clone(),
        recurse.clone(),
        Route::Forward,
        &["same.example".to_string()],
        &["same.example.".to_string()],
    )
    .is_err());
    assert!(LocalAddressTable::new(
        &[("bad..local".to_string(), Ipv4Addr::new(192, 0, 2, 1))],
        &[],
        Arc::new(AtomicU32::new(300)),
    )
    .is_err());
    assert!(IpsetLayer::new(
        forward,
        Some("v4set".to_string()),
        None,
        &["bad..ipset".to_string()],
    )
    .is_err());
}

#[test]
fn stub_and_split_routing_preserve_raw_name_octets() {
    let inner = Mock::new(1, ResponseCode::NoError.0);
    let routed = Mock::new(9, ResponseCode::NoError.0);
    let replacement = "�".to_string();
    let valid = Name::from_str(&replacement).unwrap();
    let invalid = Name::from_labels(vec![vec![0xff]]).unwrap();

    let stub = StubLayer::new(
        inner.clone(),
        vec![(replacement.clone(), routed.clone() as Arc<dyn Resolver>)],
    )
    .unwrap();
    let request = |name| Message::query(1, name, RecordType::A);
    assert_eq!(
        stub.resolve(&request(valid.clone())).unwrap().answers[0].ttl,
        9
    );
    assert_eq!(
        stub.resolve(&request(invalid.clone())).unwrap().answers[0].ttl,
        1
    );

    let split = SplitResolver::new(
        inner,
        routed,
        Route::Forward,
        std::slice::from_ref(&replacement),
        &[],
    )
    .unwrap();
    let addresses = Arc::new(
        LocalAddressTable::new(
            &[(replacement.clone(), Ipv4Addr::new(192, 0, 2, 1))],
            &[],
            Arc::new(AtomicU32::new(300)),
        )
        .unwrap(),
    );
    let split = LocalAddressLayer::new(Arc::new(split), addresses, None);
    assert!(matches!(
        split.resolve(&request(valid)).unwrap().answers[0].rdata,
        RData::A(ip) if ip == Ipv4Addr::new(192, 0, 2, 1)
    ));
    assert_eq!(
        split.resolve(&request(invalid)).unwrap().answers[0].ttl,
        1,
        "invalid UTF-8 label must not collide with configured U+FFFD"
    );
}
