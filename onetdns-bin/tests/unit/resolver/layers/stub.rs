use super::*;
use crate::resolver::layers::testing::*;
use std::sync::Arc;

use onetdns_proto::{RecordType, ResponseCode};

use crate::native::Resolver;

#[test]
fn stub_routes_matching_suffix() {
    let inner = Mock::new(1, ResponseCode::NoError.0);
    let stub = Mock::new(9, ResponseCode::NoError.0);
    let layer = StubLayer::new(
        inner.clone(),
        vec![(
            "corp.internal".to_string(),
            stub.clone() as Arc<dyn Resolver>,
        )],
    )
    .unwrap();

    let r1 = layer
        .resolve(&query("host.corp.internal", RecordType::A))
        .unwrap();
    assert_eq!(r1.answers[0].ttl, 9);

    let r2 = layer.resolve(&query("example.com", RecordType::A)).unwrap();
    assert_eq!(r2.answers[0].ttl, 1);
}

#[test]
fn the_longest_stub_zone_wins_and_a_repeated_one_is_rejected() {
    let inner = Mock::new(1, ResponseCode::NoError.0);
    let zone = |ttl| Mock::new(ttl, ResponseCode::NoError.0) as Arc<dyn Resolver>;
    let layer = StubLayer::new(
        inner.clone(),
        vec![
            ("internal".to_string(), zone(7)),
            ("Corp.internal".to_string(), zone(9)),
        ],
    )
    .unwrap();
    let ttl = |name| layer.resolve(&query(name, RecordType::A)).unwrap().answers[0].ttl;
    assert_eq!(ttl("host.CORP.internal"), 9);
    assert_eq!(ttl("other.internal"), 7);
    assert_eq!(ttl("internal.example"), 1);

    let repeated = StubLayer::new(
        inner,
        vec![
            ("corp.internal".to_string(), zone(7)),
            ("CORP.internal.".to_string(), zone(9)),
        ],
    );
    assert_eq!(
        repeated.err().as_deref(),
        Some("Duplicate stub zone name: CORP.internal.")
    );
}
