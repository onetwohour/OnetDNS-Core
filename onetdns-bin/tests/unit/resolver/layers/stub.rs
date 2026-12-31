use super::*;
use crate::resolver::layers::testing::*;

use onetdns_proto::{RecordType, ResponseCode};

use crate::native::backend::Resolver;

#[test]
fn stub_routes_matching_suffix() {
    let inner = Mock::new(1, ResponseCode::NoError.0);
    let stub = Mock::new(9, ResponseCode::NoError.0);
    let stubs = StubLayer::new(vec![("corp.internal".to_string(), zone_over(stub))]);
    let layer = over(inner, stubs.unwrap());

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
    let zone = |ttl| zone_over(Mock::new(ttl, ResponseCode::NoError.0));
    let stubs = StubLayer::new(vec![
        ("internal".to_string(), zone(7)),
        ("Corp.internal".to_string(), zone(9)),
    ]);
    let layer = over(inner, stubs.unwrap());
    let ttl = |name| layer.resolve(&query(name, RecordType::A)).unwrap().answers[0].ttl;
    assert_eq!(ttl("host.CORP.internal"), 9);
    assert_eq!(ttl("other.internal"), 7);
    assert_eq!(ttl("internal.example"), 1);

    let repeated = StubLayer::new(vec![
        ("corp.internal".to_string(), zone(7)),
        ("CORP.internal.".to_string(), zone(9)),
    ]);
    assert_eq!(
        repeated.err().as_deref(),
        Some("Duplicate stub zone name: CORP.internal.")
    );
}
