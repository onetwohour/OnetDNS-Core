use super::*;
use onetdns_core::BlockResponse;

use crate::engine::testing::{engine_with, name};
use crate::engine::EngineParts;

#[test]
fn rpz_ip_verdict_matches_answer_ip() {
    let mut parts = EngineParts::default();
    parts.rpz_ip.push(RpzIpRule::new(
        "203.0.113.0/24".parse().unwrap(),
        FilterVerdict::Block(BlockResponse::NxDomain),
    ));
    let eng = engine_with(parts);
    assert!(eng.has_rpz_ip());
    assert!(eng.rpz_ip_verdict("203.0.113.5".parse().unwrap()).is_some());
    assert!(eng.rpz_ip_verdict("8.8.8.8".parse().unwrap()).is_none());
}

#[test]
fn rpz_ns_verdict_matches_name_and_ip() {
    let mut parts = EngineParts::default();
    parts.rpz_nsdname.push(
        RpzNameRule::new(
            "evil-ns.example",
            FilterVerdict::Block(BlockResponse::NxDomain),
        )
        .unwrap(),
    );
    parts.rpz_nsip.push(RpzIpRule::new(
        "192.0.2.0/24".parse().unwrap(),
        FilterVerdict::Block(BlockResponse::NxDomain),
    ));
    let eng = engine_with(parts);
    assert!(eng.has_rpz_ns());

    let ns = vec![name("a.evil-ns.example.")];
    assert!(eng.rpz_ns_verdict(&ns, &[]).is_some());

    assert!(eng
        .rpz_ns_verdict(&[], &["192.0.2.50".parse().unwrap()])
        .is_some());

    assert!(eng
        .rpz_ns_verdict(&[name("good.example.")], &["8.8.8.8".parse().unwrap()])
        .is_none());
}

#[test]
fn rpz_nsdname_preserves_raw_name_octets() {
    let mut parts = EngineParts::default();
    parts
        .rpz_nsdname
        .push(RpzNameRule::new("�", FilterVerdict::Block(BlockResponse::NxDomain)).unwrap());
    let eng = engine_with(parts);
    let configured = Name::from_str("�").unwrap();
    let raw = Name::from_labels(vec![vec![0xff]]).unwrap();

    assert!(eng.rpz_ns_verdict(&[configured], &[]).is_some());
    assert!(eng.rpz_ns_verdict(&[raw], &[]).is_none());
}

#[test]
fn rpz_ns_verdict_uses_global_most_specific_rule() {
    let mut parts = EngineParts::default();
    parts.rpz_nsip.push(RpzIpRule::new(
        "192.0.0.0/8".parse().unwrap(),
        FilterVerdict::Block(BlockResponse::NxDomain),
    ));
    parts.rpz_nsip.push(RpzIpRule::new(
        "192.0.2.0/24".parse().unwrap(),
        FilterVerdict::Block(BlockResponse::Refused),
    ));
    parts
        .rpz_nsdname
        .push(RpzNameRule::new("example", FilterVerdict::Block(BlockResponse::NxDomain)).unwrap());
    parts.rpz_nsdname.push(
        RpzNameRule::new("evil.example", FilterVerdict::Block(BlockResponse::Refused)).unwrap(),
    );
    let eng = engine_with(parts);

    assert!(matches!(
        eng.rpz_ns_verdict(
            &[],
            &["192.1.1.1".parse().unwrap(), "192.0.2.9".parse().unwrap()]
        ),
        Some(FilterVerdict::Block(BlockResponse::Refused))
    ));
    assert!(matches!(
        eng.rpz_ns_verdict(&[name("ns.example."), name("a.evil.example.")], &[]),
        Some(FilterVerdict::Block(BlockResponse::Refused))
    ));
}
