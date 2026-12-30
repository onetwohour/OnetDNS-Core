use super::*;
use crate::testing::test_key;

#[test]
fn parse_roundtrips() {
    let (_, key) = test_key();
    let raw = key.rdata_bytes();
    assert_eq!(Dnskey::parse(&raw), Some(key.clone()));

    assert_ne!(key.key_tag(), 0);

    let mut raw = Vec::new();
    raw.extend_from_slice(&1u16.to_be_bytes());
    raw.push(15);
    raw.push(2);
    raw.extend_from_slice(&3600u32.to_be_bytes());
    raw.extend_from_slice(&100u32.to_be_bytes());
    raw.extend_from_slice(&50u32.to_be_bytes());
    raw.extend_from_slice(&0xABCDu16.to_be_bytes());
    Name::from_str("example.com")
        .unwrap()
        .push_canonical_key(&mut raw);
    raw.extend_from_slice(&[0xDE, 0xAD]);
    let sig = Rrsig::parse(&raw).unwrap();
    assert_eq!(sig.type_covered, 1);
    assert_eq!(sig.key_tag, 0xABCD);
    assert_eq!(sig.signer.to_ascii_lower(), "example.com");
    assert_eq!(sig.signature, vec![0xDE, 0xAD]);

    let mut dsraw = Vec::new();
    dsraw.extend_from_slice(&0x1234u16.to_be_bytes());
    dsraw.push(15);
    dsraw.push(2);
    dsraw.extend_from_slice(&[1, 2, 3, 4]);
    let ds = Ds::parse(&dsraw).unwrap();
    assert_eq!(ds.key_tag, 0x1234);
    assert_eq!(ds.digest, vec![1, 2, 3, 4]);
}

#[test]
fn a_signature_lives_until_its_original_ttl_or_expiry() {
    let now = u32::MAX - 10;
    let signature = |original_ttl, expiration| Rrsig {
        type_covered: 1,
        algorithm: 13,
        labels: 1,
        original_ttl,
        expiration,
        inception: 0,
        key_tag: 1,
        signer: Name::root(),
        signature: Vec::new(),
    };
    assert_eq!(signature(60, now.wrapping_add(300)).lifetime(now), 60);
    assert_eq!(signature(3600, now.wrapping_add(300)).lifetime(now), 300);
    assert_eq!(
        signature(3600, now - 1).lifetime(now),
        0,
        "만료된 서명이 수명을 남겼습니다"
    );
}
