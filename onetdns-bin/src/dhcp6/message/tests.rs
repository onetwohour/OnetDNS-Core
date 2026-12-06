use super::*;
use crate::dhcp6::testing::{solicit, unknown_option_flood_wire};

/// Repeats a singleton identifier to fill a standard datagram.
fn singleton_identifier_flood_wire(code: u16, count: usize) -> Vec<u8> {
    let mut wire = solicit(b"singleton-flood", [0, 0, 0, 1]).encode();
    for _ in 0..count {
        wire.extend_from_slice(&code.to_be_bytes());
        wire.extend_from_slice(&3u16.to_be_bytes());
        wire.extend_from_slice(&[0, 1, 2]);
    }
    assert!(wire.len() <= MAX_STANDARD_IPV6_UDP_PAYLOAD);
    wire
}

#[test]
fn wire_roundtrip() {
    let m = solicit(b"client-duid", [9, 9, 9, 9]);
    let back = Dhcp6Message::parse(&m.encode()).unwrap();
    assert_eq!(back.msg_type, SOLICIT);
    assert_eq!(back.txid, [1, 2, 3]);
    assert_eq!(back.option(OPT_CLIENT_ID), Some(b"client-duid".as_slice()));
}

#[test]
/// The parser stops before owning thousands of Vecs.
fn duplicate_singleton_flood_is_rejected_during_parse() {
    assert!(Dhcp6Message::parse(&singleton_identifier_flood_wire(OPT_CLIENT_ID, 8_000)).is_none());
    assert!(Dhcp6Message::parse(&singleton_identifier_flood_wire(OPT_SERVER_ID, 8_000)).is_none());
}

#[test]
/// Enforced on the wire: 2-byte type and 1 to 128 identifier bytes.
fn duid_wire_length_is_bounded_before_state_changes() {
    assert!(Dhcp6Message::parse(&solicit(&[0; 2], [0; 4]).encode()).is_none());
    assert!(Dhcp6Message::parse(&solicit(&[0; 3], [0; 4]).encode()).is_some());
    assert!(Dhcp6Message::parse(&solicit(&[0; MAX_DUID_LEN], [0; 4]).encode()).is_some());
    assert!(Dhcp6Message::parse(&solicit(&[0; MAX_DUID_LEN + 1], [0; 4]).encode()).is_none());
}

#[test]
/// IA counts no response could carry are rejected in the parser, at bounded cost.
fn impossible_ia_count_is_rejected_during_parse() {
    let absolute_response_capacity =
        (MAX_STANDARD_IPV6_UDP_PAYLOAD - 4) / IA_NA_ADDRESS_RESPONSE_WIRE_LEN;
    let mut wire = vec![SOLICIT, 1, 2, 3];
    for iaid in 0..=absolute_response_capacity as u32 {
        wire.extend_from_slice(&OPT_IA_NA.to_be_bytes());
        wire.extend_from_slice(&12u16.to_be_bytes());
        wire.extend_from_slice(&iaid.to_be_bytes());
        wire.extend_from_slice(&[0; 8]);
    }
    assert!(wire.len() <= MAX_STANDARD_IPV6_UDP_PAYLOAD);

    assert!(Dhcp6Message::parse(&wire).is_none());
}

#[test]
#[ignore = "마이크로벤치: cargo test -p onetdns --release bench_dhcp6_unknown_option_flood_parse -- --ignored --nocapture"]
fn bench_dhcp6_unknown_option_flood_parse() {
    const OPS: usize = 64;
    const ROUNDS: usize = 6;
    let wire = unknown_option_flood_wire(16_000);

    for round in 0..ROUNDS {
        let started = std::time::Instant::now();
        for _ in 0..OPS {
            let parsed = Dhcp6Message::parse(std::hint::black_box(&wire)).unwrap();
            std::hint::black_box(parsed);
        }
        let ns_per_parse = started.elapsed().as_nanos() / OPS as u128;
        println!(
            "dhcp6_unknown_flood round={} ns_per_parse={ns_per_parse}",
            round + 1
        );
    }
}

#[test]
/// An ORO is kept only as whether it asks for DNR, so repeating it allocates nothing more, and
/// a malformed one is ignored rather than refused.
fn oro_is_reduced_to_the_dnr_request() {
    let mut wire = solicit(b"oro-flood", [0, 0, 0, 1]).encode();
    for _ in 0..1_000 {
        wire.extend_from_slice(&[0, 6, 0, 4, 0, 23, 0, 144]);
    }
    let parsed = Dhcp6Message::parse(&wire).unwrap();
    assert_eq!(parsed.options.len(), 3);
    assert_eq!(parsed.option(OPT_ORO), Some(&[0, 144][..]));

    let mut odd = solicit(b"oro-odd", [0, 0, 0, 1]).encode();
    odd.extend_from_slice(&[0, 6, 0, 3, 0, 144, 0]);
    let parsed = Dhcp6Message::parse(&odd).expect("잘못된 ORO가 있어도 메시지는 받음");
    assert!(parsed.option(OPT_ORO).is_none());
}

#[test]
/// Accepting the front part would let a truncated request through.
fn malformed_option_is_rejected_instead_of_partially_applied() {
    let encoded = solicit(b"client-duid", [9, 9, 9, 9]).encode();

    let mut truncated = encoded.clone();
    truncated.pop();
    assert!(Dhcp6Message::parse(&truncated).is_none());

    let mut trailing = encoded;
    trailing.push(0xff);
    assert!(Dhcp6Message::parse(&trailing).is_none());
}

#[test]
fn parse_never_panics_on_malformed_bytes() {
    use crate::fuzzutil::{havoc, Rng};

    let seed = solicit(b"client-duid", [9, 9, 9, 9]).encode();
    let mut rng = Rng::new(0x6D0C_F00D_9876_5432);
    for i in 0..20_000u32 {
        let bytes = if i % 3 == 0 {
            rng.rand_bytes(300)
        } else {
            havoc(&mut rng, &seed)
        };
        let _ = Dhcp6Message::parse(&bytes);
    }
}
