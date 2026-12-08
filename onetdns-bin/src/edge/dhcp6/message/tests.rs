use super::*;
use crate::edge::dhcp6::testing::{empty_ia_na, solicit};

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
fn a_request_is_read_from_its_datagram() {
    let mut message = solicit(b"client-duid", [9, 9, 9, 9]);
    message.options.push(empty_ia_na([8, 8, 8, 8]));
    let wire = message.encode();
    let request = Request::parse(&wire).unwrap();
    assert!(request.kind == Kind::Solicit);
    assert_eq!(request.txid, [1, 2, 3]);
    assert_eq!(request.client_id, Some(b"client-duid".as_slice()));
    assert_eq!(request.server_id, None);
    let iaids: Vec<_> = request.ias().map(|ia| ia.iaid).collect();
    assert_eq!(iaids, [[9; 4], [8; 4]]);
    assert_eq!(request.ia_count, 2);
}

#[test]
fn duplicate_singleton_flood_is_rejected_during_parse() {
    assert!(Request::parse(&singleton_identifier_flood_wire(OPT_CLIENT_ID, 8_000)).is_none());
    assert!(Request::parse(&singleton_identifier_flood_wire(OPT_SERVER_ID, 8_000)).is_none());
}

#[test]
/// Enforced on the wire: 2-byte type and 1 to 128 identifier bytes.
fn duid_wire_length_is_bounded_before_state_changes() {
    let accepted = |len: usize| Request::parse(&solicit(&vec![0; len], [0; 4]).encode()).is_some();
    assert!(!accepted(2));
    assert!(accepted(3));
    assert!(accepted(MAX_DUID_LEN));
    assert!(!accepted(MAX_DUID_LEN + 1));
}

#[test]
fn an_oversized_datagram_is_rejected() {
    let mut message = solicit(b"padded", [0, 0, 0, 1]);
    let filler = MAX_STANDARD_IPV6_UDP_PAYLOAD - message.encode().len() - 4;
    message.options.push((65_000, vec![0; filler]));
    assert!(Request::parse(&message.encode()).is_some());
    message.options[2].1.push(0);
    assert_eq!(message.encode().len(), DHCP6_RECV_CAPACITY);
    assert!(Request::parse(&message.encode()).is_none());
}

#[test]
#[ignore = "마이크로벤치: cargo test -p onetdns --release bench_dhcp6_request_parse -- --ignored --nocapture"]
/// The largest datagrams of options to ignore, and of IAs whose IAIDs must differ.
fn bench_dhcp6_request_parse() {
    const OPS: usize = 64;
    let mut unknown = solicit(b"unknown-flood", [0, 0, 0, 1]);
    unknown
        .options
        .extend((0..16_000).map(|_| (65_000, Vec::new())));
    let mut ias = solicit(b"many-ias", [0; 4]);
    ias.options
        .extend((1..1_400u32).map(|iaid| empty_ia_na(iaid.to_be_bytes())));

    for (name, message) in [("unknown", unknown), ("ias", ias)] {
        let wire = message.encode();
        for round in 1..=6 {
            let started = std::time::Instant::now();
            for _ in 0..OPS {
                let request = Request::parse(std::hint::black_box(&wire)).unwrap();
                std::hint::black_box(request);
            }
            let ns_per_parse = started.elapsed().as_nanos() / OPS as u128;
            println!("dhcp6_parse {name} round={round} ns_per_parse={ns_per_parse}");
        }
    }
}

#[test]
/// However often it comes, and a malformed one is ignored rather than refused.
fn oro_is_reduced_to_the_dnr_request() {
    let wants_dnr = |oro: &[u8], times: usize| {
        let mut message = solicit(b"oro-client", [0, 0, 0, 1]);
        message
            .options
            .extend((0..times).map(|_| (OPT_ORO, oro.to_vec())));
        Request::parse(&message.encode())
            .expect("잘못된 ORO가 있어도 메시지는 받음")
            .wants_dnr
    };
    assert!(wants_dnr(&[0, 23, 0, 144], 1));
    assert!(wants_dnr(&[0, 23, 0, 144], 1_000));
    assert!(!wants_dnr(&[0, 23], 1));
    assert!(!wants_dnr(&[0, 144, 0], 1));
}

#[test]
/// Accepting the front part would let a truncated request through.
fn malformed_option_is_rejected_instead_of_partially_applied() {
    let encoded = solicit(b"client-duid", [9, 9, 9, 9]).encode();

    let mut truncated = encoded.clone();
    truncated.pop();
    assert!(Request::parse(&truncated).is_none());

    let mut trailing = encoded;
    trailing.push(0xff);
    assert!(Request::parse(&trailing).is_none());
}

#[test]
fn parse_never_panics_on_malformed_bytes() {
    use onetdns_core::fuzz::{havoc, Rng};

    let seed = solicit(b"client-duid", [9, 9, 9, 9]).encode();
    let mut rng = Rng::new(0x6D0C_F00D_9876_5432);
    for i in 0..20_000u32 {
        let bytes = if i % 3 == 0 {
            rng.rand_bytes(300)
        } else {
            havoc(&mut rng, &seed)
        };
        if let Some(request) = Request::parse(&bytes) {
            assert_eq!(request.ias().count(), request.ia_count);
            for ia in request.ias() {
                let _ = ia.addresses().count();
            }
        }
    }
}
