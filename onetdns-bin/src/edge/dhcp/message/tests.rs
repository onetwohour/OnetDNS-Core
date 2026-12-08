use super::*;
use crate::edge::dhcp::testing::{discover, with_client_id};

#[test]
fn client_identifier_requires_type_and_value() {
    let mut req = discover([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 1]);
    req.options.push((OPT_CLIENT_ID, vec![1]));
    assert!(DhcpMessage::parse(&req.encode()).is_none());

    let valid = with_client_id(discover([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 1]), &[7; 255]);
    assert_eq!(valid.option(OPT_CLIENT_ID).map(<[u8]>::len), Some(255));

    let mut too_long = discover([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 1]);
    too_long.options.push((OPT_CLIENT_ID, vec![7; 128]));
    too_long.options.push((OPT_CLIENT_ID, vec![8; 128]));
    assert!(DhcpMessage::parse(&too_long.encode()).is_none());
}

#[test]
fn wire_roundtrip() {
    let m = discover([0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]);
    let back = DhcpMessage::parse(&m.encode()).unwrap();
    assert_eq!(back.xid, 0x1234);
    assert_eq!(back.chaddr, [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]);
    assert_eq!(back.msg_type(), Some(DISCOVER));
}

#[test]
fn receive_capacity_covers_tail_option_validation() {
    assert_eq!(MAX_STANDARD_IPV4_UDP_PAYLOAD, 65_507);
    assert_eq!(DHCP4_RECV_CAPACITY, 65_508);
    assert_eq!(standard_dhcp4_datagram_len(65_507), Some(65_507));
    assert_eq!(standard_dhcp4_datagram_len(65_508), None);

    let mut wire = discover([1, 2, 3, 4, 5, 6]).encode();
    assert_eq!(wire.pop(), Some(OPT_END));
    wire.extend_from_slice(&[200, 1, 0]);
    while wire.len() < 1_500 {
        wire.extend_from_slice(&[200, 0]);
    }
    assert_eq!(wire.len(), 1_500);

    wire.extend_from_slice(&[OPT_MSG_TYPE, 1, REQUEST, OPT_END]);
    assert!(DhcpMessage::parse(&wire[..1_500]).is_none());
    assert!(DhcpMessage::parse(&wire).is_none());
}

#[test]
fn unknown_option_flood_is_ignored_without_storage_amplification() {
    let mut wire = discover([1, 2, 3, 4, 5, 6]).encode();
    assert_eq!(wire.pop(), Some(OPT_END));
    while wire.len() + 3 < MAX_STANDARD_IPV4_UDP_PAYLOAD {
        wire.extend_from_slice(&[200, 1, 0]);
    }
    while wire.len() + 1 < MAX_STANDARD_IPV4_UDP_PAYLOAD {
        wire.push(0);
    }
    wire.push(OPT_END);
    assert_eq!(wire.len(), MAX_STANDARD_IPV4_UDP_PAYLOAD);

    let parsed = DhcpMessage::parse(&wire).unwrap();
    assert_eq!(parsed.options.len(), 1);
    assert_eq!(parsed.msg_type(), Some(DISCOVER));

    wire.push(0);
    assert!(DhcpMessage::parse(&wire).is_none());
}

#[test]
#[ignore = "마이크로벤치: cargo test -p onetdns --release bench_dhcp4_unknown_option_flood_parse -- --ignored --nocapture"]
/// Measures validating a 64 KiB unknown-option flood without keeping it.
fn bench_dhcp4_unknown_option_flood_parse() {
    const OPS: usize = 64;
    const ROUNDS: usize = 12;
    let mut wire = discover([1, 2, 3, 4, 5, 6]).encode();
    assert_eq!(wire.pop(), Some(OPT_END));
    while wire.len() + 3 < MAX_STANDARD_IPV4_UDP_PAYLOAD {
        wire.extend_from_slice(&[200, 1, 0]);
    }
    while wire.len() + 1 < MAX_STANDARD_IPV4_UDP_PAYLOAD {
        wire.push(0);
    }
    wire.push(OPT_END);

    for round in 0..ROUNDS {
        let started = std::time::Instant::now();
        for _ in 0..OPS {
            let parsed = DhcpMessage::parse(std::hint::black_box(&wire)).unwrap();
            assert_eq!(parsed.options.len(), 1);
            std::hint::black_box(parsed);
        }
        let ns_per_parse = started.elapsed().as_nanos() / OPS as u128;
        println!(
            "dhcp4_unknown_flood round={} ns_per_parse={ns_per_parse}",
            round + 1
        );
    }
}

#[test]
fn split_options_are_concatenated_in_aggregate_buffer_order() {
    const OPT_OVERLOAD_CODE: u8 = 52;

    let mut wire = discover([1, 2, 3, 4, 5, 6]).encode();
    assert_eq!(wire.pop(), Some(OPT_END));
    wire.extend_from_slice(&[OPT_HOSTNAME, 5]);
    wire.extend_from_slice(b"alpha");
    wire.extend_from_slice(&[OPT_OVERLOAD_CODE, 1, 3, OPT_END]);

    wire[108..113].copy_from_slice(&[OPT_HOSTNAME, 1, b'-', OPT_END, 0]);
    wire[44..51].copy_from_slice(&[OPT_HOSTNAME, 4, b'h', b'o', b's', b't', OPT_END]);

    let parsed = DhcpMessage::parse(&wire).unwrap();
    assert_eq!(parsed.hostname().as_deref(), Some("alpha-host"));
    assert_eq!(parsed.options.len(), 2);

    let mut split_controls = discover([1, 2, 3, 4, 5, 6]);
    split_controls.options = vec![
        (OPT_MSG_TYPE, Vec::new()),
        (OPT_MSG_TYPE, vec![DISCOVER]),
        (OPT_REQUESTED_IP, vec![192, 168]),
        (OPT_REQUESTED_IP, vec![1, 100]),
    ];
    let parsed = DhcpMessage::parse(&split_controls.encode()).unwrap();
    assert_eq!(parsed.msg_type(), Some(DISCOVER));
    assert_eq!(
        parsed.option(OPT_REQUESTED_IP).and_then(opt_ipv4),
        Some(Ipv4Addr::new(192, 168, 1, 100))
    );
    assert_eq!(parsed.options.len(), 2);
}

#[test]
fn consumed_option_lengths_are_validated_after_concatenation() {
    for options in [
        vec![(OPT_MSG_TYPE, vec![DISCOVER, REQUEST])],
        vec![
            (OPT_MSG_TYPE, vec![REQUEST]),
            (OPT_REQUESTED_IP, vec![192, 168, 1, 100, 0]),
        ],
        vec![
            (OPT_MSG_TYPE, vec![REQUEST]),
            (OPT_SERVER_ID, vec![192, 168, 1, 1, 0]),
        ],
        vec![(OPT_MSG_TYPE, vec![DISCOVER]), (OPT_HOSTNAME, Vec::new())],
    ] {
        let mut message = discover([1, 2, 3, 4, 5, 6]);
        message.options = options;
        assert!(DhcpMessage::parse(&message.encode()).is_none());
    }

    let mut split_type = discover([1, 2, 3, 4, 5, 6]).encode();
    assert_eq!(split_type.pop(), Some(OPT_END));
    split_type.extend_from_slice(&[OPT_MSG_TYPE, 1, REQUEST, OPT_END]);
    assert!(DhcpMessage::parse(&split_type).is_none());
}

#[test]
fn request_header_and_end_marker_are_required() {
    let mut no_end = discover([1, 2, 3, 4, 5, 6]).encode();
    assert_eq!(no_end.pop(), Some(OPT_END));
    assert!(DhcpMessage::parse(&no_end).is_none());

    let mut wrong_htype = discover([1, 2, 3, 4, 5, 6]).encode();
    wrong_htype[1] = 2;
    assert!(DhcpMessage::parse(&wrong_htype).is_none());

    let mut wrong_hlen = discover([1, 2, 3, 4, 5, 6]).encode();
    wrong_hlen[2] = 5;
    assert!(DhcpMessage::parse(&wrong_hlen).is_none());

    let mut reply = discover([1, 2, 3, 4, 5, 6]);
    reply.op = 2;
    let reply = reply.encode();
    assert!(DhcpMessage::parse(&reply).is_some());
    assert!(parse_client_request(&reply).is_none());

    let mut data_after_end = discover([1, 2, 3, 4, 5, 6]).encode();
    data_after_end.extend_from_slice(&[200, 0]);
    assert!(DhcpMessage::parse(&data_after_end).is_none());

    let mut missing_overload_end = discover([1, 2, 3, 4, 5, 6]).encode();
    assert_eq!(missing_overload_end.pop(), Some(OPT_END));
    missing_overload_end.extend_from_slice(&[OPT_OVERLOAD, 1, 1, OPT_END]);
    missing_overload_end[108..111].copy_from_slice(&[OPT_HOSTNAME, 1, b'a']);
    assert!(DhcpMessage::parse(&missing_overload_end).is_none());
}

#[test]
/// Accepting the part before the bad option would let a truncated request through.
fn malformed_option_is_rejected_instead_of_partially_applied() {
    let mut truncated = discover([1, 2, 3, 4, 5, 6]).encode();
    truncated.truncate(truncated.len() - 2);
    assert!(DhcpMessage::parse(&truncated).is_none());

    let mut missing_length = discover([1, 2, 3, 4, 5, 6]).encode();
    let last = missing_length.len() - 1;
    missing_length[last] = OPT_MSG_TYPE;
    assert!(DhcpMessage::parse(&missing_length).is_none());
}

#[test]
fn hostname_option_parsed() {
    let mut req = discover([1, 2, 3, 4, 5, 6]);
    req.options.push((OPT_HOSTNAME, b"my-laptop".to_vec()));
    assert_eq!(req.hostname().as_deref(), Some("my-laptop"));

    let mut req2 = discover([1, 2, 3, 4, 5, 6]);
    req2.options.push((OPT_HOSTNAME, vec![0u8]));
    assert!(req2.hostname().is_none());

    let mut invalid = discover([1, 2, 3, 4, 5, 6]);
    invalid.options.push((OPT_HOSTNAME, vec![0xff]));
    assert!(
        invalid.hostname().is_none(),
        "invalid UTF-8 is not repaired"
    );
}

#[test]
fn client_identity_text_roundtrip_and_namespaces_are_distinct() {
    let hardware = ClientIdentity::from_text("mac:001a2bffcc01").unwrap();
    let opaque = ClientIdentity::from_text("id:001a2bffcc01").unwrap();
    assert_eq!(hardware.to_text(), "mac:001a2bffcc01");
    assert_eq!(opaque.to_text(), "id:001a2bffcc01");
    assert_ne!(hardware, opaque);
    assert!(ClientIdentity::from_text("id:01").is_none());
    assert!(ClientIdentity::from_text("id:xyz0").is_none());
    assert!(ClientIdentity::from_text("mac:00:1a:2b:ff:cc:01").is_none());
}

#[test]
fn parse_never_panics_on_malformed_bytes() {
    use onetdns_core::fuzz::{havoc, Rng};

    let seed = discover([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]).encode();
    let mut rng = Rng::new(0xD11C_0DE5_1234_5678);
    for i in 0..20_000u32 {
        let bytes = if i % 3 == 0 {
            rng.rand_bytes(300)
        } else {
            havoc(&mut rng, &seed)
        };
        let _ = DhcpMessage::parse(&bytes);
    }
}
