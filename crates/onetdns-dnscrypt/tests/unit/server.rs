use super::*;
use crate::testing::txt_query;

#[test]
fn a_response_never_outgrows_the_query_that_asked_for_it() {
    for query_len in [132usize, 256, 324, 512, 1024, 1500, 4096, 65535] {
        let envelope = Envelope {
            budget: response_budget(query_len),
            key: Zeroizing::new([7; 32]),
            nonce: [0; CLIENT_NONCE_LEN],
        };
        let budget = envelope.budget;
        let mut packet = Vec::new();
        assert!(!envelope.seal(&vec![0; budget + 1], &mut packet));
        assert!(packet.is_empty());
        assert!(envelope.seal(&vec![0; budget], &mut packet));
        let packet = packet.len();
        assert!(packet + PAD_BLOCK > query_len, "{query_len}B 를 남겼습니다");
        assert!(
            packet <= query_len,
            "질의 {query_len}B 에 응답 {packet}B 는 증폭입니다 (예산 {budget})"
        );
    }
}

#[test]
fn each_answer_is_padded_and_has_a_nonce_of_its_own() {
    let packets = [PAD_BLOCK - 1, PAD_BLOCK, PAD_BLOCK].map(|len| {
        let mut packet = Vec::new();
        assert!(envelope().seal(&vec![0; len], &mut packet));
        packet
    });
    let lengths = packets
        .each_ref()
        .map(|packet| packet.len() - RESPONSE_OVERHEAD);
    assert_eq!(lengths, [PAD_BLOCK, 2 * PAD_BLOCK, 2 * PAD_BLOCK]);
    let nonce = |packet: &[u8]| packet[RESOLVER_MAGIC.len()..][..24].to_vec();
    assert_ne!(nonce(&packets[1]), nonce(&packets[2]));
}

#[test]
fn a_query_too_short_to_carry_an_answer_gets_no_budget() {
    for query_len in [0usize, 48, 100, 111] {
        assert_eq!(response_budget(query_len), 0, "{query_len}B");
    }
}

const QUERY: &[u8] =
    b"\x00\x09\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x04test\x00\x00\x01\x00\x01";

fn envelope() -> Envelope {
    Envelope {
        budget: 256,
        key: Zeroizing::new([7; 32]),
        nonce: [0; CLIENT_NONCE_LEN],
    }
}

fn build_query(provider: &Provider, dns: &[u8], pad_to: usize) -> Vec<u8> {
    use x25519_dalek::{PublicKey, StaticSecret};

    let mut csk = [0u8; 32];
    onetdns_core::fill_random(&mut csk);
    let client_sk = StaticSecret::from(csk);
    let client_pk = PublicKey::from(&client_sk).to_bytes();
    let raw = client_sk
        .diffie_hellman(&PublicKey::from(provider.resolver_pk))
        .to_bytes();
    let shared = crate::box_beforenm(&raw);

    let mut client_nonce = [0u8; 12];
    onetdns_core::fill_random(&mut client_nonce);
    let mut nonce = [0u8; 24];
    nonce[..12].copy_from_slice(&client_nonce);

    let mut padded = dns.to_vec();
    padded.push(0x80);
    while padded.len() < pad_to {
        padded.push(0);
    }
    let mut packet = Vec::new();
    packet.extend_from_slice(&provider.client_magic);
    packet.extend_from_slice(&client_pk);
    packet.extend_from_slice(&client_nonce);
    packet.extend_from_slice(&crate::testing::secretbox_seal(&shared, &nonce, &padded));
    packet
}

fn budget(provider: &Provider, packet: &[u8], over_udp: bool) -> Option<usize> {
    let largest = if over_udp { packet.len() } else { 65535 };
    match open(provider, &mut packet.to_vec(), largest, || true)? {
        Packet::Query(message, envelope) => {
            assert_eq!(message, QUERY);
            Some(envelope.budget)
        }
        Packet::Certificate(_) => None,
    }
}

#[test]
fn tcp_does_not_shrink_the_answer_to_the_query() {
    let provider = Provider::generate("2.dnscrypt-cert.test", 86_400);
    let packet = build_query(&provider, QUERY, 256);
    let udp = budget(&provider, &packet, true).expect("UDP 로 열려야 합니다");
    let tcp = budget(&provider, &packet, false).expect("TCP 로 열려야 합니다");
    assert!(
        udp < packet.len(),
        "UDP 예산 {udp}은 질의 {}보다 작아야 합니다",
        packet.len()
    );
    assert!(tcp > 4096, "TCP 예산 {tcp}이 질의 길이에 묶여 있습니다");
}

#[test]
fn a_certificate_goes_only_to_a_client_allowed_one() {
    let provider = Provider::generate("provider", 86_400);
    for allowed in [true, false] {
        let mut packet = txt_query(b"provider");
        let given = open(&provider, &mut packet, 512, || allowed);
        assert_eq!(matches!(given, Some(Packet::Certificate(_))), allowed);
        assert_eq!(given.is_some(), allowed);
    }
}

#[test]
fn short_udp_queries_are_refused_before_they_reach_the_handler() {
    let provider = Provider::generate("2.dnscrypt-cert.test", 86_400);
    let shortest = HEADER_LEN + AEAD_TAG_LEN + QUERY.len() + 1;
    for pad_to in QUERY.len() + 1..=111 - HEADER_LEN - AEAD_TAG_LEN {
        let packet = build_query(&provider, QUERY, pad_to);
        assert!((shortest..=111).contains(&packet.len()));
        assert_eq!(budget(&provider, &packet, true), None, "{}B", packet.len());
    }
    let packet = build_query(&provider, QUERY, QUERY.len() + 1);
    assert!(
        budget(&provider, &packet, false).is_some(),
        "같은 패킷이 TCP 로는 열려야 합니다"
    );
}
