use super::*;
use crate::protect::Suite;
use crate::testing::{hex, protect, protect_long, protect_short};

fn initial_keys() -> (PacketKeys, PacketKeys) {
    let (client, server) = crate::initial_secrets(&hex("8394c8f03e515708"));
    (Suite::INITIAL.keys(&client), Suite::INITIAL.keys(&server))
}

fn next_key(secret: &[u8]) -> PacketKey {
    Suite::INITIAL.packet_key(&Suite::INITIAL.next_secret(secret))
}

#[test]
fn rfc9001_a3_server_initial() {
    let (_, server) = initial_keys();
    let payload = hex(concat!(
        "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988",
        "cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c940d",
        "89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b0002",
        "0304"
    ));
    let mut protected = hex(concat!(
        "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a",
        "5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3",
        "dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84",
        "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4",
        "2158407dd074ee"
    ));
    let scid = hex("f067a5502a4262b5");
    let sealed = protect_long(&server, ptype::INITIAL, &[], &scid, &[], 1, 2, &payload);
    assert_eq!(sealed, protected);

    let lp = unprotect_long(&server, &mut protected, 0).expect("해제");
    assert_eq!((lp.pn, lp.scid), (1, &scid[..]));
    assert_eq!(lp.payload, payload);
}

#[test]
fn rfc9001_a5_chacha20_short_header() {
    let suite = Suite::from_tls(0x1303).unwrap();
    let secret = hex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
    let keys = suite.keys(&secret);
    let mut protected = hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb");
    let pn = 654_360_564;
    assert_eq!(protect_short(&keys, &[], pn, 3, &[0x01], false), protected);

    let next = suite.packet_key(&suite.next_secret(&secret));
    let (sp, next_phase) =
        unprotect_short(&keys, &next, false, &mut protected, 0, pn - 1).expect("해제");
    assert!(!next_phase);
    assert_eq!((sp.pn, sp.payload), (pn, &[0x01][..]));
}

#[test]
fn initial_packet_roundtrip() {
    let (client, _) = initial_keys();
    let dcid = hex("8394c8f03e515708");
    let payload = b"CRYPTO frame: ClientHello bytes would go here (>=padding)";
    let mut pkt = protect_long(&client, ptype::INITIAL, &dcid, b"scid", b"", 2, 4, payload);

    let lp = unprotect_long(&client, &mut pkt, 0).expect("해제");
    assert_eq!(lp.pn, 2);
    assert_eq!(lp.payload, payload);
}

#[test]
fn server_keys_roundtrip_with_pn_len_1() {
    let (_, server) = initial_keys();
    let payload = vec![0xABu8; 40];
    let mut pkt = protect_long(&server, ptype::INITIAL, b"", b"", b"", 1, 1, &payload);
    let lp = unprotect_long(&server, &mut pkt, 0).unwrap();
    assert_eq!(lp.pn, 1);
    assert_eq!(lp.payload, payload);
}

#[test]
fn protect_rejects_oversized_connection_ids_and_tokens() {
    let keys = Suite::INITIAL.keys(&[0x42; 32]);
    let initial = |dcid: &[u8], token: &[u8]| {
        protect_long(&keys, ptype::INITIAL, dcid, b"scid", token, 1, 1, &[0; 32])
    };
    assert!(initial(&[0; 21], b"").is_empty());
    assert!(!initial(b"dcid", &[0; MAX_RETRY_TOKEN]).is_empty());
    assert!(initial(b"dcid", &[0; MAX_RETRY_TOKEN + 1]).is_empty());
}

#[test]
fn tampered_packet_fails() {
    let (client, _) = initial_keys();
    let dcid = hex("8394c8f03e515708");
    let mut pkt = protect_long(&client, ptype::INITIAL, &dcid, b"", b"", 5, 2, &[0u8; 30]);
    let last = pkt.len() - 1;
    pkt[last] ^= 0xFF;
    assert_eq!(
        unprotect_long(&client, &mut pkt, 0),
        Err(OpenError::Unauthenticated)
    );
}

#[test]
/// No key is tried on a packet too short for the header protection sample, so RFC 9001 does
/// not count it as failing authentication.
fn packet_too_short_for_the_sample_is_malformed() {
    let secret = [0x77u8; 32];
    let keys = Suite::INITIAL.keys(&secret);
    let next = next_key(&secret);
    let mut pkt = protect_short(&keys, b"SRVCID01", 9, 4, b"", false);
    let len = pkt.len();
    assert_eq!(len, 1 + 8 + 4 + 16, "표본만 겨우 담는 패킷이어야 합니다");
    assert!(unprotect_short(&keys, &next, false, &mut pkt.clone(), 8, 0).is_ok());
    assert_eq!(
        unprotect_short(&keys, &next, false, &mut pkt[..len - 1], 8, 0),
        Err(OpenError::Malformed)
    );
    assert_eq!(
        unprotect_short(&keys, &next, false, &mut [0xc0; 40], 8, 0),
        Err(OpenError::Malformed),
        "긴 헤더는 짧은 헤더로 열지 않습니다"
    );
}

#[test]
fn rfc9000_a3_decode_pn() {
    assert_eq!(decode_pn(0xa82f30ea, 0x9b32, 16), 0xa82f9b32);

    assert_eq!(decode_pn(0, 1, 8), 1);
    assert_eq!(decode_pn(0, 5, 16), 5);
}

#[test]
fn handshake_packet_roundtrip() {
    let keys = Suite::INITIAL.keys(&[0x5a; 32]);
    let payload = b"CRYPTO frame: EncryptedExtensions..Finished bytes";
    let mut pkt = protect_long(
        &keys,
        ptype::HANDSHAKE,
        b"dcid8888",
        b"scid4",
        b"",
        7,
        2,
        payload,
    );
    let len = pkt.len();
    let lp = unprotect_long(&keys, &mut pkt, 0).expect("해제");
    assert_eq!(lp.scid, b"scid4");
    assert_eq!(lp.pn, 7);
    assert_eq!(lp.payload, payload);
    assert_eq!(lp.consumed, len);
}

#[test]
fn long_headers_of_another_version_or_past_the_accepted_lengths_are_refused() {
    let initial = |version: u32, dcid_len: u8, token_len: usize| {
        let mut pkt = vec![0xc0];
        pkt.extend_from_slice(&version.to_be_bytes());
        pkt.push(dcid_len);
        pkt.resize(pkt.len() + usize::from(dcid_len), 0);
        pkt.push(0);
        varint::write(&mut pkt, token_len as u64);
        pkt.resize(pkt.len() + token_len, 0);
        pkt.extend_from_slice(&[1, 0]);
        pkt
    };
    assert!(long_packet_len(&initial(VERSION_1, 20, MAX_RETRY_TOKEN)).is_some());
    assert!(long_packet_len(&initial(VERSION_1, 21, 0)).is_none());
    assert!(long_packet_len(&initial(VERSION_1, 20, MAX_RETRY_TOKEN + 1)).is_none());
    assert!(long_packet_len(&initial(2, 20, 0)).is_none());
}

#[test]
fn short_packet_roundtrip() {
    let secret = [0x77u8; 32];
    let keys = Suite::INITIAL.keys(&secret);
    let dcid = b"SRVCID01";
    let payload = b"\x00\x20 DoQ STREAM frame with DNS message would be here";
    let mut pkt = protect_short(&keys, dcid, 42, 2, payload, false);

    assert_eq!(pkt[0] & 0x80, 0);
    let (sp, next_phase) =
        unprotect_short(&keys, &next_key(&secret), false, &mut pkt, dcid.len(), 0).expect("해제");
    assert!(!next_phase);
    assert_eq!(sp.pn, 42);
    assert_eq!(sp.payload, payload);
}

#[test]
/// The Key Phase bit picks the key: a flipped bit opens only under the next phase's key.
fn flipped_key_phase_opens_with_the_next_key() {
    let secret = [0x77u8; 32];
    let receiver = Suite::INITIAL.keys(&secret);
    let mut sender = Suite::INITIAL.keys(&secret);
    sender.packet = next_key(&secret);
    let mut pkt = protect_short(&sender, b"SRVCID01", 9, 2, b"next phase", true);

    let mut copy = pkt.clone();
    let (sp, next_phase) =
        unprotect_short(&receiver, &next_key(&secret), false, &mut copy, 8, 0).expect("해제");
    assert!(next_phase);
    assert_eq!(sp.payload, b"next phase");
    assert_eq!(
        unprotect_short(&receiver, &next_key(&secret), true, &mut pkt, 8, 0),
        Err(OpenError::Unauthenticated),
        "Key Phase 비트가 현재 단계와 같으면 현재 키로만 열어야 합니다"
    );
}

#[test]
/// Long and short headers reserve different bits next to the packet number length and the Key
/// Phase bit, and the builders leave them clear.
fn reserved_bits_are_reported_once_the_packet_opens() {
    let (client, _) = initial_keys();
    let long = |bits| {
        let header = Header::Long {
            ptype: ptype::INITIAL,
            dcid: b"DCID",
            scid: b"SCID",
            token: &[],
        };
        protect(&client, &header, 2, 4, &[1; 30], bits)
    };
    let short = |bits| {
        let header = Header::Short {
            dcid: b"DCID",
            key_phase: true,
        };
        protect(&client, &header, 2, 4, &[1; 30], bits)
    };
    let next = next_key(&[0; 32]);
    let open_long = |pkt: &[u8]| {
        let mut pkt = pkt.to_vec();
        let packet = unprotect_long(&client, &mut pkt, 1).expect("해제");
        (packet.reserved_bits, packet.payload.to_vec())
    };
    let open_short = |pkt: &[u8]| {
        let mut pkt = pkt.to_vec();
        let (packet, _) = unprotect_short(&client, &next, true, &mut pkt, 4, 1).expect("해제");
        (packet.reserved_bits, packet.payload.to_vec())
    };

    for bits in [0, 0x0c] {
        assert_eq!(open_long(&long(bits)), (bits, vec![1; 30]));
    }
    for bits in [0, 0x18] {
        assert_eq!(open_short(&short(bits)), (bits, vec![1; 30]));
    }
}

#[test]
/// RFC 9001 samples 16 bytes from 4 past the packet number start, so a payload that would end
/// before that is padded with PADDING frames.
fn short_payload_is_padded_for_the_sample() {
    let secret = [0x5au8; 32];
    let keys = Suite::INITIAL.keys(&secret);
    let mut pkt = protect_short(&keys, &[], 3, 1, &[0x01], false);
    assert_eq!(pkt.len(), 1 + 1 + 3 + 16);

    let (sp, _) = unprotect_short(&keys, &next_key(&secret), false, &mut pkt, 0, 2).expect("해제");
    assert_eq!(sp.payload, [0x01, 0, 0]);
}

#[test]
/// The shape a server sends to a client using zero-length connection IDs.
fn short_packet_with_zero_length_dcid_roundtrips() {
    let secret = [0x5au8; 32];
    let keys = Suite::INITIAL.keys(&secret);
    let mut pkt = protect_short(&keys, &[], 7, 4, &[0x1e], false);
    assert!(!pkt.is_empty());

    let (sp, _) = unprotect_short(&keys, &next_key(&secret), false, &mut pkt, 0, 0).expect("해제");
    assert_eq!(sp.pn, 7);
    assert_eq!(sp.payload[0], 0x1e);
}

#[test]
fn short_packet_large_pn_decoded() {
    let secret = [0x11u8; 32];
    let keys = Suite::INITIAL.keys(&secret);
    let dcid = b"cid00001";
    let pn = 0x10001u64;
    let mut pkt = protect_short(&keys, dcid, pn, 2, &[0xCD; 40], false);

    let (sp, _) = unprotect_short(
        &keys,
        &next_key(&secret),
        false,
        &mut pkt,
        dcid.len(),
        0x10000,
    )
    .unwrap();
    assert_eq!(sp.pn, pn);
}

#[test]
fn coalesced_consumed_points_to_next() {
    let keys = Suite::INITIAL.keys(&[0x33; 32]);
    let mut pkt = protect_long(
        &keys,
        ptype::HANDSHAKE,
        b"dddddddd",
        b"ss",
        b"",
        1,
        1,
        &[0xAB; 30],
    );
    let first_len = pkt.len();
    pkt.extend_from_slice(&[0xFF; 17]);
    let lp = unprotect_long(&keys, &mut pkt, 0).unwrap();
    assert_eq!(lp.consumed, first_len);
    assert_eq!(lp.payload, vec![0xAB; 30]);
}
