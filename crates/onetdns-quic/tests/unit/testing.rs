use std::alloc::System;

use onetdns_core::test_alloc::Counting;

use crate::frame::{frames, Frame};
use crate::h3::FRAME_HEADERS;
use crate::packet::{begin, seal, Header};
use crate::protect::{PacketKey, PacketKeys, Suite};
use crate::retry::write_retry;
use crate::varint;

#[global_allocator]
static ALLOCATOR: Counting<System> = Counting(System);

pub(crate) fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

pub(crate) fn packet_keys(suite: Suite, secret: &[u8]) -> PacketKeys {
    suite.keys(&suite.kdf(secret))
}

pub(crate) fn next_key(suite: Suite, secret: &[u8]) -> PacketKey {
    let next = suite.kdf(secret).derive("quic ku", b"");
    suite.packet_key(&suite.kdf(&next))
}

pub(crate) fn parse_frames(payload: &[u8]) -> Option<Vec<Frame>> {
    frames(payload).collect()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_long(
    keys: &PacketKeys,
    ptype_val: u8,
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    pn: u64,
    pn_len: usize,
    payload: &[u8],
) -> Vec<u8> {
    let header = Header::Long {
        ptype: ptype_val,
        dcid,
        scid,
        token,
    };
    protect(keys, &header, pn, pn_len, payload, 0)
}

pub(crate) fn protect_short(
    keys: &PacketKeys,
    dcid: &[u8],
    pn: u64,
    pn_len: usize,
    payload: &[u8],
    key_phase: bool,
) -> Vec<u8> {
    protect(
        keys,
        &Header::Short { dcid, key_phase },
        pn,
        pn_len,
        payload,
        0,
    )
}

pub(crate) fn protect(
    keys: &PacketKeys,
    header: &Header<'_>,
    pn: u64,
    pn_len: usize,
    payload: &[u8],
    bits: u8,
) -> Vec<u8> {
    let mut pkt = Vec::new();
    let Some(packet) = begin(&mut pkt, header, pn, pn_len) else {
        return Vec::new();
    };
    pkt[0] |= bits;
    pkt.extend_from_slice(payload);
    seal(keys, &mut pkt, &packet);
    pkt
}

pub(crate) fn build_retry(
    odcid: &[u8],
    client_scid: &[u8],
    retry_scid: &[u8],
    token: &[u8],
) -> Vec<u8> {
    let mut packet = Vec::new();
    write_retry(&mut packet, odcid, client_scid, retry_scid, |out| {
        out.extend_from_slice(token);
    });
    packet
}

pub(crate) fn unfinished_head(sent: usize) -> Vec<u8> {
    let mut stream = Vec::new();
    varint::write(&mut stream, FRAME_HEADERS);
    varint::write(&mut stream, 1 << 20);
    stream.resize(sent, 0x5a);
    stream
}
