use std::ops::Range;

use onetdns_tls::aead::TAG_LEN;

use crate::cid::MAX_CID_LEN;
use crate::protect::{PacketKey, PacketKeys};
use crate::sizes::MAX_RETRY_TOKEN;
use crate::varint;

pub const VERSION_1: u32 = 0x0000_0001;

pub mod ptype {
    pub const INITIAL: u8 = 0x00;
    pub const ZERO_RTT: u8 = 0x01;
    pub const HANDSHAKE: u8 = 0x02;
    pub const RETRY: u8 = 0x03;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LongPacket<'a> {
    pub scid: &'a [u8],
    pub token: &'a [u8],
    pub pn: u64,
    pub payload: &'a [u8],
    pub reserved_bits: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortPacket<'a> {
    pub pn: u64,
    pub payload: &'a [u8],
    pub reserved_bits: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    Malformed,
    Unauthenticated,
}

/// RFC 9000: a connection error once the packet is authenticated.
fn reserved_bits(first: u8) -> u8 {
    first & if first & 0x80 != 0 { 0x0c } else { 0x18 }
}

/// What RFC 8999 keeps in the long headers of every version.
pub(crate) struct LongHeader<'a> {
    pub(crate) version: u32,
    pub(crate) dcid: &'a [u8],
    pub(crate) scid: &'a [u8],
    pub(crate) rest: &'a [u8],
}

impl<'a> LongHeader<'a> {
    pub(crate) fn parse(packet: &'a [u8]) -> Option<Self> {
        let (&first, rest) = packet.split_first()?;
        let (&version, rest) = rest.split_first_chunk()?;
        let (dcid, rest) = split_cid(rest)?;
        let (scid, rest) = split_cid(rest)?;
        (first & 0x80 != 0).then_some(Self {
            version: u32::from_be_bytes(version),
            dcid,
            scid,
            rest,
        })
    }
}

fn split_cid(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&len, rest) = bytes.split_first()?;
    rest.split_at_checked(usize::from(len))
}

/// A short header carries no length for its ID.
pub fn destination_connection_id(pkt: &[u8], short_cid_len: usize) -> Option<&[u8]> {
    let first = *pkt.first()?;
    if first & 0x40 == 0 {
        return None;
    }
    if first & 0x80 != 0 {
        if pkt.len() < 6 {
            return None;
        }
        let len = *pkt.get(5)? as usize;
        if len > MAX_CID_LEN {
            return None;
        }
        pkt.get(6..6usize.checked_add(len)?)
    } else {
        if short_cid_len == 0 || short_cid_len > MAX_CID_LEN {
            return None;
        }
        pkt.get(1..1usize.checked_add(short_cid_len)?)
    }
}

pub fn is_initial_packet(pkt: &[u8]) -> bool {
    pkt.first()
        .is_some_and(|first| first & 0xc0 == 0xc0 && ((first & 0x30) >> 4) == ptype::INITIAL)
        && pkt.get(1..5).is_some_and(|v| v == VERSION_1.to_be_bytes())
}

/// RFC 9000: the candidate closest to the largest number seen.
pub fn decode_pn(largest_pn: u64, truncated: u64, pn_nbits: u32) -> u64 {
    let pn_win = 1u64 << pn_nbits;
    let pn_hwin = pn_win / 2;
    let pn_mask = pn_win - 1;
    let expected = largest_pn.wrapping_add(1);
    let candidate = (expected & !pn_mask) | truncated;
    if candidate + pn_hwin <= expected && candidate + pn_win < (1u64 << 62) {
        candidate + pn_win
    } else if candidate > expected + pn_hwin && candidate >= pn_win {
        candidate - pn_win
    } else {
        candidate
    }
}

/// RFC 9000 allows more bytes than needed; two hold any datagram this side sends.
const LENGTH_FIELD: usize = 2;

pub(crate) enum Header<'a> {
    Long {
        ptype: u8,
        dcid: &'a [u8],
        scid: &'a [u8],
        token: &'a [u8],
    },
    Short {
        dcid: &'a [u8],
        key_phase: bool,
    },
}

impl Header<'_> {
    pub(crate) fn len(&self, pn_len: usize) -> usize {
        match *self {
            Header::Long {
                ptype: kind,
                dcid,
                scid,
                token,
            } => {
                let token_field = if kind == ptype::INITIAL {
                    varint::len(token.len() as u64) + token.len()
                } else {
                    0
                };
                1 + 4 + 1 + dcid.len() + 1 + scid.len() + token_field + LENGTH_FIELD + pn_len
            }
            Header::Short { dcid, .. } => 1 + dcid.len() + pn_len,
        }
    }
}

pub(crate) struct Unsealed {
    start: usize,
    pn_offset: usize,
    pn_len: usize,
    pn: u64,
    length_at: Option<usize>,
}

impl Unsealed {
    pub(crate) fn payload_start(&self) -> usize {
        self.pn_offset + self.pn_len
    }

    pub(crate) fn pn(&self) -> u64 {
        self.pn
    }
}

pub(crate) fn begin(
    buf: &mut Vec<u8>,
    header: &Header<'_>,
    pn: u64,
    pn_len: usize,
) -> Option<Unsealed> {
    if !(1..=4).contains(&pn_len) {
        return None;
    }
    let start = buf.len();
    let pn_bits = (pn_len - 1) as u8;
    let length_at = match *header {
        Header::Long {
            ptype: kind,
            dcid,
            scid,
            token,
        } => {
            let longest = dcid.len().max(scid.len());
            if longest > MAX_CID_LEN || token.len() > MAX_RETRY_TOKEN {
                return None;
            }
            buf.push(0xc0 | (kind << 4) | pn_bits);
            buf.extend_from_slice(&VERSION_1.to_be_bytes());
            buf.push(dcid.len() as u8);
            buf.extend_from_slice(dcid);
            buf.push(scid.len() as u8);
            buf.extend_from_slice(scid);
            if kind == ptype::INITIAL {
                varint::write(buf, token.len() as u64);
                buf.extend_from_slice(token);
            }
            buf.extend_from_slice(&[0; LENGTH_FIELD]);
            Some(buf.len() - LENGTH_FIELD)
        }
        Header::Short { dcid, key_phase } => {
            if dcid.len() > MAX_CID_LEN {
                return None;
            }
            buf.push(0x40 | (if key_phase { 0x04 } else { 0 }) | pn_bits);
            buf.extend_from_slice(dcid);
            None
        }
    };
    let pn_offset = buf.len();
    buf.extend_from_slice(&pn.to_be_bytes()[8 - pn_len..]);
    Some(Unsealed {
        start,
        pn_offset,
        pn_len,
        pn,
        length_at,
    })
}

pub(crate) fn seal(keys: &PacketKeys, buf: &mut Vec<u8>, packet: &Unsealed) {
    // RFC 9001 samples 16 bytes from 4 past the start of the packet number.
    let least = packet.pn_offset + 4;
    if buf.len() < least {
        buf.resize(least, 0);
    }
    if let Some(at) = packet.length_at {
        let length = buf.len() - packet.pn_offset + TAG_LEN;
        debug_assert!(length < 1 << 14, "A long header packet fits a datagram");
        buf[at..at + LENGTH_FIELD].copy_from_slice(&(0x4000 | length as u16).to_be_bytes());
    }
    let (header, payload) = buf.split_at_mut(packet.payload_start());
    let tag = keys
        .packet
        .seal(packet.pn, &header[packet.start..], payload);
    buf.extend_from_slice(&tag);
    let sealed = &mut buf[packet.start..];
    let pn_offset = packet.pn_offset - packet.start;
    keys.header_mask(sealed, pn_offset)
        .expect("A padded packet holds the header protection sample")
        .apply(sealed, pn_offset, packet.pn_len);
}

pub fn unprotect_long<'a>(
    keys: &PacketKeys,
    pkt: &'a mut [u8],
    largest_pn: u64,
) -> Result<LongPacket<'a>, OpenError> {
    let header = parse_long_header(pkt).ok_or(OpenError::Malformed)?;
    let (first, pn, payload) = open(
        keys,
        &mut pkt[..header.end],
        header.pn_offset,
        largest_pn,
        |_| &keys.packet,
    )?;
    let pkt: &'a [u8] = pkt;
    Ok(LongPacket {
        scid: &pkt[header.scid],
        token: &pkt[header.token],
        pn,
        payload: &pkt[payload],
        reserved_bits: reserved_bits(first),
    })
}

struct ProtectedHeader {
    scid: Range<usize>,
    token: Range<usize>,
    pn_offset: usize,
    end: usize,
}

fn parse_long_header(pkt: &[u8]) -> Option<ProtectedHeader> {
    let first = *pkt.first()?;
    let ptype_val = (first & 0x30) >> 4;
    if first & 0x80 == 0 || ptype_val == ptype::RETRY || pkt.get(1..5)? != VERSION_1.to_be_bytes() {
        return None;
    }
    let mut pos = 5;
    cid_at(pkt, &mut pos)?;
    let scid = cid_at(pkt, &mut pos)?;
    let token = if ptype_val == ptype::INITIAL {
        let (tl, n) = varint::read(pkt.get(pos..)?)?;
        let tl = usize::try_from(tl).ok()?;
        if tl > MAX_RETRY_TOKEN {
            return None;
        }
        pos += n + tl;
        pos - tl..pos
    } else {
        pos..pos
    };
    let (length, n) = varint::read(pkt.get(pos..)?)?;
    pos += n;
    let end = pos.checked_add(usize::try_from(length).ok()?)?;
    if end > pkt.len() {
        return None;
    }
    Some(ProtectedHeader {
        scid,
        token,
        pn_offset: pos,
        end,
    })
}

fn cid_at(pkt: &[u8], pos: &mut usize) -> Option<Range<usize>> {
    let len = usize::from(*pkt.get(*pos)?);
    let start = *pos + 1;
    if len > MAX_CID_LEN || pkt.len() < start + len {
        return None;
    }
    *pos = start + len;
    Some(start..*pos)
}

/// RFC 9000: the packets after one that does not decrypt are still processed.
pub fn long_packet_len(pkt: &[u8]) -> Option<usize> {
    parse_long_header(pkt).map(|header| header.end)
}

pub fn unprotect_short<'a>(
    keys: &PacketKeys,
    next: &PacketKey,
    key_phase: bool,
    pkt: &'a mut [u8],
    dcid_len: usize,
    largest_pn: u64,
) -> Result<(ShortPacket<'a>, bool), OpenError> {
    if pkt.first().is_none_or(|first| first & 0x80 != 0) {
        return Err(OpenError::Malformed);
    }
    let next_phase = |first: u8| (first & 0x04 != 0) != key_phase;
    let (first, pn, payload) = open(keys, pkt, 1 + dcid_len, largest_pn, |first| {
        if next_phase(first) {
            next
        } else {
            &keys.packet
        }
    })?;
    let pkt: &'a [u8] = pkt;
    let packet = ShortPacket {
        pn,
        payload: &pkt[payload],
        reserved_bits: reserved_bits(first),
    };
    Ok((packet, next_phase(first)))
}

fn open<'k>(
    keys: &PacketKeys,
    pkt: &mut [u8],
    pn_offset: usize,
    largest_pn: u64,
    key: impl FnOnce(u8) -> &'k PacketKey,
) -> Result<(u8, u64, Range<usize>), OpenError> {
    let mask = keys
        .header_mask(pkt, pn_offset)
        .ok_or(OpenError::Malformed)?;
    let pn_len = mask.remove(pkt, pn_offset);
    let header_len = pn_offset + pn_len;
    let truncated = pkt[pn_offset..header_len]
        .iter()
        .fold(0, |pn, &byte| (pn << 8) | u64::from(byte));
    let pn = decode_pn(largest_pn, truncated, 8 * pn_len as u32);
    let first = pkt[0];
    let (header, sealed) = pkt.split_at_mut(header_len);
    let len = key(first)
        .open(pn, header, sealed)
        .ok_or(OpenError::Unauthenticated)?;
    Ok((first, pn, header_len..header_len + len))
}

#[cfg(test)]
#[path = "../tests/unit/packet.rs"]
mod tests;
