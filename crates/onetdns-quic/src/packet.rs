//! QUIC packet header encoding and parsing. Long headers are used during the handshake, short
//! headers after it.
//!
//! The parser reads unauthenticated bytes: every length and connection ID size is checked, and no
//! input may panic.

use std::ops::Range;

use onetdns_tls::aead::TAG_LEN;

use crate::cid::MAX_CID_LEN;
use crate::conn::MAX_RETRY_TOKEN;
use crate::protect::{PacketKey, PacketKeys};
use crate::varint;

pub const VERSION_1: u32 = 0x0000_0001;

pub mod ptype {
    pub const INITIAL: u8 = 0x00;
    pub const ZERO_RTT: u8 = 0x01;
    pub const HANDSHAKE: u8 = 0x02;
    pub const RETRY: u8 = 0x03;
}

/// A packet opened in the datagram that carried it; the payload is the plaintext there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LongPacket<'a> {
    pub scid: &'a [u8],
    pub token: &'a [u8],
    pub pn: u64,
    pub payload: &'a [u8],
    pub reserved_bits: u8,

    /// Bytes this packet took from the datagram; coalesced packets may follow.
    pub consumed: usize,
}

/// A packet opened in the datagram that carried it; the payload is the plaintext there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortPacket<'a> {
    pub pn: u64,
    pub payload: &'a [u8],
    pub reserved_bits: u8,
}

/// Why a packet did not open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    /// Too short or malformed for a key to be tried.
    Malformed,
    /// The key did not authenticate it. RFC 9001 caps how many of these a connection takes.
    Unauthenticated,
}

/// The bits of the first byte RFC 9000 reserves under header protection. A sender clears them, and a
/// packet that sets one is a connection error once it is authenticated.
fn reserved_bits(first: u8) -> u8 {
    first & if first & 0x80 != 0 { 0x0c } else { 0x18 }
}

/// Read before decryption to find the connection. Short headers carry no length, so `short_cid_len`
/// is the length this side issues.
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

/// Packet numbers arrive truncated; picks the candidate closest to the largest number seen.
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

/// Bytes a long header gives its length field. The payload is written after the header, so the
/// field is filled in when the packet is sealed; RFC 9000 lets a variable-length integer take more
/// bytes than its value needs, and two hold lengths up to 16383, past any datagram this side sends.
const LENGTH_FIELD: usize = 2;

/// The fields of a packet header to write.
pub(crate) enum Header<'a> {
    Long {
        ptype: u8,
        dcid: &'a [u8],
        scid: &'a [u8],
        /// Written only in an Initial.
        token: &'a [u8],
    },
    Short {
        dcid: &'a [u8],
        key_phase: bool,
    },
}

impl Header<'_> {
    /// The bytes [`begin`] writes for it with a packet number of `pn_len` bytes.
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

/// A packet whose header is written into a buffer and whose payload runs from the header to the
/// end of the buffer, until [`seal`] protects it.
pub(crate) struct Unsealed {
    start: usize,
    pn_offset: usize,
    pn_len: usize,
    pn: u64,
    /// Where a long header's length field is.
    length_at: Option<usize>,
}

impl Unsealed {
    /// Where the payload starts in the buffer.
    pub(crate) fn payload_start(&self) -> usize {
        self.pn_offset + self.pn_len
    }

    pub(crate) fn pn(&self) -> u64 {
        self.pn
    }
}

/// Appends `header` for packet `pn` to `buf`. None, with nothing written, when a field does not fit
/// its encoding.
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

/// Protects `packet` in place: pads the payload so header protection has its sample, fills in a
/// long header's length, encrypts the payload under the header, appends the tag, and masks the
/// header.
pub(crate) fn seal(keys: &PacketKeys, buf: &mut Vec<u8>, packet: &Unsealed) {
    // RFC 9001 samples 16 bytes from 4 past the start of the packet number, so PADDING frames make
    // the packet number and payload together at least 4 bytes long.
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

/// Opens the packet at the start of `pkt` where it lies, so a packet that does not open is left
/// changed and good only for dropping.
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
        consumed: header.end,
    })
}

/// Where the parts of a long header packet lie.
struct LongHeader {
    scid: Range<usize>,
    /// Empty unless Initial.
    token: Range<usize>,
    pn_offset: usize,
    /// Coalesced packets may follow.
    end: usize,
}

/// Reads up to the length field. Refuses Retry, which has no length field, and versions other than
/// 1, the only one spoken.
fn parse_long_header(pkt: &[u8]) -> Option<LongHeader> {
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
    Some(LongHeader {
        scid,
        token,
        pn_offset: pos,
        end,
    })
}

/// The connection ID whose length byte is at `pos`, which moves past it.
fn cid_at(pkt: &[u8], pos: &mut usize) -> Option<Range<usize>> {
    let len = usize::from(*pkt.get(*pos)?);
    let start = *pos + 1;
    if len > MAX_CID_LEN || pkt.len() < start + len {
        return None;
    }
    *pos = start + len;
    Some(start..*pos)
}

/// Lets the caller skip a packet it cannot decrypt and go on with the packets coalesced after it,
/// as RFC 9000 requires; dropping those stalls the handshake. None for a broken header or a Retry.
pub fn long_packet_len(pkt: &[u8]) -> Option<usize> {
    parse_long_header(pkt).map(|header| header.end)
}

/// Opens `pkt` where it lies, as [`unprotect_long`] does. `next` opens a packet whose Key Phase bit
/// differs from `key_phase`, and the bool returned says it did.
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

/// Removes header protection from `pkt` and opens it in place with the key `key` picks by the
/// unmasked first byte. Returns that byte, the packet number, and where the plaintext lies.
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
