//! QUIC packet header encoding and parsing. Long headers are used during the handshake, short
//! headers after it.
//!
//! The parser reads unauthenticated bytes: every length and connection ID size is checked, and no
//! input may panic.

use std::ops::Range;

use onetdns_tls::aead::TAG_LEN;

use crate::protect::{PacketKey, PacketKeys};
use crate::varint;

pub const VERSION_1: u32 = 0x0000_0001;

/// Longest address validation token accepted or sent. A client repeats the token in every Initial,
/// so it comes out of each one's payload.
pub(crate) const MAX_RETRY_TOKEN: usize = 256;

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
        if len > 20 {
            return None;
        }
        pkt.get(6..6usize.checked_add(len)?)
    } else {
        if short_cid_len == 0 || short_cid_len > 20 {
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
            if dcid.len() > 20 || scid.len() > 20 || token.len() > MAX_RETRY_TOKEN {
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
            if dcid.len() > 20 {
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

/// Seals `payload` as one long header packet; empty when a field does not fit its encoding.
#[cfg(test)]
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
    protect(keys, &header, pn, pn_len, payload)
}

/// Seals `payload` as one short header packet; empty when a field does not fit its encoding.
#[cfg(test)]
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
    )
}

#[cfg(test)]
fn protect(
    keys: &PacketKeys,
    header: &Header<'_>,
    pn: u64,
    pn_len: usize,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt = Vec::new();
    let Some(packet) = begin(&mut pkt, header, pn, pn_len) else {
        return Vec::new();
    };
    pkt.extend_from_slice(payload);
    seal(keys, &mut pkt, &packet);
    pkt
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
    if len > 20 || pkt.len() < start + len {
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

/// What a peer that breaks RFC 9000 sends: `pkt`, which `keys` protect, sealed again with `bits`
/// also set in its first byte.
#[cfg(test)]
pub(crate) fn set_first_byte_bits(
    keys: &PacketKeys,
    pkt: &[u8],
    dcid_len: usize,
    bits: u8,
) -> Vec<u8> {
    let pn_offset = match parse_long_header(pkt) {
        Some(header) => header.pn_offset,
        None => 1 + dcid_len,
    };
    let mut opened = pkt.to_vec();
    let (first, pn, payload) = open(keys, &mut opened, pn_offset, 0, |_| &keys.packet)
        .expect("These keys protect the packet");
    let pn_len = usize::from(first & 0x03) + 1;
    let mut packet = pkt[..pn_offset].to_vec();
    packet[0] = first | bits;
    packet.extend_from_slice(&pn.to_be_bytes()[8 - pn_len..]);
    packet.extend_from_slice(&opened[payload]);
    // A long header keeps its length field: the payload is as long as before.
    let unsealed = Unsealed {
        start: 0,
        pn_offset,
        pn_len,
        pn,
        length_at: None,
    };
    seal(keys, &mut packet, &unsealed);
    packet
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protect::Suite;
    use crate::testing::hex;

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
        assert!(initial(b"dcid", &[0; 257]).is_empty());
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
            unprotect_short(&keys, &next_key(&secret), false, &mut pkt, dcid.len(), 0)
                .expect("해제");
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
        let long = protect_long(
            &client,
            ptype::INITIAL,
            b"DCID",
            b"SCID",
            &[],
            2,
            4,
            &[1; 30],
        );
        let short = protect_short(&client, b"DCID", 2, 4, &[1; 30], true);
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

        assert_eq!(open_long(&long), (0, vec![1; 30]));
        assert_eq!(open_short(&short), (0, vec![1; 30]));
        let long = set_first_byte_bits(&client, &long, 4, 0x0c);
        let short = set_first_byte_bits(&client, &short, 4, 0x18);
        assert_eq!(open_long(&long), (0x0c, vec![1; 30]));
        assert_eq!(open_short(&short), (0x18, vec![1; 30]));
    }

    #[test]
    /// RFC 9001 samples 16 bytes from 4 past the packet number start, so a payload that would end
    /// before that is padded with PADDING frames.
    fn short_payload_is_padded_for_the_sample() {
        let secret = [0x5au8; 32];
        let keys = Suite::INITIAL.keys(&secret);
        let mut pkt = protect_short(&keys, &[], 3, 1, &[0x01], false);
        assert_eq!(pkt.len(), 1 + 1 + 3 + 16);

        let (sp, _) =
            unprotect_short(&keys, &next_key(&secret), false, &mut pkt, 0, 2).expect("해제");
        assert_eq!(sp.payload, [0x01, 0, 0]);
    }

    #[test]
    /// The shape a server sends to a client using zero-length connection IDs.
    fn short_packet_with_zero_length_dcid_roundtrips() {
        let secret = [0x5au8; 32];
        let keys = Suite::INITIAL.keys(&secret);
        let mut pkt = protect_short(&keys, &[], 7, 4, &[0x1e], false);
        assert!(!pkt.is_empty());

        let (sp, _) =
            unprotect_short(&keys, &next_key(&secret), false, &mut pkt, 0, 0).expect("해제");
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
}
