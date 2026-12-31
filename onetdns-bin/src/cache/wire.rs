//! A feature that makes a response depend on more must close the wire lane.

use onetdns_proto::{DnsClass, RecordType, EDNS_PADDING};

use super::entry::{HEADER_LEN, TYPE_AND_CLASS_LEN};
use super::key::{key_flags, INLINE_REQUEST_KEY_CAPACITY};

pub struct ScannedQuery<'a> {
    pub id: [u8; 2],
    pub question: &'a [u8],
    pub qtype: u16,
    pub rd: bool,
    pub cd: bool,
    pub edns: Option<ScannedEdns>,
    key: [u8; INLINE_REQUEST_KEY_CAPACITY],
}

#[derive(Clone, Copy)]
/// Options or DO mean the structured path must take the query.
pub struct ScannedEdns {
    pub udp_payload: u16,
    pub dnssec_ok: bool,
    pub has_options: bool,
}

impl<'a> ScannedQuery<'a> {
    pub fn key(&self) -> &[u8] {
        &self.key[..=self.question.len()]
    }

    pub fn qname(&self) -> &'a [u8] {
        &self.question[..self.question.len() - TYPE_AND_CLASS_LEN]
    }

    pub fn canonical_qname(&self) -> &[u8] {
        &self.key[1..=self.question.len() - TYPE_AND_CLASS_LEN]
    }
}

/// Must reject every query the structured cache makes no key for.
pub fn scan_query(packet: &[u8]) -> Option<ScannedQuery<'_>> {
    #[cfg(test)]
    super::testing::SCANS.with(|scans| scans.set(scans.get() + 1));
    let (&[id0, id1, flags2, flags3, counts @ ..], rest) =
        packet.split_first_chunk::<HEADER_LEN>()?;
    // QR, the opcode, AA, TC, RA, Z and the RCODE.
    if flags2 & 0xFE != 0 || flags3 & 0xCF != 0 {
        return None;
    }
    // One question, and at most an OPT.
    let additionals = u64::from_be_bytes(counts) ^ 1 << 48;
    if additionals > 1 {
        return None;
    }

    let mut name_len = 0;
    loop {
        match *rest.get(name_len)? {
            0 => break,
            len @ 1..=0x3F => name_len += 1 + usize::from(len),
            _ => return None,
        }
    }
    let (question, rest) = rest.split_at_checked(name_len + 1 + TYPE_AND_CLASS_LEN)?;
    let &[t0, t1, c0, c1] = question.last_chunk::<TYPE_AND_CLASS_LEN>()?;
    let qtype = u16::from_be_bytes([t0, t1]);
    if u16::from_be_bytes([c0, c1]) != DnsClass::IN.0
        || matches!(qtype, 0 | 41 | 250 | 251 | 252 | 253 | 254 | 255)
    {
        return None;
    }
    let edns = if additionals == 1 {
        Some(scan_opt(rest)?)
    } else if rest.is_empty() {
        None
    } else {
        return None;
    };

    let (rd, ad, cd) = (flags2 & 0x01 != 0, flags3 & 0x20 != 0, flags3 & 0x10 != 0);
    let mut key = [0; INLINE_REQUEST_KEY_CAPACITY];
    let copy = key.get_mut(1..=question.len())?;
    copy.copy_from_slice(question);
    // A label's length is below every letter.
    copy[..=name_len].make_ascii_lowercase();
    key[0] = key_flags(rd, ad, cd, edns.is_some_and(|edns| edns.dnssec_ok));

    Some(ScannedQuery {
        id: [id0, id1],
        question,
        qtype,
        rd,
        cd,
        edns,
        key,
    })
}

/// The parser takes the first TTL byte for RCODE bits, which the structured key rejects.
fn scan_opt(record: &[u8]) -> Option<ScannedEdns> {
    let (&[0, t0, t1, p0, p1, 0, 0, z0, _, l0, l1], mut options) =
        record.split_first_chunk::<EMPTY_OPT_LEN>()?
    else {
        return None;
    };
    if u16::from_be_bytes([t0, t1]) != RecordType::OPT.0
        || options.len() != usize::from(u16::from_be_bytes([l0, l1]))
    {
        return None;
    }
    let has_options = !options.is_empty();
    while !options.is_empty() {
        let (&[c0, c1, l0, l1], rest) = options.split_first_chunk()?;
        if u16::from_be_bytes([c0, c1]) != EDNS_PADDING {
            return None;
        }
        options = rest.get(usize::from(u16::from_be_bytes([l0, l1]))..)?;
    }
    Some(ScannedEdns {
        udp_payload: u16::from_be_bytes([p0, p1]),
        dnssec_ok: z0 & 0x80 != 0,
        has_options,
    })
}

pub(crate) const EMPTY_OPT_LEN: usize = 11;

pub(crate) fn opt_head(
    udp_payload: u16,
    dnssec_ok: bool,
    options_len: usize,
) -> [u8; EMPTY_OPT_LEN] {
    let [t0, t1] = RecordType::OPT.0.to_be_bytes();
    let [p0, p1] = udp_payload.to_be_bytes();
    let [l0, l1] = (options_len as u16).to_be_bytes();
    let dnssec_ok = u8::from(dnssec_ok) << 7;
    [0, t0, t1, p0, p1, 0, 0, dnssec_ok, 0, l0, l1]
}

#[inline]
pub(super) fn push_opt(wire: &mut Vec<u8>, udp_payload: u16, dnssec_ok: bool, options: &[u8]) {
    count_additional(wire);
    wire.extend_from_slice(&opt_head(udp_payload, dnssec_ok, options.len()));
    if !options.is_empty() {
        wire.extend_from_slice(options);
    }
}

#[inline]
pub(super) fn count_additional(wire: &mut [u8]) {
    if let Some([.., high, low]) = wire.first_chunk_mut::<HEADER_LEN>() {
        [*high, *low] = (u16::from_be_bytes([*high, *low]) + 1).to_be_bytes();
    }
}

#[cfg(test)]
#[path = "../../tests/unit/cache/wire.rs"]
mod tests;
