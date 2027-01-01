//! A feature that makes a response depend on more must close the wire lane.

use onetdns_proto::wire::HEADER_LEN;
use onetdns_proto::{is_hop_by_hop, DnsClass, Labels, OptionReader, RecordType, EMPTY_OPT_LEN};

use super::key::{key_flags, INLINE_REQUEST_KEY_CAPACITY};
use crate::cache::key::TYPE_AND_CLASS_LEN;

pub struct KeyBuffer([u8; INLINE_REQUEST_KEY_CAPACITY]);

impl Default for KeyBuffer {
    fn default() -> Self {
        Self([0; INLINE_REQUEST_KEY_CAPACITY])
    }
}

pub struct ScannedQuery<'a> {
    pub id: [u8; 2],
    pub question: &'a [u8],
    pub name: Labels<'a>,
    pub qtype: RecordType,
    pub rd: bool,
    pub cd: bool,
    pub edns: Option<ScannedEdns<'a>>,
    pub key: &'a [u8],
}

#[derive(Clone, Copy)]
pub struct ScannedEdns<'a> {
    pub udp_payload: u16,
    pub dnssec_ok: bool,
    pub options: &'a [u8],
}

impl<'a> ScannedQuery<'a> {
    pub fn canonical_name(&self) -> &'a [u8] {
        &self.key[1..=self.name.wire.len()]
    }

    pub fn options(&self) -> OptionReader<'a> {
        OptionReader::new(self.edns.map_or(&[], |edns| edns.options))
    }
}

/// Must reject every query the structured cache makes no key for.
pub fn scan_query<'a>(packet: &'a [u8], key: &'a mut KeyBuffer) -> Option<ScannedQuery<'a>> {
    #[cfg(any(test, feature = "testing"))]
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

    let (name, behind) = Labels::split_from(rest)?;
    let (&[t0, t1, c0, c1], behind) = behind.split_first_chunk::<TYPE_AND_CLASS_LEN>()?;
    let question = &rest[..name.wire.len() + TYPE_AND_CLASS_LEN];
    let qtype = u16::from_be_bytes([t0, t1]);
    if u16::from_be_bytes([c0, c1]) != DnsClass::IN.0
        || matches!(qtype, 0 | 41 | 250 | 251 | 252 | 253 | 254 | 255)
    {
        return None;
    }
    let edns = if additionals == 1 {
        Some(scan_opt(behind)?)
    } else if behind.is_empty() {
        None
    } else {
        return None;
    };

    let (rd, ad, cd) = (flags2 & 0x01 != 0, flags3 & 0x20 != 0, flags3 & 0x10 != 0);
    let (key, named) = (&mut key.0, 1 + name.wire.len());
    key.get_mut(1..named)?.copy_from_slice(name.wire);
    // A label's length is below every letter.
    key.make_ascii_lowercase();
    key[0] = key_flags(rd, ad, cd, edns.is_some_and(|edns| edns.dnssec_ok));
    let asked = named + TYPE_AND_CLASS_LEN;
    key.get_mut(named..asked)?
        .copy_from_slice(&[t0, t1, c0, c1]);
    let options = edns.map_or(&[][..], |edns| edns.options);
    let len = push_kept_options(key, asked, options)?;
    Some(ScannedQuery {
        id: [id0, id1],
        question,
        name,
        qtype: RecordType(qtype),
        rd,
        cd,
        edns,
        key: key.get(..len)?,
    })
}

/// The parser takes the first TTL byte for RCODE bits, which the structured key rejects.
#[inline(always)]
fn scan_opt(record: &[u8]) -> Option<ScannedEdns<'_>> {
    let (&[0, t0, t1, p0, p1, 0, 0, z0, _, l0, l1], options) =
        record.split_first_chunk::<EMPTY_OPT_LEN>()?
    else {
        return None;
    };
    if u16::from_be_bytes([t0, t1]) != RecordType::OPT.0
        || options.len() != usize::from(u16::from_be_bytes([l0, l1]))
    {
        return None;
    }
    Some(ScannedEdns {
        udp_payload: u16::from_be_bytes([p0, p1]),
        dnssec_ok: z0 & 0x80 != 0,
        options,
    })
}

#[inline(always)]
fn push_kept_options(key: &mut [u8], mut len: usize, options: &[u8]) -> Option<usize> {
    let mut options = OptionReader::new(options);
    loop {
        let from = options.unread();
        let Some((code, _)) = options.next() else {
            return from.is_empty().then_some(len);
        };
        if !is_hop_by_hop(code) {
            let option = &from[..from.len() - options.unread().len()];
            let room = key.get_mut(len..len + option.len())?;
            room.copy_from_slice(option);
            len += option.len();
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/cache/wire.rs"]
mod tests;
