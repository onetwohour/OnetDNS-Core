mod encode;
pub mod obsolete;

pub use encode::WireRecord;

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::name::Name;
use crate::wire::{Reader, Writer};
use crate::ProtoError;

/// RFC 2181: a larger TTL counts as 0.
pub const MAX_TTL: u32 = 0x7fff_ffff;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordType(pub u16);

#[allow(non_upper_case_globals)]
impl RecordType {
    pub const A: RecordType = RecordType(1);
    pub const NS: RecordType = RecordType(2);
    pub const CNAME: RecordType = RecordType(5);
    pub const SOA: RecordType = RecordType(6);
    pub const PTR: RecordType = RecordType(12);
    pub const MX: RecordType = RecordType(15);
    pub const TXT: RecordType = RecordType(16);
    pub const AAAA: RecordType = RecordType(28);
    pub const NAPTR: RecordType = RecordType(35);
    pub const DNAME: RecordType = RecordType(39);
    pub const SRV: RecordType = RecordType(33);
    pub const SSHFP: RecordType = RecordType(44);
    pub const TLSA: RecordType = RecordType(52);
    pub const URI: RecordType = RecordType(256);
    pub const OPT: RecordType = RecordType(41);
    pub const DS: RecordType = RecordType(43);
    pub const RRSIG: RecordType = RecordType(46);
    pub const NSEC: RecordType = RecordType(47);
    pub const DNSKEY: RecordType = RecordType(48);
    pub const NSEC3: RecordType = RecordType(50);
    pub const NSEC3PARAM: RecordType = RecordType(51);
    pub const CDS: RecordType = RecordType(59);
    pub const CDNSKEY: RecordType = RecordType(60);
    pub const ZONEMD: RecordType = RecordType(63);
    pub const SVCB: RecordType = RecordType(64);
    pub const HTTPS: RecordType = RecordType(65);
    pub const CAA: RecordType = RecordType(257);
    pub const TSIG: RecordType = RecordType(250);
    pub const ANY: RecordType = RecordType(255);

    pub fn name(self) -> &'static str {
        match MNEMONICS.binary_search_by_key(&self.0, |&(code, _)| code) {
            Ok(at) => MNEMONICS[at].1,
            Err(_) => "UNKNOWN",
        }
    }

    pub fn text(self) -> std::borrow::Cow<'static, str> {
        match MNEMONICS.binary_search_by_key(&self.0, |&(code, _)| code) {
            Ok(at) => MNEMONICS[at].1.into(),
            Err(_) => format!("TYPE{}", self.0).into(),
        }
    }

    pub fn from_name(text: &str) -> Option<RecordType> {
        let numbered = text
            .get(..4)
            .filter(|prefix| prefix.eq_ignore_ascii_case("TYPE"))
            .and_then(|_| RecordType::from_number(&text[4..]));
        numbered.or_else(|| {
            let mut known = MNEMONICS.iter();
            let named = known.find(|(_, name)| name.eq_ignore_ascii_case(text));
            named.map(|&(code, _)| RecordType(code))
        })
    }

    /// In a zone file a number alone is a TTL.
    pub fn from_name_or_number(text: &str) -> Option<RecordType> {
        RecordType::from_name(text).or_else(|| RecordType::from_number(text))
    }

    fn from_number(digits: &str) -> Option<RecordType> {
        let unsigned = Some(digits).filter(|digits| !digits.starts_with('+'));
        unsigned?.parse().ok().map(RecordType)
    }

    pub fn is_data(self) -> bool {
        !matches!(self.0, 0 | 41 | 128..=255 | 0xF000..=0xFEFF | 0xFFFF)
    }
}

/// Every type IANA registers with a mnemonic, by number, except that 255 reads as ANY.
const MNEMONICS: [(u16, &str); 95] = [
    (1, "A"),
    (2, "NS"),
    (3, "MD"),
    (4, "MF"),
    (5, "CNAME"),
    (6, "SOA"),
    (7, "MB"),
    (8, "MG"),
    (9, "MR"),
    (10, "NULL"),
    (11, "WKS"),
    (12, "PTR"),
    (13, "HINFO"),
    (14, "MINFO"),
    (15, "MX"),
    (16, "TXT"),
    (17, "RP"),
    (18, "AFSDB"),
    (19, "X25"),
    (20, "ISDN"),
    (21, "RT"),
    (22, "NSAP"),
    (23, "NSAP-PTR"),
    (24, "SIG"),
    (25, "KEY"),
    (26, "PX"),
    (27, "GPOS"),
    (28, "AAAA"),
    (29, "LOC"),
    (30, "NXT"),
    (31, "EID"),
    (32, "NIMLOC"),
    (33, "SRV"),
    (34, "ATMA"),
    (35, "NAPTR"),
    (36, "KX"),
    (37, "CERT"),
    (38, "A6"),
    (39, "DNAME"),
    (40, "SINK"),
    (41, "OPT"),
    (42, "APL"),
    (43, "DS"),
    (44, "SSHFP"),
    (45, "IPSECKEY"),
    (46, "RRSIG"),
    (47, "NSEC"),
    (48, "DNSKEY"),
    (49, "DHCID"),
    (50, "NSEC3"),
    (51, "NSEC3PARAM"),
    (52, "TLSA"),
    (53, "SMIMEA"),
    (55, "HIP"),
    (56, "NINFO"),
    (57, "RKEY"),
    (58, "TALINK"),
    (59, "CDS"),
    (60, "CDNSKEY"),
    (61, "OPENPGPKEY"),
    (62, "CSYNC"),
    (63, "ZONEMD"),
    (64, "SVCB"),
    (65, "HTTPS"),
    (66, "DSYNC"),
    (99, "SPF"),
    (100, "UINFO"),
    (101, "UID"),
    (102, "GID"),
    (103, "UNSPEC"),
    (104, "NID"),
    (105, "L32"),
    (106, "L64"),
    (107, "LP"),
    (108, "EUI48"),
    (109, "EUI64"),
    (128, "NXNAME"),
    (249, "TKEY"),
    (250, "TSIG"),
    (251, "IXFR"),
    (252, "AXFR"),
    (253, "MAILB"),
    (254, "MAILA"),
    (255, "ANY"),
    (256, "URI"),
    (257, "CAA"),
    (258, "AVC"),
    (259, "DOA"),
    (260, "AMTRELAY"),
    (261, "RESINFO"),
    (262, "WALLET"),
    (263, "CLA"),
    (264, "IPN"),
    (32768, "TA"),
    (32769, "DLV"),
];

/// OPT keeps its UDP payload size here; UPDATE uses 254 and 255 as operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DnsClass(pub u16);

#[allow(non_upper_case_globals)]
impl DnsClass {
    pub const IN: DnsClass = DnsClass(1);
}

/// The largest variant prices every cached record, so rare large ones are boxed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[repr(C)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ns(Name),
    Cname(Name),
    Dname(Name),
    Ptr(Name),
    Mx {
        preference: u16,
        exchange: Name,
    },
    Txt(Vec<Vec<u8>>),

    Soa(Box<Soa>),
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: Name,
    },

    Caa {
        flags: u8,
        tag: Box<[u8]>,
        value: Box<[u8]>,
    },

    Tlsa {
        usage: u8,
        selector: u8,
        matching: u8,
        data: Vec<u8>,
    },

    Sshfp {
        algorithm: u8,
        fp_type: u8,
        fingerprint: Vec<u8>,
    },

    Naptr(Box<Naptr>),

    Uri {
        priority: u16,
        weight: u16,
        target: Vec<u8>,
    },

    Svcb {
        priority: u16,
        target: Name,
        params: Box<[(u16, Box<[u8]>)]>,
    },

    Https {
        priority: u16,
        target: Name,
        params: Box<[(u16, Box<[u8]>)]>,
    },

    Unknown(u16, Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Naptr {
    pub order: u16,
    pub preference: u16,
    pub flags: Vec<u8>,
    pub services: Vec<u8>,
    pub regexp: Vec<u8>,
    pub replacement: Name,
}

/// `serial` wraps, so it compares as RFC 1982 says.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Soa {
    pub mname: Name,
    pub rname: Name,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

fn read_char_string(r: &mut Reader) -> Result<Vec<u8>, ProtoError> {
    let n = r.u8()? as usize;
    Ok(r.bytes(n)?.to_vec())
}

type SvcbParams = Box<[(u16, Box<[u8]>)]>;

fn read_svcb(r: &mut Reader) -> Result<(u16, Name, SvcbParams), ProtoError> {
    let priority = r.u16()?;
    let target = Name::parse_uncompressed(r)?;
    let mut params = Vec::new();
    while r.remaining() > 0 {
        let key = r.u16()?;
        let len = r.u16()? as usize;
        params.push((key, Box::from(r.bytes(len)?)));
    }
    validate_svcb_params(priority, &params)?;
    Ok((priority, target, params.into_boxed_slice()))
}

/// RFC 9460: keys strictly increase, 65535 is reserved, and AliasMode ignores parameters.
fn validate_svcb_params(priority: u16, params: &[(u16, Box<[u8]>)]) -> Result<(), ProtoError> {
    if params.windows(2).any(|pair| pair[0].0 >= pair[1].0) {
        return Err(ProtoError::Message(
            "SVCB parameter keys are not strictly increasing".into(),
        ));
    }
    if params.last().is_some_and(|(key, _)| *key == u16::MAX) {
        return Err(ProtoError::Message(
            "SVCB parameter key 65535 is reserved".into(),
        ));
    }

    if priority == 0 {
        return Ok(());
    }

    let has = |key| params.binary_search_by_key(&key, |(key, _)| *key).is_ok();
    for (key, value) in params {
        match *key {
            0 => {
                if value.is_empty() || value.len() % 2 != 0 {
                    return Err(ProtoError::Message(
                        "SVCB mandatory value must be a non-empty list of u16 keys".into(),
                    ));
                }
                let mut previous = None;
                for bytes in value.chunks_exact(2) {
                    let listed = u16::from_be_bytes([bytes[0], bytes[1]]);
                    if listed == 0
                        || previous.is_some_and(|previous| listed <= previous)
                        || !has(listed)
                    {
                        return Err(ProtoError::Message(
                            "SVCB mandatory key list is not self-consistent".into(),
                        ));
                    }
                    previous = Some(listed);
                }
            }
            1 => {
                let mut position = 0usize;
                while position < value.len() {
                    let len = usize::from(value[position]);
                    position += 1;
                    if len == 0 || position.saturating_add(len) > value.len() {
                        return Err(ProtoError::Message(
                            "Invalid length prefix in SVCB alpn value".into(),
                        ));
                    }
                    position += len;
                }
                if position == 0 {
                    return Err(ProtoError::Message("SVCB alpn value is empty".into()));
                }
            }
            2 if !value.is_empty() || !has(1) => {
                return Err(ProtoError::Message(
                    "SVCB no-default-alpn must be empty and requires alpn".into(),
                ));
            }
            3 if value.len() != 2 => {
                return Err(ProtoError::Message(
                    "SVCB port value must be exactly 2 bytes".into(),
                ));
            }
            4 if value.is_empty() || value.len() % 4 != 0 => {
                return Err(ProtoError::Message("Invalid SVCB ipv4hint length".into()));
            }
            6 if value.is_empty() || value.len() % 16 != 0 => {
                return Err(ProtoError::Message("Invalid SVCB ipv6hint length".into()));
            }
            _ => {}
        }
    }
    Ok(())
}

impl RData {
    pub fn soa(soa: Soa) -> Self {
        Self::Soa(Box::new(soa))
    }

    pub fn heap_bytes(&self) -> usize {
        use crate::heap_block as block;
        use std::mem::size_of;
        fn blocks(sizes: impl Iterator<Item = usize>) -> usize {
            sizes.map(block).sum()
        }
        match self {
            RData::A(_) | RData::Aaaa(_) => 0,
            RData::Ns(name) | RData::Cname(name) | RData::Dname(name) | RData::Ptr(name) => {
                name.heap_bytes()
            }
            RData::Mx { exchange, .. } => exchange.heap_bytes(),
            RData::Txt(chunks) => {
                block(chunks.capacity() * size_of::<Vec<u8>>())
                    + blocks(chunks.iter().map(Vec::capacity))
            }
            RData::Soa(soa) => {
                block(size_of::<Soa>()) + soa.mname.heap_bytes() + soa.rname.heap_bytes()
            }
            RData::Srv { target, .. } => target.heap_bytes(),
            RData::Caa { tag, value, .. } => block(tag.len()) + block(value.len()),
            RData::Tlsa { data, .. } => block(data.capacity()),
            RData::Sshfp { fingerprint, .. } => block(fingerprint.capacity()),
            RData::Naptr(naptr) => {
                let strings = [&naptr.flags, &naptr.services, &naptr.regexp];
                block(size_of::<Naptr>())
                    + blocks(strings.into_iter().map(Vec::capacity))
                    + naptr.replacement.heap_bytes()
            }
            RData::Uri { target, .. } => block(target.capacity()),
            RData::Svcb { target, params, .. } | RData::Https { target, params, .. } => {
                target.heap_bytes()
                    + block(params.len() * size_of::<(u16, Box<[u8]>)>())
                    + blocks(params.iter().map(|(_, value)| value.len()))
            }
            RData::Unknown(_, bytes) => block(bytes.capacity()),
        }
    }

    pub fn record_type(&self) -> RecordType {
        match self {
            RData::A(_) => RecordType::A,
            RData::Aaaa(_) => RecordType::AAAA,
            RData::Ns(_) => RecordType::NS,
            RData::Cname(_) => RecordType::CNAME,
            RData::Dname(_) => RecordType::DNAME,
            RData::Ptr(_) => RecordType::PTR,
            RData::Mx { .. } => RecordType::MX,
            RData::Txt(_) => RecordType::TXT,
            RData::Soa(_) => RecordType::SOA,
            RData::Srv { .. } => RecordType::SRV,
            RData::Caa { .. } => RecordType::CAA,
            RData::Tlsa { .. } => RecordType::TLSA,
            RData::Sshfp { .. } => RecordType::SSHFP,
            RData::Naptr(_) => RecordType::NAPTR,
            RData::Uri { .. } => RecordType::URI,
            RData::Svcb { .. } => RecordType::SVCB,
            RData::Https { .. } => RecordType::HTTPS,
            RData::Unknown(t, _) => RecordType(*t),
        }
    }

    /// Reads up to the reader's limit.
    pub fn parse(rtype: RecordType, r: &mut Reader) -> Result<RData, ProtoError> {
        Self::parse_with(rtype, r, Name::parse)
    }

    pub fn from_uncompressed_wire(rtype: RecordType, bytes: &[u8]) -> Result<RData, ProtoError> {
        let mut r = Reader::new(bytes);
        let rdata = Self::parse_with(rtype, &mut r, Name::parse_uncompressed)?;
        if r.remaining() != 0 {
            return Err(ProtoError::Message("RDATA length does not match".into()));
        }
        Ok(rdata)
    }

    fn parse_with(
        rtype: RecordType,
        r: &mut Reader,
        name: impl Fn(&mut Reader) -> Result<Name, ProtoError>,
    ) -> Result<RData, ProtoError> {
        Ok(match rtype {
            RecordType::A => RData::A(Ipv4Addr::from(r.array::<4>()?)),
            RecordType::AAAA => RData::Aaaa(Ipv6Addr::from(r.array::<16>()?)),
            RecordType::NS => RData::Ns(name(r)?),
            RecordType::CNAME => RData::Cname(name(r)?),
            RecordType::DNAME => RData::Dname(name(r)?),
            RecordType::PTR => RData::Ptr(name(r)?),
            RecordType::MX => RData::Mx {
                preference: r.u16()?,
                exchange: name(r)?,
            },
            RecordType::TXT => {
                let mut chunks = vec![];
                while r.remaining() > 0 {
                    chunks.push(read_char_string(r)?);
                }
                RData::Txt(chunks)
            }
            RecordType::SOA => RData::Soa(Box::new(Soa {
                mname: name(r)?,
                rname: name(r)?,
                serial: r.u32()?,
                refresh: r.u32()?,
                retry: r.u32()?,
                expire: r.u32()?,
                minimum: r.u32()?,
            })),
            RecordType::SRV => RData::Srv {
                priority: r.u16()?,
                weight: r.u16()?,
                port: r.u16()?,
                target: name(r)?,
            },
            RecordType::CAA => {
                let flags = r.u8()?;
                let tag_len = r.u8()? as usize;
                RData::Caa {
                    flags,
                    tag: Box::from(r.bytes(tag_len)?),
                    value: Box::from(r.rest()),
                }
            }
            RecordType::TLSA => RData::Tlsa {
                usage: r.u8()?,
                selector: r.u8()?,
                matching: r.u8()?,
                data: r.rest().to_vec(),
            },
            RecordType::SSHFP => RData::Sshfp {
                algorithm: r.u8()?,
                fp_type: r.u8()?,
                fingerprint: r.rest().to_vec(),
            },
            RecordType::NAPTR => RData::Naptr(Box::new(Naptr {
                order: r.u16()?,
                preference: r.u16()?,
                flags: read_char_string(r)?,
                services: read_char_string(r)?,
                regexp: read_char_string(r)?,
                replacement: name(r)?,
            })),
            RecordType::URI => RData::Uri {
                priority: r.u16()?,
                weight: r.u16()?,
                target: r.rest().to_vec(),
            },
            RecordType::SVCB => {
                let (priority, target, params) = read_svcb(r)?;
                RData::Svcb {
                    priority,
                    target,
                    params,
                }
            }
            RecordType::HTTPS => {
                let (priority, target, params) = read_svcb(r)?;
                RData::Https {
                    priority,
                    target,
                    params,
                }
            }
            other => match obsolete::expand(other, r, name) {
                Some(expanded) => RData::Unknown(other.0, expanded?),
                None => RData::Unknown(other.0, r.rest().to_vec()),
            },
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Record {
    pub name: Name,
    pub rtype: RecordType,
    pub class: DnsClass,
    pub ttl: u32,
    pub rdata: RData,
}

impl Record {
    pub fn new(name: Name, ttl: u32, rdata: RData) -> Self {
        Self {
            rtype: rdata.record_type(),
            name,
            class: DnsClass::IN,
            ttl,
            rdata,
        }
    }

    /// RFC 2308: a denial lasts as long as the SOA that came with it, or its MINIMUM if lower.
    pub fn negative_ttl(&self) -> Option<u32> {
        match &self.rdata {
            RData::Soa(soa) => Some(self.ttl.min(soa.minimum)),
            _ => None,
        }
    }

    pub fn rfc8482_hinfo(name: Name) -> Self {
        const TTL: u32 = 3600;
        const CPU: &[u8] = b"RFC8482";
        let mut wire = Vec::with_capacity(CPU.len() + 2);
        wire.push(CPU.len() as u8);
        wire.extend_from_slice(CPU);
        wire.push(0);
        Self::new(name, TTL, RData::Unknown(13, wire))
    }

    pub fn footprint(&self) -> usize {
        std::mem::size_of::<Record>() + self.name.heap_bytes() + self.rdata.heap_bytes()
    }

    pub fn footprint_with_spare<'a>(records: &'a Vec<Record>, above: Option<&'a Name>) -> usize {
        let spare = records.capacity() - records.len();
        spare * std::mem::size_of::<Record>() + Self::footprint_of(records, above)
    }

    pub fn footprint_of<'a>(records: &'a [Record], mut above: Option<&'a Name>) -> usize {
        let sizes = records.iter().map(|record| {
            let above = above.replace(&record.name);
            let shared = above.filter(|above| above.shares(&record.name));
            record.footprint() - shared.map_or(0, Name::heap_bytes)
        });
        sizes.sum()
    }

    pub fn parse(r: &mut Reader) -> Result<Record, ProtoError> {
        let name = Name::parse(r)?;
        Self::parse_after_name(r, name, &[])
    }

    pub(crate) fn parse_after_name(
        r: &mut Reader,
        name: Name,
        empty_rdata_classes: &[u16],
    ) -> Result<Record, ProtoError> {
        let rtype = RecordType(r.u16()?);
        let class = DnsClass(r.u16()?);
        let ttl = r.u32()?;
        let rdlen = r.u16()? as usize;
        let start = r.pos;
        let end = start.checked_add(rdlen).ok_or(ProtoError::Eof)?;
        if end > r.limit {
            return Err(ProtoError::Eof);
        }
        let previous_limit = r.limit;
        r.limit = end;
        let parsed = if rdlen == 0 && empty_rdata_classes.contains(&class.0) {
            Ok(RData::Unknown(rtype.0, Vec::new()))
        } else {
            RData::parse(rtype, r)
        };
        r.limit = previous_limit;
        let rdata = parsed?;
        if r.pos != end {
            return Err(ProtoError::Name("RDATA length does not match".into()));
        }
        Ok(Record {
            name,
            rtype,
            class,
            ttl,
            rdata,
        })
    }

    pub fn encode(&self, w: &mut Writer) {
        self.name.encode(w);
        self.rdata
            .encode_after_owner(w, self.rtype, self.class.0, self.ttl);
    }

    pub(crate) fn encode_checked(&self, w: &mut Writer) -> Result<(), ProtoError> {
        let held = self.rdata.record_type();
        if self.rtype != held {
            return Err(ProtoError::Message(format!(
                "DNS record TYPE {} does not match RDATA TYPE {}",
                self.rtype.0, held.0
            )));
        }
        if held == RecordType::OPT {
            return Err(ProtoError::Message(
                "An OPT record belongs to the message, not to a section".into(),
            ));
        }
        self.encode(w);
        w.check()
    }

    /// RFC 8945 puts it behind every other record.
    pub(crate) fn is_signature(&self) -> bool {
        self.rtype == RecordType::TSIG
    }
}

impl Record {
    pub(crate) fn covered_type(&self) -> u16 {
        match &self.rdata {
            RData::Unknown(_, raw) if self.rtype == RecordType::RRSIG => raw
                .first_chunk()
                .map_or(0, |&rtype| u16::from_be_bytes(rtype)),
            _ => 0,
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/rdata.rs"]
mod tests;
