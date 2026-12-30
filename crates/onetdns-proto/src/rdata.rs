//! Record types and RDATA: per-type parsing, validation, and encoding. Unknown types keep their raw
//! bytes in RData::Unknown and are relayed as is. Obsolete types that hold names keep their bytes
//! too, with any compressed name written out whole: a pointer copied into another message would
//! aim at the wrong place there.

mod canonical;
pub mod obsolete;
mod ttl;

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::name::Name;
use crate::wire::{Reader, Writer};
use crate::ProtoError;
pub use ttl::{normalize_ttls, MAX_TTL};

/// A newtype rather than an enum, so unknown types are carried as values and caching and relaying
/// need no code change for each new type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
    pub const CDS: RecordType = RecordType(59);
    pub const CDNSKEY: RecordType = RecordType(60);
    pub const SVCB: RecordType = RecordType(64);
    pub const HTTPS: RecordType = RecordType(65);
    pub const CAA: RecordType = RecordType(257);
    pub const ANY: RecordType = RecordType(255);

    /// The registered mnemonic, or "UNKNOWN".
    pub fn name(self) -> &'static str {
        match MNEMONICS.binary_search_by_key(&self.0, |&(code, _)| code) {
            Ok(at) => MNEMONICS[at].1,
            Err(_) => "UNKNOWN",
        }
    }

    /// The registered mnemonic, or the RFC 3597 `TYPEnnn` form, which [`RecordType::from_name`]
    /// reads back.
    pub fn text(self) -> std::borrow::Cow<'static, str> {
        match MNEMONICS.binary_search_by_key(&self.0, |&(code, _)| code) {
            Ok(at) => MNEMONICS[at].1.into(),
            Err(_) => format!("TYPE{}", self.0).into(),
        }
    }

    /// A registered mnemonic in any case, or the RFC 3597 `TYPEnnn` form.
    pub fn from_name(text: &str) -> Option<RecordType> {
        let number = text
            .get(..4)
            .filter(|prefix| prefix.eq_ignore_ascii_case("TYPE"))
            .and_then(|_| text.get(4..))
            .filter(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
        if let Some(digits) = number {
            return digits.parse().ok().map(RecordType);
        }
        MNEMONICS
            .iter()
            .find(|(_, name)| name.eq_ignore_ascii_case(text))
            .map(|&(code, _)| RecordType(code))
    }

    /// An RFC 6895 data type: not OPT, a query or meta type, or a reserved number.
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

/// OPT uses this field for the UDP payload size, and UPDATE (RFC 2136) uses 254 and 255 as
/// operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DnsClass(pub u16);

#[allow(non_upper_case_globals)]
impl DnsClass {
    pub const IN: DnsClass = DnsClass(1);
}

/// Size directly sets cache cost: the largest variant prices every cached record, so rare large
/// variants are boxed (SOA, NAPTR). A test pins the size.
///
/// record_type() always matches the variant; the message encoder compares it with each record's
/// TYPE field and refuses to encode on a mismatch.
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
        /// Lower is tried first.
        priority: u16,
        /// Share among records of equal priority.
        weight: u16,
        port: u16,
        target: Name,
    },

    Caa {
        /// Holds the critical bit: whether this entry must be understood.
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
        /// 0 means AliasMode, which hands off to another name.
        priority: u16,
        target: Name,
        params: Box<[(u16, Box<[u8]>)]>,
    },

    Https {
        /// 0 means AliasMode, which hands off to another name.
        priority: u16,
        target: Name,
        params: Box<[(u16, Box<[u8]>)]>,
    },

    /// A type this server does not interpret; the bytes are relayed as is.
    Unknown(u16, Vec<u8>),
}

/// NAPTR RDATA (RFC 3403); boxed in RData because of its size.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Naptr {
    pub order: u16,
    pub preference: u16,
    pub flags: Vec<u8>,
    pub services: Vec<u8>,
    pub regexp: Vec<u8>,
    pub replacement: Name,
}

/// Compare `serial` with RFC 1982 serial arithmetic; a plain comparison would keep a wrapped serial
/// newest forever.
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

/// Length-prefixed character-string, at most 255 octets.
fn read_char_string(r: &mut Reader) -> Result<Vec<u8>, ProtoError> {
    let n = r.u8()? as usize;
    Ok(r.bytes(n)?.to_vec())
}

/// Longer than 255 octets fails the encoding instead of truncating.
fn write_char_string(w: &mut Writer, s: &[u8]) {
    let Ok(n) = u8::try_from(s.len()) else {
        w.fail("DNS character string exceeds 255 bytes");
        return;
    };
    w.push_u8(n);
    w.push_bytes(s);
}

/// SVCB/HTTPS parameter syntax (RFC 9460). Keys must be strictly increasing and 65535 is reserved;
/// the ordering also lets the mandatory self-reference check use binary search. Priority 0 is
/// AliasMode, where parameters have no defined meaning, so only the order is checked.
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

    /// What its allocations take from the heap. Character strings cost their `Vec` header each,
    /// which a TXT record of empty strings has many of.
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

    /// The encoder checks this against the TYPE field.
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

    /// Checks internal RDATA constraints before encoding; only SVCB/HTTPS have any. Keeps
    /// hand-built values from going out in a form the parser would refuse.
    pub fn validate(&self) -> Result<(), ProtoError> {
        match self {
            RData::Svcb {
                priority, params, ..
            }
            | RData::Https {
                priority, params, ..
            } => validate_svcb_params(*priority, params),
            _ => Ok(()),
        }
    }

    /// `rdlen` is the declared RDATA length. Variable-length tails (CAA value, TLSA data) are sized
    /// from it, and checked_sub catches one shorter than the fixed part. The caller
    /// (Record::parse_inner) has already narrowed Reader::limit to the end of the RDATA, so name
    /// parsing cannot read past its own record.
    ///
    /// Unknown types are kept as Unknown.
    pub fn parse(rtype: RecordType, r: &mut Reader, rdlen: usize) -> Result<RData, ProtoError> {
        Self::parse_with(rtype, r, rdlen, Name::parse)
    }

    /// RDATA outside any message, such as the RFC 3597 generic form in a zone file. A compression
    /// pointer has nothing to point into there, so names may not use one, and the bytes must end
    /// where the RDATA does.
    pub fn from_uncompressed_wire(rtype: RecordType, bytes: &[u8]) -> Result<RData, ProtoError> {
        let mut r = Reader::new(bytes);
        let rdata = Self::parse_with(rtype, &mut r, bytes.len(), Name::parse_uncompressed)?;
        if r.remaining() != 0 {
            return Err(ProtoError::Message("RDATA length does not match".into()));
        }
        Ok(rdata)
    }

    /// `name` reads every domain name in the RDATA.
    #[expect(clippy::too_many_lines)]
    fn parse_with(
        rtype: RecordType,
        r: &mut Reader,
        rdlen: usize,
        name: impl Fn(&mut Reader) -> Result<Name, ProtoError>,
    ) -> Result<RData, ProtoError> {
        Ok(match rtype {
            RecordType::A => {
                let b = r.bytes(4)?;
                RData::A(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
            }
            RecordType::AAAA => {
                let b = r.bytes(16)?;
                let mut a = [0u8; 16];
                a.copy_from_slice(b);
                RData::Aaaa(Ipv6Addr::from(a))
            }
            RecordType::NS => RData::Ns(name(r)?),
            RecordType::CNAME => RData::Cname(name(r)?),
            RecordType::DNAME => RData::Dname(name(r)?),
            RecordType::PTR => RData::Ptr(name(r)?),
            RecordType::MX => RData::Mx {
                preference: r.u16()?,
                exchange: name(r)?,
            },
            RecordType::TXT => {
                let end = r.pos + rdlen;
                let mut chunks = vec![];
                while r.pos < end {
                    let n = r.u8()? as usize;
                    chunks.push(r.bytes(n)?.to_vec());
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
                let tag = Box::from(r.bytes(tag_len)?);
                let vlen = rdlen.checked_sub(2 + tag_len).ok_or(ProtoError::Eof)?;
                let value = Box::from(r.bytes(vlen)?);
                RData::Caa { flags, tag, value }
            }
            RecordType::TLSA => {
                let usage = r.u8()?;
                let selector = r.u8()?;
                let matching = r.u8()?;
                let dlen = rdlen.checked_sub(3).ok_or(ProtoError::Eof)?;
                RData::Tlsa {
                    usage,
                    selector,
                    matching,
                    data: r.bytes(dlen)?.to_vec(),
                }
            }
            RecordType::SSHFP => {
                let algorithm = r.u8()?;
                let fp_type = r.u8()?;
                let flen = rdlen.checked_sub(2).ok_or(ProtoError::Eof)?;
                RData::Sshfp {
                    algorithm,
                    fp_type,
                    fingerprint: r.bytes(flen)?.to_vec(),
                }
            }
            RecordType::NAPTR => {
                let order = r.u16()?;
                let preference = r.u16()?;
                let flags = read_char_string(r)?;
                let services = read_char_string(r)?;
                let regexp = read_char_string(r)?;
                let replacement = name(r)?;
                RData::Naptr(Box::new(Naptr {
                    order,
                    preference,
                    flags,
                    services,
                    regexp,
                    replacement,
                }))
            }
            RecordType::URI => {
                let priority = r.u16()?;
                let weight = r.u16()?;
                let tlen = rdlen.checked_sub(4).ok_or(ProtoError::Eof)?;
                RData::Uri {
                    priority,
                    weight,
                    target: r.bytes(tlen)?.to_vec(),
                }
            }
            RecordType::SVCB | RecordType::HTTPS => {
                let end = r.pos + rdlen;
                let priority = r.u16()?;
                let target = Name::parse_uncompressed(r)?;
                let mut params = Vec::new();
                while r.pos < end {
                    let key = r.u16()?;
                    let plen = r.u16()? as usize;
                    params.push((key, Box::from(r.bytes(plen)?)));
                }
                validate_svcb_params(priority, &params)?;
                if rtype == RecordType::SVCB {
                    RData::Svcb {
                        priority,
                        target,
                        params: params.into_boxed_slice(),
                    }
                } else {
                    RData::Https {
                        priority,
                        target,
                        params: params.into_boxed_slice(),
                    }
                }
            }
            other => match obsolete::expand(other, r, rdlen, name) {
                Some(expanded) => RData::Unknown(other.0, expanded?),
                None => RData::Unknown(other.0, r.bytes(rdlen)?.to_vec()),
            },
        })
    }

    /// Writes the RDATA body; the caller backpatches the length. Only types defined in RFC 1035 may
    /// compress names in RDATA. RFC 3597 forbids it elsewhere because a pointer means something
    /// only inside its message, so a party copying the RDATA whole would produce names pointing at
    /// the wrong place. SRV, NAPTR, DNAME, SVCB, and HTTPS fall under this.
    #[expect(clippy::too_many_lines)]
    pub fn encode(&self, w: &mut Writer) {
        match self {
            RData::A(ip) => w.push_bytes(&ip.octets()),
            RData::Aaaa(ip) => w.push_bytes(&ip.octets()),
            RData::Ns(n) | RData::Cname(n) | RData::Ptr(n) => n.encode(w),
            RData::Dname(n) => n.encode_uncompressed(w),
            RData::Mx {
                preference,
                exchange,
            } => {
                w.push_u16(*preference);
                exchange.encode(w);
            }
            RData::Txt(chunks) => {
                for c in chunks {
                    let Ok(len) = u8::try_from(c.len()) else {
                        w.fail("TXT string exceeds 255 bytes");
                        return;
                    };
                    w.push_u8(len);
                    w.push_bytes(c);
                }
            }
            RData::Soa(s) => {
                s.mname.encode(w);
                s.rname.encode(w);
                w.push_u32(s.serial);
                w.push_u32(s.refresh);
                w.push_u32(s.retry);
                w.push_u32(s.expire);
                w.push_u32(s.minimum);
            }
            RData::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                w.push_u16(*priority);
                w.push_u16(*weight);
                w.push_u16(*port);
                target.encode_uncompressed(w);
            }
            RData::Caa { flags, tag, value } => {
                w.push_u8(*flags);
                let Ok(tag_len) = u8::try_from(tag.len()) else {
                    w.fail("CAA tag exceeds 255 bytes");
                    return;
                };
                w.push_u8(tag_len);
                w.push_bytes(tag);
                w.push_bytes(value);
            }
            RData::Tlsa {
                usage,
                selector,
                matching,
                data,
            } => {
                w.push_u8(*usage);
                w.push_u8(*selector);
                w.push_u8(*matching);
                w.push_bytes(data);
            }
            RData::Sshfp {
                algorithm,
                fp_type,
                fingerprint,
            } => {
                w.push_u8(*algorithm);
                w.push_u8(*fp_type);
                w.push_bytes(fingerprint);
            }
            RData::Naptr(naptr) => {
                w.push_u16(naptr.order);
                w.push_u16(naptr.preference);
                write_char_string(w, &naptr.flags);
                write_char_string(w, &naptr.services);
                write_char_string(w, &naptr.regexp);
                naptr.replacement.encode_uncompressed(w);
            }
            RData::Uri {
                priority,
                weight,
                target,
            } => {
                w.push_u16(*priority);
                w.push_u16(*weight);
                w.push_bytes(target);
            }
            RData::Svcb {
                priority,
                target,
                params,
            }
            | RData::Https {
                priority,
                target,
                params,
            } => {
                if let Err(error) = validate_svcb_params(*priority, params) {
                    w.fail(error.to_string());
                    return;
                }
                w.push_u16(*priority);
                target.encode_uncompressed(w);
                for (key, val) in params {
                    w.push_u16(*key);
                    let Ok(len) = u16::try_from(val.len()) else {
                        w.fail("SVCB parameter exceeds 65,535 bytes");
                        return;
                    };
                    w.push_u16(len);
                    w.push_bytes(val);
                }
            }
            RData::Unknown(_, bytes) => w.push_bytes(bytes),
        }
    }
}

/// `rtype` must equal `rdata.record_type()`; the message encoder checks this and refuses mismatched
/// records.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Record {
    pub name: Name,
    pub rtype: RecordType,
    pub class: DnsClass,
    pub ttl: u32,
    pub rdata: RData,
}

impl Record {
    /// An IN-class record whose type comes from the RDATA, so the two cannot disagree.
    pub fn new(name: Name, ttl: u32, rdata: RData) -> Self {
        Self {
            rtype: rdata.record_type(),
            name,
            class: DnsClass::IN,
            ttl,
            rdata,
        }
    }

    /// The HINFO RFC 8482 answers an ANY query with in place of the name's records: CPU "RFC8482",
    /// OS empty. HINFO has no structured RDATA here, so it is built as wire bytes.
    pub fn rfc8482_hinfo(name: Name) -> Self {
        const TTL: u32 = 3600;
        const CPU: &[u8] = b"RFC8482";
        let mut wire = Vec::with_capacity(CPU.len() + 2);
        wire.push(CPU.len() as u8);
        wire.extend_from_slice(CPU);
        wire.push(0);
        Self::new(name, TTL, RData::Unknown(13, wire))
    }

    /// Bytes the record holds in memory, itself and its allocations. Caches charge an answer the
    /// sum, so one of thousands of records counts for what it holds. A name shared with another
    /// record is counted in each.
    pub fn footprint(&self) -> usize {
        std::mem::size_of::<Record>() + self.name.heap_bytes() + self.rdata.heap_bytes()
    }

    /// Empty RDATA is accepted only where the type allows it.
    pub fn parse(r: &mut Reader) -> Result<Record, ProtoError> {
        Self::parse_inner(r, None)
    }

    /// Prerequisite-section records of UPDATE. Classes NONE (254) and ANY (255) only ask whether a
    /// name exists, so an empty RDATA is normal there.
    pub(crate) fn parse_update_empty(r: &mut Reader) -> Result<Record, ProtoError> {
        Self::parse_inner(r, Some(&[254, 255]))
    }

    /// Update-section records. Class ANY (255) is a delete, so an empty RDATA is normal; NONE must
    /// carry the data to delete and is not accepted empty.
    pub(crate) fn parse_update_operation(r: &mut Reader) -> Result<Record, ProtoError> {
        Self::parse_inner(r, Some(&[255]))
    }

    /// Narrows Reader::limit to the declared end while reading the RDATA, then restores it, so name
    /// parsing cannot cross the record boundary. Afterwards the cursor must sit exactly at that
    /// end, which refuses records whose declared length disagrees with what was consumed.
    /// `empty_rdata_classes` lists the classes allowed an empty RDATA; only UPDATE sections pass
    /// any.
    fn parse_inner(
        r: &mut Reader,
        empty_rdata_classes: Option<&[u16]>,
    ) -> Result<Record, ProtoError> {
        let name = Name::parse(r)?;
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
        let parsed = if rdlen == 0
            && empty_rdata_classes.is_some_and(|classes| classes.contains(&class.0))
        {
            Ok(RData::Unknown(rtype.0, Vec::new()))
        } else {
            RData::parse(rtype, r, rdlen)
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
        self.encode_with_ttl(w, self.ttl);
    }

    /// Writes the record with another TTL field value. Only for OPT, whose TTL field carries
    /// extended rcode, version, and DO; the extended rcode merged into the header goes back into
    /// this field.
    pub(crate) fn encode_with_ttl(&self, w: &mut Writer, ttl: u32) {
        self.name.encode(w);
        w.push_u16(self.rtype.0);
        w.push_u16(self.class.0);
        w.push_u32(ttl);
        let at = w.placeholder_u16();
        self.rdata.encode(w);
        w.backpatch_len(at);
    }
}

#[cfg(test)]
#[path = "../tests/unit/rdata.rs"]
mod tests;
