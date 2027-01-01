use onetdns_proto::{Name, RData, Reader, Record, RecordType};

use crate::DnssecError;

pub(crate) fn raw(record: &Record, rtype: RecordType) -> Option<&[u8]> {
    match &record.rdata {
        RData::Unknown(kind, raw) if *kind == rtype.0 => Some(raw),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dnskey {
    /// Bit 7 zone key, bit 8 revoked, bit 15 SEP.
    pub flags: u16,
    pub protocol: u8,
    pub algorithm: u8,
    pub public_key: Vec<u8>,
}

impl Dnskey {
    pub fn parse(raw: &[u8]) -> Option<Dnskey> {
        let mut r = Reader::new(raw);
        let flags = r.u16().ok()?;
        let protocol = r.u8().ok()?;
        let algorithm = r.u8().ok()?;
        Some(Dnskey {
            flags,
            protocol,
            algorithm,
            public_key: raw.get(r.pos..)?.to_vec(),
        })
    }

    pub fn from_record(rec: &Record) -> Option<Dnskey> {
        Dnskey::parse(raw(rec, RecordType::DNSKEY)?)
    }

    pub fn footprint(&self) -> usize {
        std::mem::size_of::<Self>() + onetdns_proto::heap_block(self.public_key.capacity())
    }

    pub fn rdata_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(4 + self.public_key.len());
        v.extend_from_slice(&self.flags.to_be_bytes());
        v.push(self.protocol);
        v.push(self.algorithm);
        v.extend_from_slice(&self.public_key);
        v
    }

    /// RFC 4034. Different keys can share a tag, and a hostile zone can make all of them equal.
    pub fn key_tag(&self) -> u16 {
        let flags = self.flags.to_be_bytes();
        let mut ac: u32 = (u32::from(flags[0]) << 8) + u32::from(flags[1]);
        ac += (u32::from(self.protocol) << 8) + u32::from(self.algorithm);

        for (i, b) in self.public_key.iter().enumerate() {
            ac += if i & 1 == 0 {
                u32::from(*b) << 8
            } else {
                u32::from(*b)
            };
        }
        ac += (ac >> 16) & 0xFFFF;
        (ac & 0xFFFF) as u16
    }

    pub fn is_zone_key(&self) -> bool {
        self.flags & 0x0100 != 0
    }

    pub fn is_sep(&self) -> bool {
        self.flags & 0x0001 != 0
    }

    pub fn is_revoked(&self) -> bool {
        self.flags & 0x0080 != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ds {
    pub key_tag: u16,
    pub algorithm: u8,
    pub digest_type: u8,
    pub digest: Vec<u8>,
}

impl Ds {
    pub fn footprint(&self) -> usize {
        std::mem::size_of::<Self>() + onetdns_proto::heap_block(self.digest.capacity())
    }

    pub fn parse(raw: &[u8]) -> Option<Ds> {
        let mut r = Reader::new(raw);
        let key_tag = r.u16().ok()?;
        let algorithm = r.u8().ok()?;
        let digest_type = r.u8().ok()?;
        Some(Ds {
            key_tag,
            algorithm,
            digest_type,
            digest: raw.get(r.pos..)?.to_vec(),
        })
    }

    pub fn from_record(rec: &Record) -> Option<Ds> {
        Ds::parse(raw(rec, RecordType::DS)?)
    }

    pub fn from_dnskey(key: &Dnskey, owner: &Name, digest_type: u8) -> Option<Ds> {
        Some(Ds {
            key_tag: key.key_tag(),
            algorithm: key.algorithm,
            digest_type,
            digest: digest(digest_type, &ds_digest_input(key, owner)).ok()?,
        })
    }

    pub fn rdata_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(4 + self.digest.len());
        v.extend_from_slice(&self.key_tag.to_be_bytes());
        v.push(self.algorithm);
        v.push(self.digest_type);
        v.extend_from_slice(&self.digest);
        v
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rrsig {
    pub type_covered: u16,
    pub algorithm: u8,
    pub labels: u8,
    /// The TTL in the signed data; the received one shrinks in caches.
    pub original_ttl: u32,
    /// Compared as RFC 1982 serials.
    pub expiration: u32,
    pub inception: u32,
    pub key_tag: u16,
    pub signer: Name,
    pub signature: Vec<u8>,
}

impl Rrsig {
    pub fn parse(raw: &[u8]) -> Option<Rrsig> {
        let mut r = Reader::new(raw);
        let type_covered = r.u16().ok()?;
        let algorithm = r.u8().ok()?;
        let labels = r.u8().ok()?;
        let original_ttl = r.u32().ok()?;
        let expiration = r.u32().ok()?;
        let inception = r.u32().ok()?;
        let key_tag = r.u16().ok()?;
        let signer = Name::parse(&mut r).ok()?;
        Some(Rrsig {
            type_covered,
            algorithm,
            labels,
            original_ttl,
            expiration,
            inception,
            key_tag,
            signer,
            signature: raw.get(r.pos..)?.to_vec(),
        })
    }

    pub fn from_record(rec: &Record) -> Option<Rrsig> {
        Rrsig::parse(raw(rec, RecordType::RRSIG)?)
    }

    pub fn footprint(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.signer.heap_bytes()
            + onetdns_proto::heap_block(self.signature.capacity())
    }

    /// RFC 4035: at most the original TTL and the time left before expiry.
    pub fn lifetime(&self, now: u32) -> u32 {
        let left = self.expiration.wrapping_sub(now);
        self.original_ttl
            .min(if left < 0x8000_0000 { left } else { 0 })
    }

    pub fn rdata_bytes(&self) -> Vec<u8> {
        let signer = self.signer.as_uncompressed_wire().len();
        let mut v = Vec::with_capacity(18 + signer + self.signature.len());
        v.extend_from_slice(&self.type_covered.to_be_bytes());
        v.push(self.algorithm);
        v.push(self.labels);
        v.extend_from_slice(&self.original_ttl.to_be_bytes());
        v.extend_from_slice(&self.expiration.to_be_bytes());
        v.extend_from_slice(&self.inception.to_be_bytes());
        v.extend_from_slice(&self.key_tag.to_be_bytes());
        self.signer.push_canonical_key(&mut v);
        v.extend_from_slice(&self.signature);
        v
    }
}

pub(crate) fn ds_digest_input(key: &Dnskey, owner: &Name) -> Vec<u8> {
    let mut input = Vec::with_capacity(4 + key.public_key.len() + 32);
    owner.push_canonical_key(&mut input);
    input.extend_from_slice(&key.flags.to_be_bytes());
    input.push(key.protocol);
    input.push(key.algorithm);
    input.extend_from_slice(&key.public_key);
    input
}

pub(crate) fn digest(digest_type: u8, input: &[u8]) -> Result<Vec<u8>, DnssecError> {
    #[cfg(test)]
    crate::testing::DS_DIGEST_CALLS.with(|calls| calls.set(calls.get() + 1));
    use sha2::Digest as _;
    Ok(match digest_type {
        2 => sha2::Sha256::digest(input).to_vec(),
        4 => sha2::Sha384::digest(input).to_vec(),
        t => return Err(DnssecError::Unsupported(t)),
    })
}

#[cfg(test)]
#[path = "../tests/unit/records.rs"]
mod tests;
