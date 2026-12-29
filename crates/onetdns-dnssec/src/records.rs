//! DNSKEY, DS and RRSIG: parsing their RDATA, key tags, and the DS digest of a key.

use onetdns_proto::{Name, RData, Reader, Record};

use crate::DnssecError;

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
        match &rec.rdata {
            RData::Unknown(_, raw) => Dnskey::parse(raw),
            _ => None,
        }
    }

    /// Bytes the key holds in memory, itself and its allocation.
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

    /// The RFC 4034 key tag, a hint and not an identifier: different keys can share it, and a
    /// hostile zone can make them all equal (KeyTrap). A matching tag still needs a real
    /// verification, and attempts need a cap. Allocation-free, since it runs in the N x M candidate
    /// loop.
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

    /// Keys without this bit never validate an RRset.
    pub fn is_zone_key(&self) -> bool {
        self.flags & 0x0100 != 0
    }

    /// Marks a KSK by convention; validation does not depend on it.
    pub fn is_sep(&self) -> bool {
        self.flags & 0x0001 != 0
    }

    /// RFC 5011. A revoked key validates nothing.
    pub fn is_revoked(&self) -> bool {
        self.flags & 0x0080 != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ds {
    /// A hint, not an identifier.
    pub key_tag: u16,
    pub algorithm: u8,
    /// Only SHA-256 (2) and SHA-384 (4) are accepted.
    pub digest_type: u8,
    pub digest: Vec<u8>,
}

impl Ds {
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

    /// CDS has the same format.
    pub fn from_record(rec: &Record) -> Option<Ds> {
        match &rec.rdata {
            RData::Unknown(_, raw) => Ds::parse(raw),
            _ => None,
        }
    }

    /// The digest covers the canonical owner name too, so a key cannot be moved to another zone.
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
    /// Fewer labels than the owner name means wildcard expansion.
    pub labels: u8,
    /// The TTL in the signed data; the received TTL shrinks in caches and would break validation.
    pub original_ttl: u32,
    /// Compared in RFC 1982 serial arithmetic.
    pub expiration: u32,
    pub inception: u32,
    pub key_tag: u16,
    /// Must be the zone apex; enforcing it excludes signatures by other zones' keys.
    pub signer: Name,
    pub signature: Vec<u8>,
}

impl Rrsig {
    /// The signer name is never compressed.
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
        match &rec.rdata {
            RData::Unknown(_, raw) => Rrsig::parse(raw),
            _ => None,
        }
    }

    /// Bytes the signature holds in memory, itself and its allocations.
    pub fn footprint(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.signer.heap_bytes()
            + onetdns_proto::heap_block(self.signature.capacity())
    }

    /// How long what this signature covers may be cached at `now`: RFC 4035 bounds it by the
    /// Original TTL and the time left before expiry.
    pub fn lifetime(&self, now: u32) -> u32 {
        let left = self.expiration.wrapping_sub(now);
        self.original_ttl
            .min(if left < 0x8000_0000 { left } else { 0 })
    }

    /// The signed data uses the RDATA without the signature.
    pub fn rdata_bytes(&self) -> Vec<u8> {
        let mut v = Vec::new();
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

/// Built once, without an intermediate DNSKEY RDATA allocation.
pub(crate) fn ds_digest_input(key: &Dnskey, owner: &Name) -> Vec<u8> {
    let mut input = Vec::with_capacity(4 + key.public_key.len() + 32);
    owner.push_canonical_key(&mut input);
    input.extend_from_slice(&key.flags.to_be_bytes());
    input.push(key.protocol);
    input.push(key.algorithm);
    input.extend_from_slice(&key.public_key);
    input
}

#[cfg(test)]
thread_local! {
    pub(crate) static DS_DIGEST_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// SHA-1 is not supported.
pub(crate) fn digest(digest_type: u8, input: &[u8]) -> Result<Vec<u8>, DnssecError> {
    #[cfg(test)]
    DS_DIGEST_CALLS.with(|calls| calls.set(calls.get() + 1));
    use sha2::Digest as _;
    Ok(match digest_type {
        2 => sha2::Sha256::digest(input).to_vec(),
        4 => sha2::Sha384::digest(input).to_vec(),
        t => return Err(DnssecError::Unsupported(t)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::test_key;

    #[test]
    fn parse_roundtrips() {
        let (_, key) = test_key();
        let raw = key.rdata_bytes();
        assert_eq!(Dnskey::parse(&raw), Some(key.clone()));

        assert_ne!(key.key_tag(), 0);

        let mut raw = Vec::new();
        raw.extend_from_slice(&1u16.to_be_bytes());
        raw.push(15);
        raw.push(2);
        raw.extend_from_slice(&3600u32.to_be_bytes());
        raw.extend_from_slice(&100u32.to_be_bytes());
        raw.extend_from_slice(&50u32.to_be_bytes());
        raw.extend_from_slice(&0xABCDu16.to_be_bytes());
        Name::from_str("example.com")
            .unwrap()
            .push_canonical_key(&mut raw);
        raw.extend_from_slice(&[0xDE, 0xAD]);
        let sig = Rrsig::parse(&raw).unwrap();
        assert_eq!(sig.type_covered, 1);
        assert_eq!(sig.key_tag, 0xABCD);
        assert_eq!(sig.signer.to_ascii_lower(), "example.com");
        assert_eq!(sig.signature, vec![0xDE, 0xAD]);

        let mut dsraw = Vec::new();
        dsraw.extend_from_slice(&0x1234u16.to_be_bytes());
        dsraw.push(15);
        dsraw.push(2);
        dsraw.extend_from_slice(&[1, 2, 3, 4]);
        let ds = Ds::parse(&dsraw).unwrap();
        assert_eq!(ds.key_tag, 0x1234);
        assert_eq!(ds.digest, vec![1, 2, 3, 4]);
    }

    #[test]
    fn a_signature_lives_until_its_original_ttl_or_expiry() {
        let now = u32::MAX - 10;
        let signature = |original_ttl, expiration| Rrsig {
            type_covered: 1,
            algorithm: 13,
            labels: 1,
            original_ttl,
            expiration,
            inception: 0,
            key_tag: 1,
            signer: Name::root(),
            signature: Vec::new(),
        };
        assert_eq!(signature(60, now.wrapping_add(300)).lifetime(now), 60);
        assert_eq!(signature(3600, now.wrapping_add(300)).lifetime(now), 300);
        assert_eq!(
            signature(3600, now - 1).lifetime(now),
            0,
            "만료된 서명이 수명을 남겼습니다"
        );
    }
}
