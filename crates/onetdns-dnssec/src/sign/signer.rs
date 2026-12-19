//! A zone's signing keys, the DNSKEY, CDS and CDNSKEY records that publish them, and the RRSIGs
//! they make.

use onetdns_proto::{DnsClass, Name, RData, Record, RecordType};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::SigningKey;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use zeroize::{Zeroize, Zeroizing};

use super::ml_dsa::MlDsa44Key;
use crate::{signed_data, Dnskey, Ds, Rrsig};

/// Tolerates clock skew between validators and this server.
pub(super) const INCEPTION_SKEW: u64 = 3_600;
/// Shorter means more re-signing; longer means a revoked key stays usable longer.
pub(super) const VALIDITY: u64 = 14 * 86_400;

/// Algorithm 15 signs more cheaply, but validators that lack it treat the zone as insecure, so the
/// default stays 13.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SignAlgorithm {
    #[default]
    EcdsaP256,
    Ed25519,
    /// Its signatures do not fit a UDP answer, so signed answers go over TCP.
    MlDsa44,
}

impl SignAlgorithm {
    pub fn number(self) -> u8 {
        match self {
            SignAlgorithm::EcdsaP256 => 13,
            SignAlgorithm::Ed25519 => 15,
            SignAlgorithm::MlDsa44 => 18,
        }
    }

    /// `None` for an unknown name.
    pub fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "ecdsap256" => Some(SignAlgorithm::EcdsaP256),
            "ed25519" => Some(SignAlgorithm::Ed25519),
            "mldsa44" => Some(SignAlgorithm::MlDsa44),
            _ => None,
        }
    }
}

/// The single source of the algorithm number: signatures, DNSKEYs and PEM all branch here.
enum SignKey {
    EcdsaP256(SigningKey),
    Ed25519(Box<ed25519_dalek::SigningKey>),
    MlDsa44(MlDsa44Key),
}

impl SignKey {
    fn algorithm(&self) -> SignAlgorithm {
        match self {
            SignKey::EcdsaP256(_) => SignAlgorithm::EcdsaP256,
            SignKey::Ed25519(_) => SignAlgorithm::Ed25519,
            SignKey::MlDsa44(_) => SignAlgorithm::MlDsa44,
        }
    }

    /// Rehashes a seed that is not a valid key.
    fn from_seed(algorithm: SignAlgorithm, seed: [u8; 32]) -> Self {
        match algorithm {
            SignAlgorithm::EcdsaP256 => SignKey::EcdsaP256(key_from_seed(seed)),
            SignAlgorithm::Ed25519 => {
                let mut seed = Zeroizing::new(seed);
                let key = ed25519_dalek::SigningKey::from_bytes(&seed);
                seed.zeroize();
                SignKey::Ed25519(Box::new(key))
            }
            SignAlgorithm::MlDsa44 => {
                let seed = Zeroizing::new(seed);
                SignKey::MlDsa44(MlDsa44Key(onetdns_core::ml_dsa::SigningKey::from_seed(
                    &seed,
                )))
            }
        }
    }

    fn sign(&self, data: &[u8]) -> Vec<u8> {
        match self {
            SignKey::EcdsaP256(key) => {
                let signature: p256::ecdsa::Signature = key.sign(data);
                signature.to_bytes().to_vec()
            }
            SignKey::Ed25519(key) => {
                use ed25519_dalek::Signer as _;
                key.sign(data).to_bytes().to_vec()
            }
            SignKey::MlDsa44(key) => key.0.sign(data),
        }
    }

    /// x||y for P-256, the 32-byte key for Ed25519, the encoded key for ML-DSA-44.
    fn public_key(&self) -> Vec<u8> {
        match self {
            SignKey::EcdsaP256(key) => {
                let point = key.verifying_key().to_sec1_point(false);
                let mut pk = Vec::with_capacity(64);
                pk.extend_from_slice(
                    point
                        .x()
                        .expect("P-256 public key must have an x coordinate"),
                );
                pk.extend_from_slice(
                    point
                        .y()
                        .expect("P-256 public key must have a y coordinate"),
                );
                pk
            }
            SignKey::Ed25519(key) => key.verifying_key().to_bytes().to_vec(),
            SignKey::MlDsa44(key) => key.0.public_key().to_vec(),
        }
    }

    fn to_pkcs8_pem(&self) -> Option<Zeroizing<String>> {
        match self {
            SignKey::EcdsaP256(key) => key.to_pkcs8_pem(Default::default()).ok(),
            SignKey::Ed25519(key) => key.to_pkcs8_pem(Default::default()).ok(),
            SignKey::MlDsa44(key) => key.to_pkcs8_pem(Default::default()).ok(),
        }
    }

    /// The PEM says which algorithm it holds.
    fn from_pkcs8_pem(pem: &str) -> Option<Self> {
        if let Ok(key) = SigningKey::from_pkcs8_pem(pem) {
            return Some(SignKey::EcdsaP256(key));
        }
        if let Ok(key) = ed25519_dalek::SigningKey::from_pkcs8_pem(pem) {
            return Some(SignKey::Ed25519(Box::new(key)));
        }
        MlDsa44Key::from_pkcs8_pem(pem).ok().map(SignKey::MlDsa44)
    }
}

/// Without a KSK the one key also serves as the SEP. With one, the KSK signs the DNSKEY RRset
/// and the ZSK signs the rest.
pub struct ZoneSigner {
    /// Signs everything when there is no KSK.
    key: SignKey,
    /// Signs only the DNSKEY RRset.
    ksk: Option<SignKey>,

    /// The zone apex: signer name and DNSKEY owner.
    pub owner: Name,

    /// Published in the DNSKEY RRset for a rollover but not used to sign.
    published_extra: Vec<Dnskey>,
}

impl ZoneSigner {
    /// One ZSK that also serves as the SEP.
    pub fn generate(owner: Name, seed: [u8; 32]) -> ZoneSigner {
        Self::generate_with(owner, seed, SignAlgorithm::default())
    }

    pub fn generate_with(owner: Name, seed: [u8; 32], algorithm: SignAlgorithm) -> ZoneSigner {
        ZoneSigner {
            key: SignKey::from_seed(algorithm, seed),
            ksk: None,
            owner,
            published_extra: Vec::new(),
        }
    }

    pub fn algorithm(&self) -> SignAlgorithm {
        self.key.algorithm()
    }

    /// Only the KSK goes to the parent as a DS, so the ZSK can roll freely.
    pub fn generate_split(owner: Name, zsk_seed: [u8; 32], ksk_seed: [u8; 32]) -> ZoneSigner {
        Self::generate_split_with(owner, zsk_seed, ksk_seed, SignAlgorithm::default())
    }

    pub fn generate_split_with(
        owner: Name,
        zsk_seed: [u8; 32],
        ksk_seed: [u8; 32],
        algorithm: SignAlgorithm,
    ) -> ZoneSigner {
        ZoneSigner {
            key: SignKey::from_seed(algorithm, zsk_seed),
            ksk: Some(SignKey::from_seed(algorithm, ksk_seed)),
            owner,
            published_extra: Vec::new(),
        }
    }

    /// Restarting with the same key keeps cached signatures valid.
    pub fn from_pkcs8_pem(pem: &str, owner: Name) -> Option<ZoneSigner> {
        let key = SignKey::from_pkcs8_pem(pem)?;
        Some(ZoneSigner {
            key,
            ksk: None,
            owner,
            published_extra: Vec::new(),
        })
    }

    /// `None` when either fails to parse: reading one and generating the other would publish a
    /// DNSKEY that does not match the signing key.
    pub fn from_pkcs8_pems(
        zsk_pem: &str,
        ksk_pem: Option<&str>,
        owner: Name,
    ) -> Option<ZoneSigner> {
        let key = SignKey::from_pkcs8_pem(zsk_pem)?;
        let ksk = match ksk_pem {
            Some(p) => Some(SignKey::from_pkcs8_pem(p)?),
            None => None,
        };
        Some(ZoneSigner {
            key,
            ksk,
            owner,
            published_extra: Vec::new(),
        })
    }

    /// A rollover publishes the new key first and moves signing only after validators have seen it;
    /// switching at once fails validation in between.
    pub fn with_published_keys(mut self, extra: Vec<Dnskey>) -> Self {
        self.published_extra = extra;
        self
    }

    /// Keeps the key across restarts.
    pub fn to_pkcs8_pem(&self) -> Option<Zeroizing<String>> {
        self.key.to_pkcs8_pem()
    }

    /// `None` when the keys are not split.
    pub fn ksk_pem(&self) -> Option<Zeroizing<String>> {
        self.ksk.as_ref()?.to_pkcs8_pem()
    }

    pub fn is_split(&self) -> bool {
        self.ksk.is_some()
    }

    /// The ZSK, the KSK if any, and the prepublished keys.
    pub fn dnskeys(&self) -> Vec<Dnskey> {
        let mut v = vec![self.dnskey()];
        if let Some(k) = self.ksk_dnskey() {
            v.push(k);
        }
        v.extend(self.published_extra.iter().cloned());
        v
    }

    /// Flags 257 (SEP) when there is no KSK, 256 otherwise.
    pub fn dnskey(&self) -> Dnskey {
        let flags = if self.ksk.is_some() { 256 } else { 257 };
        dnskey_of(&self.key, flags)
    }

    /// Always flagged SEP.
    pub fn ksk_dnskey(&self) -> Option<Dnskey> {
        self.ksk.as_ref().map(|k| dnskey_of(k, 257))
    }

    pub fn dnskey_records(&self, ttl: u32) -> Vec<Record> {
        let mut v = vec![Record {
            name: self.owner.clone(),
            rtype: RecordType(48),
            class: DnsClass::IN,
            ttl,
            rdata: RData::Unknown(48, self.dnskey().rdata_bytes()),
        }];
        if let Some(ksk) = self.ksk_dnskey() {
            v.push(Record {
                name: self.owner.clone(),
                rtype: RecordType(48),
                class: DnsClass::IN,
                ttl,
                rdata: RData::Unknown(48, ksk.rdata_bytes()),
            });
        }

        for k in &self.published_extra {
            v.push(Record {
                name: self.owner.clone(),
                rtype: RecordType(48),
                class: DnsClass::IN,
                ttl,
                rdata: RData::Unknown(48, k.rdata_bytes()),
            });
        }
        v
    }

    /// From the KSK if any, else the ZSK. The parent points at this key, so it must not change when
    /// the ZSK rolls.
    pub fn ds(&self) -> Option<Ds> {
        let key = self.ksk_dnskey().unwrap_or_else(|| self.dnskey());
        Ds::from_dnskey(&key, &self.owner, 2)
    }

    /// The child's request for the parent's DS. The parent applies it as is, so it must match the
    /// real SEP key or the delegation breaks.
    pub fn cds_cdnskey_records(&self, ttl: u32) -> Vec<Record> {
        let key = self.ksk_dnskey().unwrap_or_else(|| self.dnskey());
        let Some(ds) = self.ds() else {
            return Vec::new();
        };
        vec![
            Record {
                name: self.owner.clone(),
                rtype: RecordType(59),
                class: DnsClass::IN,
                ttl,
                rdata: RData::Unknown(59, ds.rdata_bytes()),
            },
            Record {
                name: self.owner.clone(),
                rtype: RecordType(60),
                class: DnsClass::IN,
                ttl,
                rdata: RData::Unknown(60, key.rdata_bytes()),
            },
        ]
    }

    /// Microseconds per Ed25519 signature, for comparison with algorithm 13.
    pub fn bench_ed25519_sign_us(iterations: usize) -> f64 {
        if iterations == 0 {
            return 0.0;
        }
        use ed25519_dalek::Signer as _;
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x42u8; 32]);
        let message = [0x5au8; 32];
        let started = std::time::Instant::now();
        for _ in 0..iterations {
            let signature = key.sign(std::hint::black_box(&message));
            std::hint::black_box(&signature);
        }
        started.elapsed().as_secs_f64() * 1e6 / iterations as f64
    }

    /// Microseconds per signature over a fixed digest, measuring the curve operation alone.
    pub fn bench_raw_sign_us(&self, iterations: usize) -> f64 {
        if iterations == 0 {
            return 0.0;
        }
        let digest = [0x5au8; 32];
        let started = std::time::Instant::now();
        for _ in 0..iterations {
            std::hint::black_box(self.key.sign(std::hint::black_box(&digest)));
        }
        started.elapsed().as_secs_f64() * 1e6 / iterations as f64
    }

    /// The KSK signs the DNSKEY RRset and the ZSK the rest. The labels field leaves out a leading
    /// `*`, since validators use it to undo wildcard expansion. `None` for an empty RRset.
    pub fn sign_rrset(&self, rrset: &[Record], now: u64) -> Option<Record> {
        let first = rrset.first()?;
        let (signing_key, key_tag) = if first.rtype.0 == 48 {
            match (self.ksk.as_ref(), self.ksk_dnskey()) {
                (Some(key), Some(dnskey)) => (key, dnskey.key_tag()),
                _ => (&self.key, self.dnskey().key_tag()),
            }
        } else {
            (&self.key, self.dnskey().key_tag())
        };

        let labels = first
            .name
            .labels()
            .iter()
            .filter(|l| !l.is_empty() && *l != b"*")
            .count() as u8;
        let mut meta = Rrsig {
            type_covered: first.rtype.0,
            algorithm: signing_key.algorithm().number(),
            labels,
            original_ttl: first.ttl,
            expiration: (now + VALIDITY) as u32,
            inception: now.saturating_sub(INCEPTION_SKEW) as u32,
            key_tag,
            signer: self.owner.clone(),
            signature: Vec::new(),
        };
        let data = signed_data(&meta, rrset);
        meta.signature = signing_key.sign(&data);
        Some(Record {
            name: first.name.clone(),
            rtype: RecordType(46),
            class: DnsClass::IN,
            ttl: first.ttl,
            rdata: RData::Unknown(46, meta.rdata_bytes()),
        })
    }
}

/// Rehashes a seed outside the group order: the chance is negligible, but key generation must not
/// panic.
fn key_from_seed(seed: [u8; 32]) -> SigningKey {
    let mut seed = Zeroizing::new(seed);
    loop {
        if let Ok(k) = SigningKey::from_bytes((&*seed).into()) {
            return k;
        }
        use sha2::Digest as _;
        let next = sha2::Sha256::digest(seed.as_slice()).into();
        seed.zeroize();
        *seed = next;
    }
}

/// The public part of a stored ZSK, for the prepublication list.
pub fn zsk_dnskey_from_pkcs8_pem(pem: &str) -> Option<Dnskey> {
    let key = SignKey::from_pkcs8_pem(pem)?;
    Some(dnskey_of(&key, 256))
}

fn dnskey_of(key: &SignKey, flags: u16) -> Dnskey {
    Dnskey {
        flags,
        protocol: 3,
        algorithm: key.algorithm().number(),
        public_key: key.public_key(),
    }
}
