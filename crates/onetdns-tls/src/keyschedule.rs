use std::sync::LazyLock;

use crate::handshake::HandshakeMsg;
use crate::kdf::{Derived, Hash, HashValue, Kdf, Mac};
use crate::msg::consts;

pub fn suite_params(suite: u16) -> Option<(Hash, usize)> {
    match suite {
        consts::TLS_AES_128_GCM_SHA256 => Some((Hash::Sha256, 16)),
        consts::TLS_AES_256_GCM_SHA384 => Some((Hash::Sha384, 32)),
        consts::TLS_CHACHA20_POLY1305_SHA256 => Some((Hash::Sha256, 32)),
        _ => None,
    }
}

pub fn traffic_update(hash: Hash, secret: &[u8]) -> Derived {
    Kdf::new(hash, secret).derive("traffic upd", &[])
}

pub fn resumption_psk(hash: Hash, res_master: &[u8], nonce: &[u8]) -> Derived {
    Kdf::new(hash, res_master).derive("resumption", nonce)
}

pub fn finished_verify_data(hash: Hash, base_key: &[u8], transcript_hash: &[u8]) -> HashValue {
    let key = Kdf::new(hash, base_key).derive("finished", &[]);
    Mac::new(hash, &key).sign([transcript_hash])
}

#[derive(Clone)]
pub struct Transcript(Running);

#[derive(Clone)]
enum Running {
    Sha256(sha2::Sha256),
    Sha384(sha2::Sha384),
}

impl Transcript {
    pub fn new(hash: Hash) -> Self {
        use sha2::Digest as _;
        Self(match hash {
            Hash::Sha256 => Running::Sha256(sha2::Sha256::new()),
            Hash::Sha384 => Running::Sha384(sha2::Sha384::new()),
        })
    }

    pub(crate) fn algorithm(&self) -> Hash {
        match &self.0 {
            Running::Sha256(_) => Hash::Sha256,
            Running::Sha384(_) => Hash::Sha384,
        }
    }

    pub fn update(&mut self, msg_wire: &[u8]) {
        use sha2::Digest as _;
        match &mut self.0 {
            Running::Sha256(running) => running.update(msg_wire),
            Running::Sha384(running) => running.update(msg_wire),
        }
    }

    pub(crate) fn add(&mut self, message: &HandshakeMsg) {
        self.update(&message.header());
        self.update(&message.body);
    }

    pub fn hash(&self) -> HashValue {
        use sha2::Digest as _;
        match &self.0 {
            Running::Sha256(running) => HashValue::new(&running.clone().finalize()),
            Running::Sha384(running) => HashValue::new(&running.clone().finalize()),
        }
    }

    /// RFC 8446 requires it after a HelloRetryRequest.
    pub fn replace_with_message_hash(&mut self) {
        let first_hello = self.hash();
        *self = Self::new(self.algorithm());
        self.update(&[254, 0, 0, first_hello.len() as u8]);
        self.update(&first_hello);
    }
}

struct Fixed {
    empty_hash: HashValue,
    salt_without_psk: HashValue,
}

impl Fixed {
    fn of(hash: Hash) -> &'static Self {
        static SHA256: LazyLock<Fixed> = LazyLock::new(|| Fixed::new(Hash::Sha256));
        static SHA384: LazyLock<Fixed> = LazyLock::new(|| Fixed::new(Hash::Sha384));
        match hash {
            Hash::Sha256 => &SHA256,
            Hash::Sha384 => &SHA384,
        }
    }

    fn new(hash: Hash) -> Self {
        let empty_hash = hash.digest(&[]);
        let (_, early) = Kdf::extract(hash, &[], &[zeros(hash)]);
        Self {
            salt_without_psk: *early.derive("derived", &empty_hash),
            empty_hash,
        }
    }
}

fn zeros(hash: Hash) -> &'static [u8] {
    &[0; Hash::MAX_LEN][..hash.len()]
}

pub struct EarlySecrets {
    hash: Hash,
    secret: Derived,
    binder_key: Derived,
    salt: Derived,
}

impl EarlySecrets {
    pub fn new(hash: Hash, psk: &[u8]) -> Self {
        let empty_hash = &Fixed::of(hash).empty_hash;
        let (secret, early) = Kdf::extract(hash, &[], &[psk]);
        Self {
            hash,
            secret,
            binder_key: early.derive("res binder", empty_hash),
            salt: early.derive("derived", empty_hash),
        }
    }

    pub fn hash(&self) -> Hash {
        self.hash
    }

    pub fn binder(&self, truncated_hello_hash: &[u8]) -> HashValue {
        finished_verify_data(self.hash, &self.binder_key, truncated_hello_hash)
    }

    pub fn client_traffic_secret(&self, hello_hash: &[u8]) -> Derived {
        Kdf::new(self.hash, &self.secret).derive("c e traffic", hello_hash)
    }
}

pub struct KeySchedule {
    hash: Hash,
    /// The salt of the master secret, then the master secret.
    secret: Derived,
}

impl KeySchedule {
    pub fn new(
        hash: Hash,
        early: Option<&EarlySecrets>,
        exchanged: &[u8],
        transcript_hash: &[u8],
    ) -> (Self, [Derived; 2]) {
        let fixed = Fixed::of(hash);
        let salt: &[u8] = early.map_or(&fixed.salt_without_psk, |early| &early.salt);
        let (_, handshake) = Kdf::extract(hash, salt, &[exchanged]);
        let schedule = Self {
            hash,
            secret: handshake.derive("derived", &fixed.empty_hash),
        };
        let traffic = |label| handshake.derive(label, transcript_hash);
        (schedule, ["c hs traffic", "s hs traffic"].map(traffic))
    }

    pub fn hash(&self) -> Hash {
        self.hash
    }

    pub fn enter_master(&mut self, transcript_hash: &[u8]) -> [Derived; 2] {
        let (secret, master) = Kdf::extract(self.hash, &self.secret, &[zeros(self.hash)]);
        self.secret = secret;
        ["c ap traffic", "s ap traffic"].map(|label| master.derive(label, transcript_hash))
    }

    pub fn resumption_master_secret(&self, transcript_hash: &[u8]) -> Derived {
        Kdf::new(self.hash, &self.secret).derive("res master", transcript_hash)
    }
}

#[cfg(test)]
#[path = "../tests/unit/keyschedule.rs"]
mod tests;
