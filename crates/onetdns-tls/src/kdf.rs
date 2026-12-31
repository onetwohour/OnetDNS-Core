use std::ops::Deref;

use hkdf::{Hkdf, HkdfExtract};
use hmac::{Hmac, Mac as _};
use sha2::{Digest, Sha256, Sha384};
use zeroize::{DefaultIsZeroes, Zeroize, Zeroizing};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
}

impl Hash {
    pub const MAX_LEN: usize = Hash::Sha384.len();

    pub const fn len(&self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
        }
    }

    pub fn digest(&self, data: &[u8]) -> HashValue {
        match self {
            Hash::Sha256 => HashValue::new(&Sha256::digest(data)),
            Hash::Sha384 => HashValue::new(&Sha384::digest(data)),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HashValue {
    bytes: [u8; Hash::MAX_LEN],
    len: u8,
}

pub type Derived = Zeroizing<HashValue>;

impl HashValue {
    pub fn new(from: &[u8]) -> Self {
        let mut value = Self::zeros(from.len());
        value.bytes[..from.len()].copy_from_slice(from);
        value
    }

    const fn zeros(len: usize) -> Self {
        Self {
            bytes: [0; Hash::MAX_LEN],
            len: len as u8,
        }
    }
}

impl Default for HashValue {
    fn default() -> Self {
        Self::zeros(0)
    }
}

impl DefaultIsZeroes for HashValue {}

impl Deref for HashValue {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

#[derive(Clone)]
pub enum Kdf {
    Sha256(Hkdf<Sha256>),
    Sha384(Hkdf<Sha384>),
}

impl Kdf {
    pub fn new(hash: Hash, key: &[u8]) -> Self {
        match hash {
            Hash::Sha256 => Kdf::Sha256(Hkdf::from_prk(key).expect("PRK length")),
            Hash::Sha384 => Kdf::Sha384(Hkdf::from_prk(key).expect("PRK length")),
        }
    }

    pub fn extract(hash: Hash, salt: &[u8], input: &[&[u8]]) -> (Derived, Self) {
        match hash {
            Hash::Sha256 => {
                let mut extract = HkdfExtract::<Sha256>::new(Some(salt));
                input.iter().for_each(|part| extract.input_ikm(part));
                let (mut key, kdf) = extract.finalize();
                (derived(&mut key), Kdf::Sha256(kdf))
            }
            Hash::Sha384 => {
                let mut extract = HkdfExtract::<Sha384>::new(Some(salt));
                input.iter().for_each(|part| extract.input_ikm(part));
                let (mut key, kdf) = extract.finalize();
                (derived(&mut key), Kdf::Sha384(kdf))
            }
        }
    }

    pub fn expand(&self, info: &[&[u8]], out: &mut [u8]) {
        match self {
            Kdf::Sha256(kdf) => kdf.expand_multi_info(info, out),
            Kdf::Sha384(kdf) => kdf.expand_multi_info(info, out),
        }
        .expect("OKM length");
    }

    pub fn expand_label(&self, label: &str, context: &[u8], out: &mut [u8]) {
        const PREFIX: &[u8] = b"tls13 ";
        let length = (out.len() as u16).to_be_bytes();
        let label_length = [(PREFIX.len() + label.len()) as u8];
        let context_length = [context.len() as u8];
        let info = [
            &length[..],
            &label_length,
            PREFIX,
            label.as_bytes(),
            &context_length,
            context,
        ];
        self.expand(&info, out);
    }

    pub fn derive(&self, label: &str, context: &[u8]) -> Derived {
        let len = match self {
            Kdf::Sha256(_) => Hash::Sha256.len(),
            Kdf::Sha384(_) => Hash::Sha384.len(),
        };
        let mut derived = Derived::new(HashValue::zeros(len));
        self.expand_label(label, context, &mut derived.bytes[..len]);
        derived
    }
}

pub enum Mac {
    Sha256(Hmac<Sha256>),
    Sha384(Hmac<Sha384>),
}

impl Mac {
    pub fn new(hash: Hash, key: &[u8]) -> Self {
        match hash {
            Hash::Sha256 => Mac::Sha256(Hmac::new_from_slice(key).expect("HMAC key")),
            Hash::Sha384 => Mac::Sha384(Hmac::new_from_slice(key).expect("HMAC key")),
        }
    }

    pub fn hash(&self) -> Hash {
        match self {
            Mac::Sha256(_) => Hash::Sha256,
            Mac::Sha384(_) => Hash::Sha384,
        }
    }

    pub fn sign<'a>(&self, message: impl IntoIterator<Item = &'a [u8]>) -> HashValue {
        match self {
            Mac::Sha256(mac) => {
                let mut mac = mac.clone();
                message.into_iter().for_each(|part| mac.update(part));
                HashValue::new(&mac.finalize().into_bytes())
            }
            Mac::Sha384(mac) => {
                let mut mac = mac.clone();
                message.into_iter().for_each(|part| mac.update(part));
                HashValue::new(&mac.finalize().into_bytes())
            }
        }
    }
}

fn derived(key: &mut [u8]) -> Derived {
    let derived = Derived::new(HashValue::new(key));
    key.zeroize();
    derived
}

#[cfg(test)]
#[path = "../tests/unit/kdf.rs"]
mod tests;
