use std::sync::Arc;

use zeroize::Zeroizing;

/// Reserve the full length: growing leaves unwiped copies behind.
pub type SecretBytes = Zeroizing<Vec<u8>>;

#[derive(Clone, Default, Eq, PartialEq)]
/// Clones share one buffer, which the last owner wipes.
pub struct SecretString(Arc<Zeroizing<String>>);

impl SecretString {
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(Arc::new(Zeroizing::new(value)))
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        value.to_owned().into()
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl std::ops::Deref for SecretString {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl AsRef<str> for SecretString {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

/// At the last '@' before the first '/', so a '?' in a password stays in it.
pub fn split_url_credentials(rest: &str) -> (Option<&str>, &str) {
    let authority = rest.find('/').map_or(rest, |end| &rest[..end]);
    match authority.rfind('@') {
        Some(at) => (Some(&rest[..at]), &rest[at + 1..]),
        None => (None, rest),
    }
}

/// Constant time: an early return would let a secret be guessed byte by byte.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let differs = |diff, (a, b): (&u8, &u8)| diff | (a ^ b);
    a.len() == b.len() && std::hint::black_box(a.iter().zip(b).fold(0, differs)) == 0
}

#[cfg(test)]
#[path = "../tests/unit/secret.rs"]
mod tests;
