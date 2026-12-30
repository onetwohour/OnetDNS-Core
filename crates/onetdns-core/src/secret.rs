use std::sync::Arc;

use zeroize::Zeroizing;

/// Wiped when dropped, for building a message that carries a secret. Reserve the full length up
/// front: growing the buffer leaves unwiped copies behind.
pub type SecretBytes = Zeroizing<Vec<u8>>;

#[derive(Clone, Default, Eq, PartialEq)]
/// Secret string whose clones share one buffer. The last owner wipes it, so config reloads and
/// worker threads leave no plaintext copies behind.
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

/// Splits what follows `scheme://` into the credentials and the rest. The credentials end at the
/// last '@' before the first '/', so a '?' or '#' left unencoded in a password stays in it. Both
/// reading a password and hiding one split with this, so they agree on where it ends.
pub fn split_url_credentials(rest: &str) -> (Option<&str>, &str) {
    let authority = rest.find('/').map_or(rest, |end| &rest[..end]);
    match authority.rfind('@') {
        Some(at) => (Some(&rest[..at]), &rest[at + 1..]),
        None => (None, rest),
    }
}

#[cfg(test)]
#[path = "../tests/unit/secret.rs"]
mod tests;
