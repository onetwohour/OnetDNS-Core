use std::fmt;

use sha2::{Digest, Sha256};

use crate::hex::DIGITS;

/// The rest is the token's SHA-256, so a leaked configuration gives away none.
pub const TOKEN_PREFIX: &str = "token:";

/// 128 bits, as hard to guess as an AES-128 key.
const TOKEN_BYTES: usize = 16;
const IDENTITY_LEN: usize = TOKEN_PREFIX.len() + 64;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TokenIdentity([u8; IDENTITY_LEN]);

impl TokenIdentity {
    pub fn of(token: &str) -> Option<Self> {
        crate::from_hex_array::<TOKEN_BYTES>(token).map(|token| Self::of_bytes(&token))
    }

    fn of_bytes(token: &[u8; TOKEN_BYTES]) -> Self {
        let mut text = [0u8; IDENTITY_LEN];
        let (prefix, hex) = text.split_at_mut(TOKEN_PREFIX.len());
        prefix.copy_from_slice(TOKEN_PREFIX.as_bytes());
        for (byte, pair) in Sha256::digest(token)
            .into_iter()
            .zip(hex.chunks_exact_mut(2))
        {
            pair[0] = DIGITS[usize::from(byte >> 4)];
            pair[1] = DIGITS[usize::from(byte & 0x0f)];
        }
        Self(text)
    }

    pub fn as_str(&self) -> &str {
        // SAFETY: `of_bytes` writes only the ASCII prefix and hex digits.
        unsafe { std::str::from_utf8_unchecked(&self.0) }
    }
}

impl fmt::Debug for TokenIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

pub fn new_token() -> std::io::Result<(String, TokenIdentity)> {
    let token = crate::rng::try_random_array::<TOKEN_BYTES>()?;
    Ok((crate::to_hex(&token), TokenIdentity::of_bytes(&token)))
}

pub fn is_token_identity(id: &str) -> bool {
    id.strip_prefix(TOKEN_PREFIX)
        .is_some_and(|hex| crate::from_lower_hex_array::<32>(hex).is_some())
}

#[cfg(test)]
#[path = "../tests/unit/token.rs"]
mod tests;
