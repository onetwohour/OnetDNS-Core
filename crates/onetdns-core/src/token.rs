//! Path tokens: the secret a DoH or DoH3 client puts after the DoH path to say which client it is.

use std::fmt;

use sha2::{Digest, Sha256};

use crate::hex::DIGITS;

/// What starts a token's identity. The rest is the hex SHA-256 of the token, so a configuration
/// that leaks gives away no token.
pub const TOKEN_PREFIX: &str = "token:";

/// 128 bits, as hard to guess as an AES-128 key.
const TOKEN_BYTES: usize = 16;
const IDENTITY_LEN: usize = TOKEN_PREFIX.len() + 64;

/// A token's identity, held inline so working it out for every query never allocates.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TokenIdentity([u8; IDENTITY_LEN]);

impl TokenIdentity {
    /// None unless `token` is 32 hex digits, in either case.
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

/// A new token from the OS random source, and the identity a client entry lists it by. The server
/// keeps only the identity, so the token can be shown once.
pub fn new_token() -> std::io::Result<(String, TokenIdentity)> {
    let token = crate::rng::try_random_array::<TOKEN_BYTES>()?;
    Ok((crate::to_hex(&token), TokenIdentity::of_bytes(&token)))
}

/// Whether `id`, spelled as `canonical_client_id` spells it, is a token's identity.
pub fn is_token_identity(id: &str) -> bool {
    id.strip_prefix(TOKEN_PREFIX)
        .is_some_and(|hex| crate::from_lower_hex_array::<32>(hex).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "000102030405060708090a0b0c0d0e0f";

    #[test]
    fn a_token_is_listed_by_the_hash_of_its_bits() {
        let identity = TokenIdentity::of(TOKEN).unwrap();
        let mut expected = TOKEN_PREFIX.to_string();
        crate::push_hex(
            &mut expected,
            &Sha256::digest(crate::from_hex(TOKEN).unwrap()),
        );
        assert_eq!(identity.as_str(), expected);
        assert_eq!(
            TokenIdentity::of(&TOKEN.to_ascii_uppercase()),
            Some(identity),
            "대소문자만 다른 토큰은 같은 토큰입니다"
        );
        assert!(is_token_identity(identity.as_str()));
        assert_eq!(
            crate::canonical_client_id(identity.as_str()),
            identity.as_str(),
            "설정에 적힌 신원과 문자열로 비교하므로 이미 정규 표기여야 합니다"
        );
    }

    #[test]
    fn a_new_token_is_listed_by_the_identity_it_comes_with() {
        let (token, identity) = new_token().unwrap();
        assert_eq!(TokenIdentity::of(&token), Some(identity));
        assert_eq!(token, token.to_ascii_lowercase());
        assert_ne!(new_token().unwrap().0, token, "토큰마다 새 난수여야 합니다");
    }

    #[test]
    fn only_32_hex_digits_make_a_token() {
        for token in [
            "",
            &TOKEN[1..],
            &format!("{TOKEN}0"),
            &format!("{}g", &TOKEN[1..]),
            "kids-tablet",
        ] {
            assert_eq!(TokenIdentity::of(token), None, "{token}");
        }
    }

    #[test]
    fn only_the_prefix_and_a_whole_lowercase_hash_make_a_token_identity() {
        let hash = "a".repeat(64);
        assert!(is_token_identity(&format!("token:{hash}")));
        for id in [
            format!("token:{}", &hash[1..]),
            format!("token:{hash}0"),
            format!("token:{}", "A".repeat(64)),
            format!("token:{}", "g".repeat(64)),
            format!("token:{TOKEN}"),
            format!("mtls:{hash}"),
            hash,
        ] {
            assert!(!is_token_identity(&id), "{id}");
        }
    }
}
