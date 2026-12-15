//! TLS 1.3 choices conn and engine make alike: suites, groups, signature schemes, key shares, and
//! resumption.

use zeroize::Zeroizing;

use crate::keyschedule::Hash;
use crate::kx::KeyExchange;
use crate::msg::consts::*;
use crate::msg::{ClientHello, Extension, ServerHello};
use crate::session::TlsSession;
use crate::sys::fill_random;
use crate::TlsError;

/// TLS 1.3 suites in preference order, over TCP and QUIC alike.
pub const TLS13_SUITES: [u16; 3] = [
    TLS_AES_128_GCM_SHA256,
    TLS_CHACHA20_POLY1305_SHA256,
    TLS_AES_256_GCM_SHA384,
];

/// TLS 1.3 groups in preference order. RFC 8446 makes secp256r1 mandatory.
pub const TLS13_GROUPS: [u16; 3] = [X25519MLKEM768, X25519, SECP256R1];

/// Signature schemes a client accepts from servers. RSA PKCS#1 is listed for certificate
/// signatures only: RFC 8446 forbids it in CertificateVerify.
pub const CLIENT_SIGNATURE_SCHEMES: [u16; 7] = [
    ED25519,
    ECDSA_SECP256R1_SHA256,
    ECDSA_SECP384R1_SHA384,
    MLDSA44,
    RSA_PSS_RSAE_SHA256,
    RSA_PSS_RSAE_SHA384,
    RSA_PKCS1_SHA256,
];

pub(crate) fn choose_suite(offered: &[u16]) -> Option<u16> {
    TLS13_SUITES.into_iter().find(|&s| offered.contains(&s))
}

pub(crate) fn new_key_exchange(group: u16) -> Result<KeyExchange, TlsError> {
    let mut seed = Zeroizing::new([0u8; crate::kx::SEED_LEN]);
    fill_random(&mut *seed);
    KeyExchange::from_seed(group, &*seed).ok_or(TlsError::Internal)
}

/// The server's TLS 1.3 key share and the shared secret. `IllegalParameter` for a malformed client
/// share.
pub(crate) fn respond_key_exchange(
    group: u16,
    client_share: &[u8],
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), TlsError> {
    let mut seed = Zeroizing::new([0u8; crate::kx::SEED_LEN]);
    fill_random(&mut *seed);
    let (share, secret) =
        KeyExchange::respond(group, client_share, &*seed).ok_or(TlsError::IllegalParameter)?;
    Ok((share, Zeroizing::new(secret)))
}

/// The key shares a client's first hello carries: the hybrid, and X25519 for servers without it.
pub(crate) fn client_key_shares(send: bool) -> Result<Vec<KeyExchange>, TlsError> {
    if !send {
        return Ok(Vec::new());
    }
    [X25519MLKEM768, X25519]
        .into_iter()
        .map(new_key_exchange)
        .collect()
}

pub(crate) fn client_shared_secret(
    shares: &[KeyExchange],
    sh: &ServerHello,
) -> Result<Zeroizing<Vec<u8>>, TlsError> {
    let groups: Vec<u16> = shares.iter().map(KeyExchange::group).collect();
    let (group, server_share) = sh.key_share(&groups)?;
    shares
        .iter()
        .find(|kx| kx.group() == group)
        .and_then(|kx| kx.shared_secret(&server_share))
        .map(Zeroizing::new)
        .ok_or(TlsError::IllegalParameter)
}

/// Whether the ServerHello resumes `offered`, the session the client offered; `hash` is that of the
/// suite the server chose.
pub(crate) fn server_resumes(
    sh: &ServerHello,
    offered: Option<&TlsSession>,
    hash: Hash,
) -> Result<bool, TlsError> {
    let Some(extension) = sh.ext(EXT_PRE_SHARED_KEY) else {
        return Ok(false);
    };
    let selected = extension
        .as_pre_shared_key_server()
        .ok_or(TlsError::Decode)?;
    let session = offered.ok_or(TlsError::UnsupportedExtension)?;
    if selected != 0 || session.hash() != Some(hash) {
        return Err(TlsError::IllegalParameter);
    }
    Ok(true)
}

#[derive(Debug, PartialEq)]
pub(crate) enum ServerKeyShare {
    Offered { group: u16, public: Vec<u8> },
    Retry(u16),
}

/// Shared by the TCP server and the QUIC engine. Picks the client's key share in this side's
/// preference order, else asks for a retry with a supported group the client lists.
/// `HandshakeFailure` when there is no common group.
pub(crate) fn choose_server_key_share(ch: &ClientHello) -> Result<ServerKeyShare, TlsError> {
    let shares = ch
        .ext(EXT_KEY_SHARE)
        .and_then(Extension::as_key_share_client)
        .unwrap_or_default();
    for group in TLS13_GROUPS {
        if let Some((_, public)) = shares.iter().find(|(offered, _)| *offered == group) {
            return Ok(ServerKeyShare::Offered {
                group,
                public: public.clone(),
            });
        }
    }
    let supported = ch
        .ext(EXT_SUPPORTED_GROUPS)
        .and_then(Extension::as_supported_groups)
        .unwrap_or_default();
    TLS13_GROUPS
        .into_iter()
        .find(|group| supported.contains(group))
        .map(ServerKeyShare::Retry)
        .ok_or(TlsError::HandshakeFailure)
}

/// RFC 8446 requires the retried hello to carry exactly one share, for the requested group;
/// otherwise `IllegalParameter`. The public value is checked during key agreement.
pub(crate) fn retry_key_share(ch: &ClientHello, group: u16) -> Result<Vec<u8>, TlsError> {
    let shares = ch
        .ext(EXT_KEY_SHARE)
        .ok_or(TlsError::MissingExtension)?
        .as_key_share_client()
        .ok_or(TlsError::Decode)?;
    match shares.as_slice() {
        [(offered, public)] if *offered == group => Ok(public.clone()),
        _ => Err(TlsError::IllegalParameter),
    }
}
