use zeroize::Zeroizing;

use crate::aead;
use crate::handshake::HandshakeMsg;
use crate::keyschedule::Hash;
use crate::kx::KeyExchange;
use crate::msg::consts::*;
use crate::msg::{ClientHello, Extension, ServerHello};
use crate::session::TlsSession;
use crate::sys::{fill_random, random_32};
use crate::TlsError;

/// In preference order for a CPU with AES instructions.
pub const TLS13_SUITES: [u16; 3] = [
    TLS_AES_128_GCM_SHA256,
    TLS_CHACHA20_POLY1305_SHA256,
    TLS_AES_256_GCM_SHA384,
];

/// RFC 8446 makes secp256r1 mandatory.
pub const TLS13_GROUPS: [u16; 5] = [
    X25519MLKEM768,
    SECP256R1MLKEM768,
    SECP384R1MLKEM1024,
    X25519,
    SECP256R1,
];
/// Those that lead `TLS13_GROUPS`.
const HYBRID_GROUPS: usize = 3;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum KeyExchangePolicy {
    #[default]
    PreferHybrid,
    /// Early data is refused too: an earlier handshake, maybe classical, keys it.
    RequireHybrid,
}

impl KeyExchangePolicy {
    pub fn groups(self) -> &'static [u16] {
        match self {
            Self::PreferHybrid => &TLS13_GROUPS,
            Self::RequireHybrid => &TLS13_GROUPS[..HYBRID_GROUPS],
        }
    }

    pub fn allows_classical(self) -> bool {
        self == Self::PreferHybrid
    }
}

/// RFC 8446 allows RSA PKCS#1 for certificate signatures only.
pub const CLIENT_SIGNATURE_SCHEMES: [u16; 9] = [
    ED25519,
    ECDSA_SECP256R1_SHA256,
    ECDSA_SECP384R1_SHA384,
    MLDSA44,
    MLDSA65,
    MLDSA87,
    RSA_PSS_RSAE_SHA256,
    RSA_PSS_RSAE_SHA384,
    RSA_PKCS1_SHA256,
];

pub(crate) fn choose_suite(offered: &[u16]) -> Option<u16> {
    let suites = aead::preferred(TLS13_SUITES);
    suites.into_iter().find(|suite| offered.contains(suite))
}

pub(crate) fn new_key_exchange(group: u16) -> Result<KeyExchange, TlsError> {
    let mut seed = Zeroizing::new([0u8; crate::kx::SEED_LEN]);
    fill_random(&mut *seed);
    KeyExchange::from_seed(group, &*seed).ok_or(TlsError::Internal)
}

pub(crate) fn respond(group: u16, peer: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), TlsError> {
    let mut seed = Zeroizing::new([0u8; crate::kx::SEED_LEN]);
    fill_random(&mut *seed);
    KeyExchange::respond(group, peer, &*seed).ok_or(TlsError::IllegalParameter)
}

pub(crate) fn server_hello(
    hello: &ClientHello,
    suite: u16,
    group: u16,
    client_share: &[u8],
    resumed: bool,
) -> Result<(HandshakeMsg, Zeroizing<Vec<u8>>), TlsError> {
    let (share, secret) = respond(group, client_share)?;
    let mut extensions = vec![
        Extension::supported_versions_server(TLS13),
        Extension::key_share_server(group, &share),
    ];
    if resumed {
        extensions.push(Extension::pre_shared_key_server(0));
    }
    let reply = ServerHello {
        legacy_version: TLS12,
        random: random_32(),
        session_id_echo: hello.session_id.clone(),
        cipher_suite: suite,
        extensions,
    };
    Ok((reply.to_handshake(), secret))
}

pub(crate) fn hello_retry_request(hello: &ClientHello, suite: u16, group: u16) -> HandshakeMsg {
    let request = ServerHello {
        legacy_version: TLS12,
        random: crate::msg::HRR_RANDOM,
        session_id_echo: hello.session_id.clone(),
        cipher_suite: suite,
        extensions: vec![
            Extension::supported_versions_server(TLS13),
            Extension::key_share_hrr(group),
        ],
    };
    request.to_handshake()
}

pub(crate) fn client_key_shares(
    send: bool,
    policy: KeyExchangePolicy,
) -> Result<Vec<KeyExchange>, TlsError> {
    if !send {
        return Ok(Vec::new());
    }
    let groups: &[u16] = if policy.allows_classical() {
        &[X25519MLKEM768, X25519]
    } else {
        &[X25519MLKEM768]
    };
    groups
        .iter()
        .map(|group| new_key_exchange(*group))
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
        .ok_or(TlsError::IllegalParameter)
}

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

pub(crate) fn choose_server_key_share(
    ch: &ClientHello,
    groups: &[u16],
) -> Result<ServerKeyShare, TlsError> {
    let shares = ch
        .ext(EXT_KEY_SHARE)
        .and_then(Extension::as_key_share_client)
        .unwrap_or_default();
    for &group in groups {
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
    groups
        .iter()
        .find(|group| supported.contains(group))
        .map(|&group| ServerKeyShare::Retry(group))
        .ok_or(TlsError::HandshakeFailure)
}

/// RFC 8446: exactly one share, for the requested group.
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
