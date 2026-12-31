use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use onetdns_http2::bhttp::{self, Control, Message as Bhttp};
use onetdns_http2::server::OHTTP_GATEWAY_PATH;
use onetdns_tls::hpke::{self, HpkeError, PrivateKey, SenderContext, N_ENC, N_K, N_N, N_PK, N_T};
use onetdns_tls::TrustStore;
use zeroize::Zeroizing;

use crate::sealed::{key_configs, Fetched, Sealing};
use crate::trust::TlsCacheScope;
use crate::ForwardError;

const REQUEST_LABEL: &[u8] = b"message/bhttp request";
const RESPONSE_LABEL: &[u8] = b"message/bhttp response";

/// Key ID, KEM, KDF and AEAD.
const HEADER_LEN: usize = 7;

/// max(N_N, N_K).
const RESPONSE_NONCE_LEN: usize = 16;

/// One key, so its ID tells clients nothing.
const KEY_ID: u8 = 0;

/// RFC 8467. Padding the whole request hides the name's length.
const REQUEST_PADDING_BLOCK: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayError {
    Malformed,
    UnknownKey,
    Decrypt,
}

impl std::fmt::Display for GatewayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            GatewayError::Malformed => "malformed Oblivious HTTP request",
            GatewayError::UnknownKey => {
                "Oblivious HTTP request names a key configuration the gateway does not publish"
            }
            GatewayError::Decrypt => "could not decrypt the Oblivious HTTP request",
        })
    }
}

pub struct GatewayKey {
    secret: PrivateKey,
    public_key: [u8; N_PK],
    header: [u8; HEADER_LEN],
    keys: Vec<u8>,
}

impl GatewayKey {
    pub fn new(secret: PrivateKey) -> Self {
        Self::with_id(secret, KEY_ID)
    }

    fn with_id(secret: PrivateKey, key_id: u8) -> Self {
        let public_key = secret.public_key();
        let header = header(key_id);
        let config_len = 1 + 2 + N_PK + 2 + 4;
        let mut keys = Vec::with_capacity(2 + config_len);
        keys.extend_from_slice(&(config_len as u16).to_be_bytes());
        keys.extend_from_slice(&header[..3]);
        keys.extend_from_slice(&public_key);
        keys.extend_from_slice(&4u16.to_be_bytes());
        keys.extend_from_slice(&header[3..]);
        Self {
            secret,
            public_key,
            header,
            keys,
        }
    }

    pub fn public_key(&self) -> [u8; N_PK] {
        self.public_key
    }

    pub fn keys(&self) -> &[u8] {
        &self.keys
    }

    pub fn open_request(
        &self,
        encapsulated: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, ResponseKey), GatewayError> {
        self.open_with(onetdns_core::rng::random_array(), encapsulated)
    }

    fn open_with(
        &self,
        nonce: [u8; RESPONSE_NONCE_LEN],
        encapsulated: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, ResponseKey), GatewayError> {
        if encapsulated.len() < HEADER_LEN + N_ENC + N_T {
            return Err(GatewayError::Malformed);
        }
        let (header, rest) = encapsulated.split_at(HEADER_LEN);
        if header != self.header {
            return Err(GatewayError::UnknownKey);
        }
        let (enc, ciphertext) = rest.split_at(N_ENC);
        self.decrypt(nonce, enc, ciphertext)
            .map_err(|_| GatewayError::Decrypt)
    }

    fn decrypt(
        &self,
        nonce: [u8; RESPONSE_NONCE_LEN],
        enc: &[u8],
        ciphertext: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, ResponseKey), HpkeError> {
        let mut context = hpke::setup_receiver(enc, &self.secret, &request_info(&self.header))?;
        let request = Zeroizing::new(context.open(b"", ciphertext)?);
        let mut secret = Zeroizing::new([0u8; RESPONSE_NONCE_LEN]);
        context.export(RESPONSE_LABEL, &mut *secret)?;
        let (key, aead_nonce) = response_key(&secret, enc, &nonce)?;
        let response = ResponseKey {
            nonce,
            key,
            aead_nonce,
        };
        Ok((request, response))
    }
}

pub struct ResponseKey {
    nonce: [u8; RESPONSE_NONCE_LEN],
    key: Zeroizing<[u8; N_K]>,
    aead_nonce: [u8; N_N],
}

impl ResponseKey {
    pub fn seal(self, answer: Result<(&[u8], u32), &'static str>) -> Vec<u8> {
        self.finish(bhttp::doh_response(answer, |len| self.begin(len)))
    }

    fn begin(&self, response: usize) -> Vec<u8> {
        buffer(&[&self.nonce], response)
    }

    fn finish(&self, mut sealed: Vec<u8>) -> Vec<u8> {
        let response = &mut sealed[RESPONSE_NONCE_LEN..];
        let tag = hpke::seal(&self.key, &self.aead_nonce, b"", response);
        sealed.extend_from_slice(&tag);
        sealed
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyConfig {
    key_id: u8,
    public_key: [u8; N_PK],
}

impl KeyConfig {
    /// RFC 9458: a body with anything malformed is discarded whole.
    pub fn from_keys(mut keys: &[u8]) -> Option<Self> {
        let mut found = None;
        while !keys.is_empty() {
            let (len, rest) = keys.split_at_checked(2)?;
            let (config, rest) =
                rest.split_at_checked(usize::from(u16::from_be_bytes([len[0], len[1]])))?;
            let usable = Self::from_config(config)?;
            found = found.or(usable);
            keys = rest;
        }
        found
    }

    /// `Some(None)` for another suite; an unknown KEM's key length is unknown too.
    fn from_config(config: &[u8]) -> Option<Option<Self>> {
        let (&key_id, rest) = config.split_first()?;
        let (kem, rest) = rest.split_at_checked(2)?;
        if kem != hpke::KEM_ID.to_be_bytes() {
            return Some(None);
        }
        let (public_key, rest) = rest.split_at_checked(N_PK)?;
        let (len, suites) = rest.split_at_checked(2)?;
        if usize::from(u16::from_be_bytes([len[0], len[1]])) != suites.len()
            || suites.is_empty()
            || suites.len() % 4 != 0
        {
            return None;
        }
        let wanted = [hpke::KDF_ID.to_be_bytes(), hpke::AEAD_ID.to_be_bytes()].concat();
        let public_key = public_key.try_into().ok()?;
        Some(
            suites
                .chunks_exact(4)
                .any(|suite| suite == wanted)
                .then_some(Self { key_id, public_key }),
        )
    }

    pub fn encapsulate(&self, request: &Bhttp) -> Result<(Vec<u8>, PendingRequest), HpkeError> {
        let header = header(self.key_id);
        let (enc, mut context) = hpke::setup_sender(&self.public_key, &request_info(&header))?;
        let start = |len| buffer(&[&header, &enc], len);
        let mut sealed = request.encode(REQUEST_PADDING_BLOCK, start);
        let tag = context.seal(b"", &mut sealed[HEADER_LEN + N_ENC..])?;
        sealed.extend_from_slice(&tag);
        Ok((sealed, PendingRequest { context, enc }))
    }
}

pub struct PendingRequest {
    context: SenderContext,
    enc: [u8; N_ENC],
}

impl PendingRequest {
    pub fn open_response(&self, response: &[u8]) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
        let (nonce, sealed) = response
            .split_at_checked(RESPONSE_NONCE_LEN)
            .ok_or(HpkeError::Open)?;
        let mut secret = Zeroizing::new([0u8; RESPONSE_NONCE_LEN]);
        self.context.export(RESPONSE_LABEL, &mut *secret)?;
        let (key, aead_nonce) = response_key(&secret, &self.enc, nonce)?;
        hpke::open(&key, &aead_nonce, b"", sealed).map(Zeroizing::new)
    }
}

fn buffer(head: &[&[u8]], message: usize) -> Vec<u8> {
    let len: usize = head.iter().map(|part| part.len()).sum();
    let mut out = Vec::with_capacity(len + message + N_T);
    for part in head {
        out.extend_from_slice(part);
    }
    out
}

fn header(key_id: u8) -> [u8; HEADER_LEN] {
    let mut header = [0u8; HEADER_LEN];
    header[0] = key_id;
    header[1..3].copy_from_slice(&hpke::KEM_ID.to_be_bytes());
    header[3..5].copy_from_slice(&hpke::KDF_ID.to_be_bytes());
    header[5..7].copy_from_slice(&hpke::AEAD_ID.to_be_bytes());
    header
}

fn request_info(header: &[u8; HEADER_LEN]) -> Vec<u8> {
    [REQUEST_LABEL, &[0], header].concat()
}

fn response_key(
    secret: &[u8; RESPONSE_NONCE_LEN],
    enc: &[u8],
    nonce: &[u8],
) -> Result<(Zeroizing<[u8; N_K]>, [u8; N_N]), HpkeError> {
    let prk = hpke::extract(&[enc, nonce].concat(), secret);
    let mut key = Zeroizing::new([0u8; N_K]);
    let mut aead_nonce = [0u8; N_N];
    hpke::expand(&prk, b"key", &mut *key)?;
    hpke::expand(&prk, b"nonce", &mut aead_nonce)?;
    Ok((key, aead_nonce))
}

pub(crate) struct Gateway {
    pub(crate) addr: SocketAddr,
    pub(crate) name: String,
    pub(crate) host: String,
    pub(crate) path: String,
}

impl Sealing for Gateway {
    type Key = KeyConfig;
    type Pending = PendingRequest;

    const PROTOCOL: &'static str = "ohttp";
    const SENDS_ID: bool = false;

    fn server(&self) -> (SocketAddr, &str) {
        (self.addr, &self.name)
    }

    fn fetch(
        &self,
        trust: &Arc<TrustStore>,
        scope: TlsCacheScope,
        deadline: Instant,
    ) -> Result<Fetched<KeyConfig>, ForwardError> {
        let keys = key_configs(self.server(), OHTTP_GATEWAY_PATH, trust, scope, deadline)?;
        KeyConfig::from_keys(&keys)
            .map(Fetched::daily)
            .ok_or_else(|| {
                ForwardError::Io(
                    "The gateway publishes no key config with a supported cipher suite".into(),
                )
            })
    }

    fn seal(
        &self,
        config: &KeyConfig,
        query: &[u8],
        _: bool,
    ) -> Result<(Vec<u8>, PendingRequest), ForwardError> {
        let request = Bhttp {
            control: Control::Request {
                method: b"POST",
                scheme: b"https",
                authority: self.host.as_bytes(),
                path: self.path.as_bytes(),
            },
            fields: [
                (&b"content-type"[..], &b"application/dns-message"[..]),
                (b"accept", b"application/dns-message"),
            ]
            .into_iter()
            .collect(),
            content: query.into(),
        };
        config
            .encapsulate(&request)
            .map_err(|_| ForwardError::BadResponse)
    }

    fn open(
        &self,
        _: &KeyConfig,
        pending: &PendingRequest,
        answer: &[u8],
    ) -> Result<Vec<u8>, ForwardError> {
        let opened = pending.open_response(answer);
        let plaintext = opened.map_err(|_| ForwardError::BadResponse)?;
        let response =
            Bhttp::decode_each(&plaintext, |_, _| {}).map_err(|_| ForwardError::BadResponse)?;
        match response.control {
            Control::Response(200) => Ok(response.content.into_owned()),
            Control::Response(status) => Err(ForwardError::Io(format!(
                "The OHTTP gateway answered DoH status {status}"
            ))),
            Control::Request { .. } => Err(ForwardError::BadResponse),
        }
    }

    /// RFC 9458 lets a gateway answer a stale key with any of these.
    fn shows_another_key(status: u16) -> bool {
        (400..=499).contains(&status)
    }
}

#[cfg(test)]
#[path = "../tests/unit/ohttp.rs"]
mod tests;
