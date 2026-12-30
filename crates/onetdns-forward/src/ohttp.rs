//! Oblivious HTTP (RFC 9458): the encapsulation a gateway and a client share, and the client that
//! sends DoH queries through a relay to a gateway.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use onetdns_http2::bhttp::{Control, Message as Bhttp};
use onetdns_http2::ObliviousMedia;
use onetdns_proto::Message;
use onetdns_tls::hpke::{
    self, HpkeError, PrivateKey, ReceiverContext, SenderContext, N_ENC, N_K, N_N, N_PK, N_T,
};
use onetdns_tls::TrustStore;
use zeroize::Zeroizing;

use crate::odoh::{self, KeySource, TargetKeys};
use crate::{validate_response, ForwardError};

const REQUEST_LABEL: &[u8] = b"message/bhttp request";
const RESPONSE_LABEL: &[u8] = b"message/bhttp response";

/// Key ID, KEM, KDF and AEAD, as the Encapsulated Request starts.
const HEADER_LEN: usize = 7;

/// max(N_N, N_K).
const RESPONSE_NONCE_LEN: usize = 16;

/// The gateway has one key, so its ID tells clients nothing.
const KEY_ID: u8 = 0;

/// RFC 8467's block for DNS queries. Padding the whole request to it hides the name's length.
const REQUEST_PADDING_BLOCK: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayError {
    /// Too short for a header, an encapsulated key and a tag.
    Malformed,
    /// The key ID or the algorithms name no key configuration this gateway publishes.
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

/// The gateway's private key and the key configuration that publishes its public half.
pub struct GatewayKey {
    secret: PrivateKey,
    public_key: [u8; N_PK],
    header: [u8; HEADER_LEN],
    /// The `application/ohttp-keys` body: the key configuration with a 2-byte length.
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

    pub fn open_request(&self, encapsulated: &[u8]) -> Result<OpenedRequest, GatewayError> {
        if encapsulated.len() < HEADER_LEN + N_ENC + N_T {
            return Err(GatewayError::Malformed);
        }
        let (header, rest) = encapsulated.split_at(HEADER_LEN);
        if header != self.header {
            return Err(GatewayError::UnknownKey);
        }
        let (enc, ciphertext) = rest.split_at(N_ENC);
        let mut context = hpke::setup_receiver(enc, &self.secret, &request_info(&self.header))
            .map_err(|_| GatewayError::Decrypt)?;
        let request = Zeroizing::new(
            context
                .open(b"", ciphertext)
                .map_err(|_| GatewayError::Decrypt)?,
        );
        let mut enc_bytes = [0u8; N_ENC];
        enc_bytes.copy_from_slice(enc);
        Ok(OpenedRequest {
            context,
            enc: enc_bytes,
            request,
        })
    }
}

/// A request the gateway decapsulated. Its response must be encapsulated with the same context.
pub struct OpenedRequest {
    context: ReceiverContext,
    enc: [u8; N_ENC],
    request: Zeroizing<Vec<u8>>,
}

impl OpenedRequest {
    /// The Binary HTTP request.
    pub fn request(&self) -> &[u8] {
        &self.request
    }

    pub fn seal_response(self, response: &[u8]) -> Result<Vec<u8>, HpkeError> {
        self.seal_response_with(onetdns_core::rng::random_array(), response)
    }

    fn seal_response_with(
        self,
        nonce: [u8; RESPONSE_NONCE_LEN],
        response: &[u8],
    ) -> Result<Vec<u8>, HpkeError> {
        let mut secret = Zeroizing::new([0u8; RESPONSE_NONCE_LEN]);
        self.context.export(RESPONSE_LABEL, &mut *secret)?;
        let (key, aead_nonce) = response_key(&secret, &self.enc, &nonce)?;
        let sealed = hpke::seal(&key, &aead_nonce, b"", response);
        let mut out = Vec::with_capacity(RESPONSE_NONCE_LEN + sealed.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
        Ok(out)
    }
}

/// A gateway's public key, from one of the key configurations it publishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyConfig {
    key_id: u8,
    public_key: [u8; N_PK],
}

impl KeyConfig {
    /// The first configuration in an `application/ohttp-keys` body that has this client's KEM,
    /// KDF and AEAD. `None` when there is none, or when anything in the body is encoded wrongly:
    /// RFC 9458 has clients discard such a body whole, since recovering parts of it differently
    /// would let a gateway tell clients apart.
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

    /// `None` for a configuration encoded wrongly, `Some(None)` for one with another KEM or
    /// without this client's KDF and AEAD. Another KEM's key length is unknown, so such a
    /// configuration is not read further.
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

    pub fn encapsulate(&self, request: &[u8]) -> Result<(Vec<u8>, PendingRequest), HpkeError> {
        let header = header(self.key_id);
        let (enc, mut context) = hpke::setup_sender(&self.public_key, &request_info(&header))?;
        let sealed = context.seal(b"", request)?;
        Ok((
            [&header[..], &enc, &sealed].concat(),
            PendingRequest { context, enc },
        ))
    }
}

/// A sent request, whose response is opened with the same context.
pub struct PendingRequest {
    context: SenderContext,
    enc: [u8; N_ENC],
}

impl PendingRequest {
    /// The Binary HTTP response.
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

/// The response key and nonce, from the secret both ends export, `enc` and the response nonce.
fn response_key(
    secret: &[u8; RESPONSE_NONCE_LEN],
    enc: &[u8; N_ENC],
    nonce: &[u8],
) -> Result<(Zeroizing<[u8; N_K]>, [u8; N_N]), HpkeError> {
    let prk = hpke::extract(&[&enc[..], nonce].concat(), secret);
    let mut key = Zeroizing::new([0u8; N_K]);
    let mut aead_nonce = [0u8; N_N];
    hpke::expand(&prk, b"key", &mut *key)?;
    hpke::expand(&prk, b"nonce", &mut aead_nonce)?;
    Ok((key, aead_nonce))
}

/// Sends the query as a DoH request for `target` inside an Encapsulated Request, through the relay
/// resource `path` on this thread's pooled connection. RFC 9458 lets a gateway answer a stale key
/// with any 4xx, so a 4xx fails the query and the keys are fetched again later in the background.
#[allow(clippy::too_many_arguments)]
pub(crate) fn exchange(
    relay: SocketAddr,
    server_name: &str,
    path: &str,
    (target_host, target_path): (&str, &str),
    gateway: (&str, SocketAddr),
    wire: &[u8],
    request: &Message,
    timeout: Duration,
    trust: &Arc<TrustStore>,
) -> Result<Message, ForwardError> {
    let deadline = crate::deadline::deadline_after(timeout);
    if wire.len() < 2 {
        return Err(ForwardError::BadResponse);
    }
    let mut query = wire.to_vec();
    query[..2].fill(0);
    let TargetKeys::Ohttp(config) =
        odoh::target_keys(KeySource::Ohttp, gateway, (timeout, deadline), trust)?
    else {
        return Err(ForwardError::BadResponse);
    };
    let doh = Bhttp {
        control: Control::Request {
            method: b"POST".to_vec(),
            scheme: b"https".to_vec(),
            authority: target_host.as_bytes().to_vec(),
            path: target_path.as_bytes().to_vec(),
        },
        fields: [
            (&b"content-type"[..], &b"application/dns-message"[..]),
            (b"accept", b"application/dns-message"),
        ]
        .into_iter()
        .collect(),
        content: query,
    }
    .encode(REQUEST_PADDING_BLOCK);
    let (message, pending) = config
        .encapsulate(&doh)
        .map_err(|_| ForwardError::BadResponse)?;
    match odoh::post(
        relay,
        server_name,
        path,
        &message,
        ObliviousMedia::Ohttp,
        deadline,
        trust,
    )? {
        Ok(body) => {
            let plaintext = pending
                .open_response(&body)
                .map_err(|_| ForwardError::BadResponse)?;
            let response =
                Bhttp::decode_each(&plaintext, |_, _| {}).map_err(|_| ForwardError::BadResponse)?;
            match response.control {
                Control::Response(200) => {}
                Control::Response(status) => {
                    return Err(ForwardError::Io(format!(
                        "OHTTP gateway answered DoH status {status}"
                    )))
                }
                Control::Request { .. } => return Err(ForwardError::BadResponse),
            }
            let answer =
                Message::parse(&response.content).map_err(|_| ForwardError::BadResponse)?;
            validate_response(request, &answer, Some(0))?;
            Ok(answer)
        }
        Err(status @ 400..=499) => {
            odoh::refetch_later(KeySource::Ohttp, gateway, trust);
            Err(ForwardError::Io(format!(
                "OHTTP status {status}; the gateway's keys are fetched again in the background in case they changed"
            )))
        }
        Err(status) => Err(ForwardError::Io(format!("OHTTP status {status}"))),
    }
}

#[cfg(test)]
#[path = "../tests/unit/ohttp.rs"]
mod tests;
