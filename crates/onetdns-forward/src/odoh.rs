use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use onetdns_http2::server::ODOH_CONFIGS_PATH;
use onetdns_tls::hpke::{
    self, HpkeError, PrivateKey, SenderContext, N_ENC, N_H, N_K, N_N, N_PK, N_T,
};
use onetdns_tls::TrustStore;
use zeroize::Zeroizing;

use crate::doh;
use crate::sealed::{Fetched, Sealing};
use crate::trust::TlsCacheScope;
use crate::ForwardError;

const VERSION: u16 = 0x0001;
const QUERY: u8 = 0x01;
const RESPONSE: u8 = 0x02;
const QUERY_INFO: &[u8] = b"odoh query";

/// max(N_N, N_K).
const RESPONSE_NONCE_LEN: usize = 16;

/// RFC 8467.
const QUERY_PADDING_BLOCK: usize = 128;
const RESPONSE_PADDING_BLOCK: usize = 468;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OdohError {
    Malformed,
    /// RFC 9230 answers it with 401.
    UnknownKey,
    Decrypt,
    NoSupportedConfig,
    TooLong,
}

impl std::fmt::Display for OdohError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            OdohError::Malformed => "malformed Oblivious DoH message",
            OdohError::UnknownKey => "Oblivious DoH key ID does not match the target's key",
            OdohError::Decrypt => "could not decrypt the Oblivious DoH message",
            OdohError::NoSupportedConfig => {
                "the target publishes no Oblivious DoH config with a supported cipher suite"
            }
            OdohError::TooLong => "DNS message too long for Oblivious DoH",
        })
    }
}

impl std::error::Error for OdohError {}

impl From<HpkeError> for OdohError {
    fn from(error: HpkeError) -> Self {
        match error {
            HpkeError::Open => OdohError::Decrypt,
            HpkeError::InvalidKey | HpkeError::MessageLimit | HpkeError::TooLong => {
                OdohError::Malformed
            }
        }
    }
}

pub struct TargetKey {
    secret: PrivateKey,
    config: PublicConfig,
}

impl TargetKey {
    pub fn new(secret: PrivateKey) -> Self {
        let config = PublicConfig::new(secret.public_key());
        Self { secret, config }
    }

    pub fn configs(&self) -> Vec<u8> {
        let contents = &self.config.contents;
        let mut config = Vec::with_capacity(4 + contents.len());
        config.extend_from_slice(&VERSION.to_be_bytes());
        put_u16_len(&mut config, contents);
        let mut out = Vec::with_capacity(2 + config.len());
        put_u16_len(&mut out, &config);
        out
    }

    pub fn public_key(&self) -> [u8; N_PK] {
        self.config.public_key
    }

    pub fn open_query(
        &self,
        message: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, ResponseKey), OdohError> {
        let (key_id, aad, encrypted) = parse_message(message, QUERY)?;
        if key_id != self.config.key_id {
            return Err(OdohError::UnknownKey);
        }
        if encrypted.len() < N_ENC + N_T {
            return Err(OdohError::Malformed);
        }
        let (enc, ciphertext) = encrypted.split_at(N_ENC);
        let mut context = hpke::setup_receiver(enc, &self.secret, QUERY_INFO)?;
        let mut plaintext = Zeroizing::new(context.open(aad, ciphertext)?);
        let dns_len = plaintext_dns_len(&plaintext)?;
        let nonce = onetdns_core::rng::random_array();
        let mut secret = Zeroizing::new([0u8; N_K]);
        context.export(b"odoh response", &mut *secret)?;
        let (key, aead_nonce) = response_keys(&secret, &plaintext, &nonce)?;
        plaintext.truncate(2 + dns_len);
        plaintext.drain(..2);
        let response = ResponseKey {
            nonce,
            key,
            aead_nonce,
        };
        Ok((plaintext, response))
    }
}

pub struct ResponseKey {
    nonce: [u8; RESPONSE_NONCE_LEN],
    key: Zeroizing<[u8; N_K]>,
    aead_nonce: [u8; N_N],
}

impl ResponseKey {
    pub fn seal(self, dns: &[u8]) -> Result<Vec<u8>, OdohError> {
        let padding = padding(dns.len(), RESPONSE_PADDING_BLOCK, N_T)?;
        let sealed = 4 + dns.len() + padding + N_T;
        let (mut message, aad) = begin_message(RESPONSE, &self.nonce, sealed);
        let start = message.len();
        put_padded(&mut message, dns, padding);
        let (head, plaintext) = message.split_at_mut(start);
        let tag = hpke::seal(&self.key, &self.aead_nonce, &head[..aad], plaintext);
        message.extend_from_slice(&tag);
        Ok(message)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicConfig {
    public_key: [u8; N_PK],
    contents: Vec<u8>,
    key_id: [u8; N_H],
}

impl PublicConfig {
    fn new(public_key: [u8; N_PK]) -> Self {
        let mut contents = Vec::with_capacity(8 + N_PK);
        contents.extend_from_slice(&hpke::KEM_ID.to_be_bytes());
        contents.extend_from_slice(&hpke::KDF_ID.to_be_bytes());
        contents.extend_from_slice(&hpke::AEAD_ID.to_be_bytes());
        put_u16_len(&mut contents, &public_key);
        let mut key_id = [0u8; N_H];
        hpke::expand(&hpke::extract(b"", &contents), b"odoh key id", &mut key_id)
            .expect("N_H is within the HKDF limit");
        Self {
            public_key,
            contents,
            key_id,
        }
    }

    /// RFC 9230: skip what is not supported; the list is in the target's order of preference.
    pub fn from_configs(configs: &[u8]) -> Result<Self, OdohError> {
        let mut reader = Reader(configs);
        let mut list = Reader(reader.u16_prefixed()?);
        reader.finish()?;
        if list.0.is_empty() {
            return Err(OdohError::Malformed);
        }
        while !list.0.is_empty() {
            let version = list.u16()?;
            let mut contents = Reader(list.u16_prefixed()?);
            if version != VERSION {
                continue;
            }
            let suite = (contents.u16()?, contents.u16()?, contents.u16()?);
            let public_key = contents.u16_prefixed()?;
            contents.finish()?;
            if suite != (hpke::KEM_ID, hpke::KDF_ID, hpke::AEAD_ID) {
                continue;
            }
            let public_key = public_key.try_into().map_err(|_| OdohError::Malformed)?;
            return Ok(Self::new(public_key));
        }
        Err(OdohError::NoSupportedConfig)
    }

    pub fn seal_query(&self, dns: &[u8]) -> Result<(Vec<u8>, PendingQuery), OdohError> {
        let padding = padding(dns.len(), QUERY_PADDING_BLOCK, N_ENC + N_T)?;
        let mut plaintext = Zeroizing::new(Vec::with_capacity(4 + dns.len() + padding));
        put_padded(&mut plaintext, dns, padding);
        let (enc, mut context) = hpke::setup_sender(&self.public_key, QUERY_INFO)?;
        let sealed = N_ENC + plaintext.len() + N_T;
        let (mut message, aad) = begin_message(QUERY, &self.key_id, sealed);
        message.extend_from_slice(&enc);
        let start = message.len();
        message.extend_from_slice(&plaintext);
        let (head, sealed) = message.split_at_mut(start);
        let tag = context.seal(&head[..aad], sealed)?;
        message.extend_from_slice(&tag);
        Ok((message, PendingQuery { context, plaintext }))
    }
}

pub struct PendingQuery {
    context: SenderContext,
    plaintext: Zeroizing<Vec<u8>>,
}

impl PendingQuery {
    pub fn open_response(&self, message: &[u8]) -> Result<Vec<u8>, OdohError> {
        let (nonce, aad, encrypted) = parse_message(message, RESPONSE)?;
        let mut secret = Zeroizing::new([0u8; N_K]);
        self.context.export(b"odoh response", &mut *secret)?;
        let (key, aead_nonce) = response_keys(&secret, &self.plaintext, nonce)?;
        let plaintext = Zeroizing::new(hpke::open(&key, &aead_nonce, aad, encrypted)?);
        let dns_len = plaintext_dns_len(&plaintext)?;
        Ok(plaintext[2..2 + dns_len].to_vec())
    }
}

/// derive_secrets of RFC 9230.
fn response_keys(
    secret: &[u8; N_K],
    query_plaintext: &[u8],
    nonce: &[u8],
) -> Result<(Zeroizing<[u8; N_K]>, [u8; N_N]), OdohError> {
    let mut salt = Zeroizing::new(Vec::with_capacity(query_plaintext.len() + 2 + nonce.len()));
    salt.extend_from_slice(query_plaintext);
    put_u16_len(&mut salt, nonce);
    let prk = hpke::extract(&salt, secret);
    let mut key = Zeroizing::new([0u8; N_K]);
    let mut aead_nonce = [0u8; N_N];
    hpke::expand(&prk, b"odoh key", &mut *key)?;
    hpke::expand(&prk, b"odoh nonce", &mut aead_nonce)?;
    Ok((key, aead_nonce))
}

fn padding(dns: usize, block: usize, overhead: usize) -> Result<usize, OdohError> {
    if dns == 0 {
        return Err(OdohError::Malformed);
    }
    let room = usize::from(u16::MAX) - overhead - 4;
    let spare = room.checked_sub(dns).ok_or(OdohError::TooLong)?;
    Ok((dns.next_multiple_of(block) - dns).min(spare))
}

fn put_padded(out: &mut Vec<u8>, dns: &[u8], padding: usize) {
    put_u16_len(out, dns);
    out.extend_from_slice(&(padding as u16).to_be_bytes());
    out.resize(out.len() + padding, 0);
}

fn plaintext_dns_len(plaintext: &[u8]) -> Result<usize, OdohError> {
    let mut reader = Reader(plaintext);
    let dns = reader.u16_prefixed()?;
    let padding = reader.u16_prefixed()?;
    reader.finish()?;
    if dns.is_empty() {
        return Err(OdohError::Malformed);
    }
    if padding.iter().any(|&byte| byte != 0) {
        return Err(OdohError::Decrypt);
    }
    Ok(dns.len())
}

fn begin_message(message_type: u8, key_id: &[u8], sealed: usize) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(5 + key_id.len() + sealed);
    out.push(message_type);
    put_u16_len(&mut out, key_id);
    let aad = out.len();
    out.extend_from_slice(&(sealed as u16).to_be_bytes());
    (out, aad)
}

fn parse_message(message: &[u8], expected_type: u8) -> Result<(&[u8], &[u8], &[u8]), OdohError> {
    let mut reader = Reader(message);
    if reader.u8()? != expected_type {
        return Err(OdohError::Malformed);
    }
    let key_id = reader.u16_prefixed()?;
    let aad = &message[..message.len() - reader.0.len()];
    let encrypted = reader.u16_prefixed()?;
    reader.finish()?;
    if encrypted.is_empty() {
        return Err(OdohError::Malformed);
    }
    Ok((key_id, aad, encrypted))
}

fn put_u16_len(out: &mut Vec<u8>, field: &[u8]) {
    let len = u16::try_from(field.len()).expect("Field length fits the 16-bit prefix");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], OdohError> {
        if self.0.len() < len {
            return Err(OdohError::Malformed);
        }
        let (head, rest) = self.0.split_at(len);
        self.0 = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, OdohError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, OdohError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u16_prefixed(&mut self) -> Result<&'a [u8], OdohError> {
        let len = self.u16()?;
        self.take(usize::from(len))
    }

    fn finish(&self) -> Result<(), OdohError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(OdohError::Malformed)
        }
    }
}

pub(crate) struct Target {
    pub(crate) addr: SocketAddr,
    pub(crate) name: String,
}

impl Sealing for Target {
    type Key = PublicConfig;
    type Pending = PendingQuery;

    const PROTOCOL: &'static str = "odoh";
    const SENDS_ID: bool = false;

    fn server(&self) -> (SocketAddr, &str) {
        (self.addr, &self.name)
    }

    fn fetch(
        &self,
        trust: &Arc<TrustStore>,
        scope: TlsCacheScope,
        deadline: Instant,
    ) -> Result<Fetched<PublicConfig>, ForwardError> {
        let configs = doh::key_configs(self.server(), ODOH_CONFIGS_PATH, trust, scope, deadline)?;
        PublicConfig::from_configs(&configs)
            .map(Fetched::daily)
            .map_err(|error| ForwardError::Io(error.to_string()))
    }

    fn seal(
        &self,
        config: &PublicConfig,
        query: &[u8],
        _: bool,
    ) -> Result<(Vec<u8>, PendingQuery), ForwardError> {
        config
            .seal_query(query)
            .map_err(|_| ForwardError::BadResponse)
    }

    fn open(
        &self,
        _: &PublicConfig,
        pending: &PendingQuery,
        answer: &[u8],
    ) -> Result<Vec<u8>, ForwardError> {
        pending
            .open_response(answer)
            .map_err(|_| ForwardError::BadResponse)
    }

    fn shows_another_key(status: u16) -> bool {
        status == 401
    }
}

/// RFC 9230's template `{?targethost,targetpath}`.
pub fn proxy_request_path(proxy_path: &str, target_host: &str, target_path: &str) -> String {
    fn encode(value: &str) -> String {
        value
            .bytes()
            .map(|byte| match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    (byte as char).to_string()
                }
                _ => format!("%{byte:02X}"),
            })
            .collect()
    }
    format!(
        "{proxy_path}?targethost={}&targetpath={}",
        encode(target_host),
        encode(target_path)
    )
}

#[cfg(test)]
#[path = "../tests/unit/odoh.rs"]
mod tests;
