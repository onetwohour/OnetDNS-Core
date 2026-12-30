//! Oblivious DoH (RFC 9230). The messages serve both ends: the target opens queries sealed to its
//! key and seals the response to the same HPKE context, and the client (`exchange`) does the
//! reverse. The relay carries them for a proxy.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use onetdns_core::{MutexExt, Uptime};
use onetdns_http2::{H2Error, ObliviousMedia};
use onetdns_proto::Message;
use onetdns_tls::hpke::{
    self, HpkeError, PrivateKey, ReceiverContext, SenderContext, N_ENC, N_H, N_K, N_N, N_PK, N_T,
};
use onetdns_tls::{TlsError, TrustStore};
use zeroize::Zeroizing;

use crate::doh::{self, ConnectError, DohConn};
use crate::upstream::Endpoint;
use crate::{validate_response, ForwardError};

const VERSION: u16 = 0x0001;
const QUERY: u8 = 0x01;
const RESPONSE: u8 = 0x02;
const QUERY_INFO: &[u8] = b"odoh query";

/// max(N_N, N_K).
const RESPONSE_NONCE_LEN: usize = 16;

/// Padding block sizes RFC 8467 recommends for queries and responses.
const QUERY_PADDING_BLOCK: usize = 128;
const RESPONSE_PADDING_BLOCK: usize = 468;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OdohError {
    /// Not a well-formed message, config, or plaintext, or the wrong message type.
    Malformed,
    /// The key ID names no key this target has; RFC 9230 answers it with 401.
    UnknownKey,
    /// Authentication failed, or the padding was not all zeros.
    Decrypt,
    /// No config in the list uses version 1 with this suite.
    NoSupportedConfig,
    /// A DNS message too long for the 16-bit length field.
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

/// A target's private key and the config that publishes its public half.
pub struct TargetKey {
    secret: PrivateKey,
    config: PublicConfig,
}

impl TargetKey {
    pub fn new(secret: PrivateKey) -> Self {
        let config = PublicConfig::new(secret.public_key());
        Self { secret, config }
    }

    /// ObliviousDoHConfigs listing this key alone.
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

    pub fn open_query(&self, message: &[u8]) -> Result<OpenedQuery, OdohError> {
        let (key_id, encrypted) = parse_message(message, QUERY)?;
        if key_id != self.config.key_id {
            return Err(OdohError::UnknownKey);
        }
        if encrypted.len() < N_ENC + N_T {
            return Err(OdohError::Malformed);
        }
        let (enc, ciphertext) = encrypted.split_at(N_ENC);
        let mut context = hpke::setup_receiver(enc, &self.secret, QUERY_INFO)?;
        let plaintext = Zeroizing::new(context.open(&query_aad(key_id), ciphertext)?);
        let dns_len = plaintext_dns_len(&plaintext)?;
        Ok(OpenedQuery {
            context,
            plaintext,
            dns_len,
        })
    }
}

/// A query the target opened. Its response must be sealed with the same context.
pub struct OpenedQuery {
    context: ReceiverContext,
    plaintext: Zeroizing<Vec<u8>>,
    dns_len: usize,
}

impl OpenedQuery {
    pub fn dns(&self) -> &[u8] {
        &self.plaintext[2..2 + self.dns_len]
    }

    pub fn seal_response(self, dns: &[u8]) -> Result<Vec<u8>, OdohError> {
        let nonce: [u8; RESPONSE_NONCE_LEN] = onetdns_core::rng::random_array();
        let mut secret = Zeroizing::new([0u8; N_K]);
        self.context.export(b"odoh response", &mut *secret)?;
        let (key, aead_nonce) = response_keys(&secret, &self.plaintext, &nonce)?;
        let plaintext = Zeroizing::new(padded_plaintext(dns, RESPONSE_PADDING_BLOCK, N_T)?);
        let sealed = hpke::seal(&key, &aead_nonce, &response_aad(&nonce), &plaintext);
        Ok(encode_message(RESPONSE, &nonce, &sealed))
    }
}

/// The part of a target's config a client encrypts to.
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

    /// Takes the first config in the list with version 1 and this suite, skipping others as RFC
    /// 9230 requires; the list is in the target's order of preference.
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
        let plaintext = Zeroizing::new(padded_plaintext(dns, QUERY_PADDING_BLOCK, N_ENC + N_T)?);
        let (enc, mut context) = hpke::setup_sender(&self.public_key, QUERY_INFO)?;
        let sealed = context.seal(&query_aad(&self.key_id), &plaintext)?;
        let mut encrypted = Vec::with_capacity(N_ENC + sealed.len());
        encrypted.extend_from_slice(&enc);
        encrypted.extend_from_slice(&sealed);
        let message = encode_message(QUERY, &self.key_id, &encrypted);
        Ok((message, PendingQuery { context, plaintext }))
    }
}

/// A query the client sent; holds what opening its response needs.
pub struct PendingQuery {
    context: SenderContext,
    plaintext: Zeroizing<Vec<u8>>,
}

impl PendingQuery {
    pub fn open_response(&self, message: &[u8]) -> Result<Vec<u8>, OdohError> {
        let (nonce, encrypted) = parse_message(message, RESPONSE)?;
        let mut secret = Zeroizing::new([0u8; N_K]);
        self.context.export(b"odoh response", &mut *secret)?;
        let (key, aead_nonce) = response_keys(&secret, &self.plaintext, nonce)?;
        let plaintext = Zeroizing::new(hpke::open(
            &key,
            &aead_nonce,
            &response_aad(nonce),
            encrypted,
        )?);
        let dns_len = plaintext_dns_len(&plaintext)?;
        Ok(plaintext[2..2 + dns_len].to_vec())
    }
}

/// derive_secrets: the response key and nonce, bound to the query plaintext and the target's fresh
/// response nonce.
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

fn query_aad(key_id: &[u8]) -> Vec<u8> {
    let mut aad = vec![QUERY];
    put_u16_len(&mut aad, key_id);
    aad
}

fn response_aad(nonce: &[u8]) -> Vec<u8> {
    let mut aad = vec![RESPONSE];
    put_u16_len(&mut aad, nonce);
    aad
}

/// ObliviousDoHMessagePlaintext with zero padding up to a multiple of `block`. `overhead` is what
/// encryption adds; the padding stops short where the encrypted field would outgrow its 16-bit
/// length.
fn padded_plaintext(dns: &[u8], block: usize, overhead: usize) -> Result<Vec<u8>, OdohError> {
    if dns.is_empty() {
        return Err(OdohError::Malformed);
    }
    let room = usize::from(u16::MAX) - overhead - 4;
    if dns.len() > room {
        return Err(OdohError::TooLong);
    }
    let padding = ((block - dns.len() % block) % block).min(room - dns.len());
    let mut out = Vec::with_capacity(4 + dns.len() + padding);
    put_u16_len(&mut out, dns);
    put_u16_len(&mut out, &vec![0; padding]);
    Ok(out)
}

/// The DNS message length of a plaintext whose padding is all zeros and which ends where the
/// padding does.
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

fn encode_message(message_type: u8, key_id: &[u8], encrypted: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + key_id.len() + encrypted.len());
    out.push(message_type);
    put_u16_len(&mut out, key_id);
    put_u16_len(&mut out, encrypted);
    out
}

/// Key ID and encrypted message of an ObliviousDoHMessage of the expected type.
fn parse_message(message: &[u8], expected_type: u8) -> Result<(&[u8], &[u8]), OdohError> {
    let mut reader = Reader(message);
    if reader.u8()? != expected_type {
        return Err(OdohError::Malformed);
    }
    let key_id = reader.u16_prefixed()?;
    let encrypted = reader.u16_prefixed()?;
    reader.finish()?;
    if encrypted.is_empty() {
        return Err(OdohError::Malformed);
    }
    Ok((key_id, encrypted))
}

/// Callers only pass fields whose length was checked to fit 16 bits.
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

/// Idle target connections a relay keeps, across all targets.
const MAX_IDLE_RELAY_CONNECTIONS: usize = 16;

/// Relays ObliviousDoHMessages to ODoH targets and Encapsulated Requests to OHTTP gateways.
/// Connections are shared by all clients, as RFC 9230 recommends, so a target cannot group queries
/// by connection; a request takes one out of the pool and puts it back when the target has
/// answered.
pub struct Relay {
    trust: Arc<TrustStore>,
    idle: Mutex<Vec<((SocketAddr, String, crate::trust::TlsCacheScope), DohConn)>>,
}

/// What the target answered.
#[derive(Debug, PartialEq, Eq)]
pub enum Relayed {
    /// A 200 with this body.
    Message(Vec<u8>),
    /// Any other final status.
    Status(u16),
}

/// Why the target gave no answer, named as Proxy-Status error types (RFC 9209).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayError {
    ConnectionRefused,
    ConnectionTimeout,
    ConnectionTerminated,
    TlsCertificate,
    TlsProtocol,
    HttpProtocol,
    HttpResponseBodySize,
    HttpResponseTimeout,
}

impl RelayError {
    pub fn proxy_status(self) -> &'static str {
        match self {
            RelayError::ConnectionRefused => "connection_refused",
            RelayError::ConnectionTimeout => "connection_timeout",
            RelayError::ConnectionTerminated => "connection_terminated",
            RelayError::TlsCertificate => "tls_certificate_error",
            RelayError::TlsProtocol => "tls_protocol_error",
            RelayError::HttpProtocol => "http_protocol_error",
            RelayError::HttpResponseBodySize => "http_response_body_size",
            RelayError::HttpResponseTimeout => "http_response_timeout",
        }
    }
}

impl std::fmt::Display for RelayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.proxy_status())
    }
}

impl Default for Relay {
    fn default() -> Self {
        Self::with_trust(TrustStore::system().clone())
    }
}

impl Relay {
    pub fn with_trust(trust: Arc<TrustStore>) -> Self {
        Self {
            trust,
            idle: Mutex::new(Vec::new()),
        }
    }

    /// POSTs `message` to the target at `https://server_name/path` on `addr`, without redirects
    /// and without any header from the client. A pooled connection that turns out dead is replaced
    /// once. An Encapsulated Request is sent again only when the gateway certainly did not see it,
    /// since RFC 9458 forbids retrying one it may have processed.
    pub fn send(
        &self,
        addr: SocketAddr,
        server_name: &str,
        path: &str,
        message: &[u8],
        media: ObliviousMedia,
        timeout: Duration,
    ) -> Result<Relayed, RelayError> {
        let deadline = crate::deadline::deadline_after(timeout);
        let scope = crate::trust::tls_cache_scope(&self.trust);
        let key = (addr, server_name.to_string(), scope);
        let mut retried = false;
        loop {
            // The retry connects anew: the other idle connections sat as long and may be as dead.
            let pooled = (!retried)
                .then(|| {
                    let mut idle = self.idle.lock_recover();
                    let found = idle.iter().position(|(have, _)| *have == key);
                    found.map(|index| idle.swap_remove(index).1)
                })
                .flatten();
            let reused = pooled.is_some();
            let mut conn = match pooled {
                Some(conn) => conn,
                None => doh::connect_h2(
                    &Endpoint::Direct(addr),
                    server_name,
                    deadline,
                    &self.trust,
                    scope.key_exchange(),
                    None,
                )
                .map_err(relay_connect_error)?,
            };
            doh::arm_probe(&mut conn, deadline);
            let result =
                conn.client
                    .oblivious_probed(server_name, path, message, media, |stream| {
                        stream.inner_mut().set_deadline(deadline)
                    });
            let relayed = match result {
                Ok(body) => Ok(Relayed::Message(body)),
                Err(H2Error::BadStatus(status)) => Ok(Relayed::Status(status)),
                Err(H2Error::NoRoom) => Err(RelayError::HttpResponseBodySize),
                Err(error)
                    if reused
                        && !retried
                        && Instant::now() < deadline
                        && (media == ObliviousMedia::Odoh || matches!(error, H2Error::Refused)) =>
                {
                    retried = true;
                    continue;
                }
                Err(H2Error::Io) if Instant::now() >= deadline => {
                    return Err(RelayError::HttpResponseTimeout)
                }
                Err(H2Error::Io | H2Error::Closed | H2Error::Refused) => {
                    return Err(RelayError::ConnectionTerminated)
                }
                Err(H2Error::Protocol) => return Err(RelayError::HttpProtocol),
            };
            let mut idle = self.idle.lock_recover();
            if idle.len() == MAX_IDLE_RELAY_CONNECTIONS {
                idle.remove(0);
            }
            idle.push((key, conn));
            return relayed;
        }
    }
}

fn relay_connect_error(error: ConnectError) -> RelayError {
    match error {
        ConnectError::Tcp(ForwardError::Timeout) => RelayError::ConnectionTimeout,
        ConnectError::Tcp(_) => RelayError::ConnectionRefused,
        ConnectError::Tls(
            TlsError::BadCert
            | TlsError::UnknownCa
            | TlsError::CertificateExpired
            | TlsError::CertificateUnknown,
        )
        | ConnectError::Revoked(_) => RelayError::TlsCertificate,
        ConnectError::Tls(_) => RelayError::TlsProtocol,
        ConnectError::Preface => RelayError::HttpProtocol,
    }
}

/// The key document a target publishes: an ODoH target's configs or an OHTTP gateway's keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum KeySource {
    Odoh,
    Ohttp,
}

impl KeySource {
    fn path(self) -> &'static str {
        match self {
            KeySource::Odoh => onetdns_http2::server::ODOH_CONFIGS_PATH,
            KeySource::Ohttp => onetdns_http2::server::OHTTP_GATEWAY_PATH,
        }
    }

    fn name(self) -> &'static str {
        match self {
            KeySource::Odoh => "ODoH target",
            KeySource::Ohttp => "OHTTP gateway",
        }
    }

    fn protocol(self) -> &'static str {
        match self {
            KeySource::Odoh => "odoh",
            KeySource::Ohttp => "ohttp",
        }
    }

    fn parse(self, body: &[u8]) -> Option<TargetKeys> {
        match self {
            KeySource::Odoh => PublicConfig::from_configs(body).ok().map(TargetKeys::Odoh),
            KeySource::Ohttp => crate::ohttp::KeyConfig::from_keys(body).map(TargetKeys::Ohttp),
        }
    }
}

#[derive(Clone)]
pub(crate) enum TargetKeys {
    Odoh(PublicConfig),
    Ohttp(crate::ohttp::KeyConfig),
}

/// A cached config is fetched again at a random point between half and nine tenths of this.
const CONFIG_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// After a 401 the new config is fetched at a random point in this window, never at once: the fetch
/// comes from this server's address, and a fetch followed by the same question through the proxy
/// would let the target tie the two together.
pub(crate) const REFETCH_AFTER_UNKNOWN_KEY: (Duration, Duration) =
    (Duration::from_secs(30), Duration::from_secs(300));

/// How long to wait before trying a failed background fetch again.
const RETRY_FAILED_FETCH: (Duration, Duration) =
    (Duration::from_secs(60), Duration::from_secs(600));

type ConfigKey = (KeySource, String, SocketAddr, crate::trust::TlsCacheScope);

struct CachedConfig {
    keys: TargetKeys,
    trust: Arc<TrustStore>,
    /// How long a query using these keys may take, and so a refresh of them.
    timeout: Duration,
    refresh_at: Uptime,
    used_at: Uptime,
}

/// Shared by every thread, so a target's keys are fetched once rather than once per thread. Only
/// configured upstreams and those an administrator tests add targets, and unused ones leave after
/// a lifetime.
fn config_cache() -> &'static Mutex<HashMap<ConfigKey, CachedConfig>> {
    static CONFIGS: OnceLock<Mutex<HashMap<ConfigKey, CachedConfig>>> = OnceLock::new();
    CONFIGS.get_or_init(Mutex::default)
}

fn random_between((low, high): (Duration, Duration)) -> Duration {
    let span = high.saturating_sub(low).as_millis().max(1) as u64;
    let draw = u64::from_le_bytes(onetdns_core::rng::random_array());
    low + Duration::from_millis(draw % span)
}

fn next_refresh(now: Uptime) -> Uptime {
    now + random_between((CONFIG_LIFETIME / 2, CONFIG_LIFETIME / 10 * 9))
}

/// Starts the thread that refreshes configs in the background, so no fetch is timed by a query,
/// or wakes it for a refresh due sooner than it sleeps.
fn wake_refresher() {
    static REFRESHER: OnceLock<Option<std::thread::Thread>> = OnceLock::new();
    let refresher = REFRESHER.get_or_init(|| {
        let spawned = std::thread::Builder::new()
            .name("oblivious-key-refresh".into())
            .spawn(|| loop {
                match refresh_due(Uptime::now(), None) {
                    Some(due) => {
                        std::thread::park_timeout(due.saturating_duration_since(Uptime::now()));
                    }
                    None => std::thread::park(),
                }
            });
        match spawned {
            Ok(refresher) => Some(refresher.thread().clone()),
            Err(error) => {
                onetdns_core::warn!(event = "forward.oblivious_refresh_spawn_failed", %error, "Could not start ODoH and OHTTP key refreshes; a target's new key is picked up only after a restart");
                None
            }
        }
    });
    if let Some(refresher) = refresher {
        refresher.unpark();
    }
}

/// Fetches the keys due by `now`, forgets the ones no query has used for a lifetime, and returns
/// when the next refresh is due. `target` limits this to one target's address, so a test
/// refreshes only its own.
pub(crate) fn refresh_due(now: Uptime, target: Option<SocketAddr>) -> Option<Uptime> {
    let mut due = Vec::new();
    config_cache().lock_recover().retain(|key, cached| {
        if target.is_some_and(|target| target != key.2) {
            return true;
        }
        if now.saturating_duration_since(cached.used_at) > CONFIG_LIFETIME {
            return false;
        }
        if cached.refresh_at <= now {
            due.push((key.clone(), cached.trust.clone(), cached.timeout));
        }
        true
    });
    for (key, trust, timeout) in due {
        let deadline = crate::deadline::deadline_after(timeout);
        let fetched = fetch_keys(key.0, (&key.1, key.2), deadline, &trust);
        let mut cache = config_cache().lock_recover();
        let Some(cached) = cache.get_mut(&key) else {
            continue;
        };
        match fetched {
            Ok(keys) => {
                cached.keys = keys;
                cached.refresh_at = next_refresh(Uptime::now());
            }
            Err(error) => {
                onetdns_core::debug!(event = "forward.oblivious_keys_refresh_failed", kind = key.0.name(), target = %key.1, %error, "Could not refresh a target's key config; keeping the cached one");
                cached.refresh_at = Uptime::now() + random_between(RETRY_FAILED_FETCH);
            }
        }
    }
    let cache = config_cache().lock_recover();
    cache.values().map(|cached| cached.refresh_at).min()
}

/// The proxy request path: `proxy_path` with the target in `targethost` and `targetpath`, encoded
/// as RFC 9230's URI template `{?targethost,targetpath}` expands them.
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

/// Seals the query to the target's key and sends it through the proxy on this thread's pooled
/// connection. A 401 means the target changed its key: the query fails, and the new config is
/// fetched later in the background.
#[allow(clippy::too_many_arguments)]
pub(crate) fn exchange(
    proxy: SocketAddr,
    server_name: &str,
    path: &str,
    target: (&str, SocketAddr),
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
    let TargetKeys::Odoh(config) =
        target_keys(KeySource::Odoh, target, (timeout, deadline), trust)?
    else {
        return Err(ForwardError::BadResponse);
    };
    let (message, pending) = config
        .seal_query(&query)
        .map_err(|_| ForwardError::BadResponse)?;
    let reply = post(
        proxy,
        server_name,
        path,
        &message,
        ObliviousMedia::Odoh,
        deadline,
        trust,
    )?;
    match reply {
        Ok(body) => {
            let plaintext = pending
                .open_response(&body)
                .map_err(|_| ForwardError::BadResponse)?;
            let response = Message::parse(&plaintext).map_err(|_| ForwardError::BadResponse)?;
            validate_response(request, &response, Some(0))?;
            Ok(response)
        }
        Err(401) => {
            refetch_later(KeySource::Odoh, target, trust);
            Err(ForwardError::Io(
                "The ODoH target no longer accepts its cached key; fetching the new one in the background".into(),
            ))
        }
        Err(status) => Err(ForwardError::Io(format!("ODoH status {status}"))),
    }
}

/// POSTs an ObliviousDoHMessage or an Encapsulated Request to the proxy or relay on this thread's
/// pooled connection. The inner `Err` is the status of a reply other than 200.
pub(crate) fn post(
    proxy: SocketAddr,
    server_name: &str,
    path: &str,
    message: &[u8],
    media: ObliviousMedia,
    deadline: Instant,
    trust: &Arc<TrustStore>,
) -> Result<Result<Vec<u8>, u16>, ForwardError> {
    let peer = match media {
        ObliviousMedia::Odoh => "ODoH proxy",
        ObliviousMedia::Ohttp => "OHTTP relay",
    };
    doh::with_pooled(
        &Endpoint::Direct(proxy),
        server_name,
        path,
        deadline,
        trust,
        |conn| {
            doh::arm_probe(conn, deadline);
            let sent = conn
                .client
                .oblivious_probed(server_name, path, message, media, |stream| {
                    stream.inner_mut().set_deadline(deadline)
                });
            match sent {
                Ok(body) => Ok(Ok(Ok(body))),
                Err(error) => doh::status_or_lost(peer, error).map(|status| status.map(Err)),
            }
        },
    )?
}

/// Only the first query to a target fetches its keys itself, by `deadline`, the end of a query
/// given `timeout`.
pub(crate) fn target_keys(
    source: KeySource,
    (name, addr): (&str, SocketAddr),
    (timeout, deadline): (Duration, Instant),
    trust: &Arc<TrustStore>,
) -> Result<TargetKeys, ForwardError> {
    let key = (
        source,
        name.to_string(),
        addr,
        crate::trust::tls_cache_scope(trust),
    );
    if let Some(cached) = config_cache().lock_recover().get_mut(&key) {
        cached.used_at = Uptime::now();
        cached.timeout = timeout;
        return Ok(cached.keys.clone());
    }
    let keys = fetch_keys(source, (name, addr), deadline, trust)?;
    let now = Uptime::now();
    config_cache().lock_recover().insert(
        key,
        CachedConfig {
            keys: keys.clone(),
            trust: trust.clone(),
            timeout,
            refresh_at: next_refresh(now),
            used_at: now,
        },
    );
    wake_refresher();
    Ok(keys)
}

/// The first 401 picks the time. Taking the earliest of every 401's pick would pull it toward the
/// start of the window.
pub(crate) fn refetch_later(
    source: KeySource,
    (name, addr): (&str, SocketAddr),
    trust: &Arc<TrustStore>,
) {
    let key = (
        source,
        name.to_string(),
        addr,
        crate::trust::tls_cache_scope(trust),
    );
    let mut cache = config_cache().lock_recover();
    let Some(cached) = cache.get_mut(&key) else {
        return;
    };
    let now = Uptime::now();
    if cached.refresh_at > now + REFETCH_AFTER_UNKNOWN_KEY.1 {
        cached.refresh_at = now + random_between(REFETCH_AFTER_UNKNOWN_KEY);
        drop(cache);
        wake_refresher();
    }
}

fn fetch_keys(
    source: KeySource,
    (name, addr): (&str, SocketAddr),
    deadline: Instant,
    trust: &Arc<TrustStore>,
) -> Result<TargetKeys, ForwardError> {
    let target = source.name();
    let key_exchange = crate::trust::key_exchange_policy();
    let mut conn = doh::connect_h2(
        &Endpoint::Direct(addr),
        name,
        deadline,
        trust,
        key_exchange,
        None,
    )
    .map_err(|error| match error {
        ConnectError::Tcp(error) => error,
        ConnectError::Tls(error) => {
            crate::note_upstream_connect_failure(source.protocol(), addr, name, &error);
            ForwardError::Io(format!("{target} handshake: {error}"))
        }
        ConnectError::Revoked(error) => error,
        ConnectError::Preface => ForwardError::Io(format!("{target} HTTP/2 preface")),
    })?;
    conn.client.stream_mut().inner_mut().set_deadline(deadline);
    let body = conn
        .client
        .key_configs(name, source.path())
        .map_err(|error| match error {
            H2Error::BadStatus(status) => {
                ForwardError::Io(format!("{target} key config status {status}"))
            }
            H2Error::NoRoom => ForwardError::Busy,
            _ => ForwardError::Io(format!("Could not fetch the {target} key config")),
        })?;
    source.parse(&body).ok_or(ForwardError::BadResponse)
}

#[cfg(test)]
#[path = "../tests/unit/odoh.rs"]
mod tests;
