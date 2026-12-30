//! Zone source backed by etcd through its v3 JSON gateway over HTTP/1.1, instead of a gRPC stack.
//! Every key under the prefix is one zone.

use std::io::Read;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use onetdns_core::json::Json;
use onetdns_core::memory::{Budget, Paid};
use onetdns_tls::TrustStore;

use crate::budget::{SourceZones, SOURCE_BYTES};
use crate::source::{HeldZones, ZoneSource};
use crate::ZoneStore;

/// For the whole request, not each read.
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);
const AUTHENTICATE: &str = "/v3/auth/authenticate";

/// Keys are zone origins and values zone text.
pub struct EtcdZoneSource {
    pub endpoint: String,

    /// Every key under it is a zone.
    pub prefix: String,

    /// Used instead of the system resolver, which could be this server itself.
    resolver: Option<onetdns_http::HostResolver>,

    /// Required for https.
    tls: Option<Arc<TrustStore>>,

    /// `None` connects without authentication.
    creds: Option<(String, onetdns_core::SecretString)>,

    /// Reused so each request does not sign in again.
    token: Option<onetdns_core::SecretString>,

    /// Told by the last read; None when the read after it failed.
    seen: Option<Revisions>,
    held: HeldZones<String>,
}

/// Which value each key has: a key set again moves to a later revision of the same cluster.
#[derive(Default, PartialEq, Eq)]
struct Revisions {
    cluster: u64,
    /// In the order of the answer, which etcd sorts by key.
    keys: Vec<(String, u64)>,
}

impl Revisions {
    fn of(answer: &Json) -> Result<Self, String> {
        let cluster = answer.get("header");
        let cluster = cluster.map_or(0, |header| num_field(header, "cluster_id"));
        let mut keys = Vec::new();
        for entry in entries(answer) {
            let key = text_field(entry, "key").map_err(|error| format!("An etcd key {error}"))?;
            keys.push((key, num_field(entry, "mod_revision")));
        }
        Ok(Self { cluster, keys })
    }
}

impl EtcdZoneSource {
    pub fn new(endpoint: impl Into<String>, prefix: impl Into<String>) -> Self {
        EtcdZoneSource {
            endpoint: endpoint.into(),
            prefix: prefix.into(),
            resolver: None,
            tls: None,
            creds: None,
            token: None,
            seen: None,
            held: HeldZones::default(),
        }
    }

    pub fn with_default_prefix(endpoint: impl Into<String>) -> Self {
        Self::new(endpoint, "/onetdns/zones/")
    }

    /// Required for https endpoints.
    pub fn with_tls(mut self, roots: TrustStore) -> Self {
        self.tls = Some(Arc::new(roots));
        self
    }

    pub fn with_auth(
        mut self,
        user: impl Into<String>,
        password: impl Into<onetdns_core::SecretString>,
    ) -> Self {
        self.creds = Some((user.into(), password.into()));
        self
    }

    /// Resolves the endpoint name at each request, so a name that does not resolve fails that read
    /// alone. The system resolver could loop back through this server during startup. TLS still
    /// verifies the certificate against the endpoint name.
    pub fn with_resolver(mut self, resolver: onetdns_http::HostResolver) -> Self {
        self.resolver = Some(resolver);
        self
    }

    pub fn endpoint_host(&self) -> Result<String, String> {
        endpoint_parts(&self.endpoint).map(|parts| parts.host)
    }

    /// Plain http reaches only this machine and never carries credentials: etcd takes the password
    /// itself, and zone data could be read or replaced on the way.
    fn checked_endpoint(&self) -> Result<EndpointParts, String> {
        let parts = endpoint_parts(&self.endpoint)?;
        if parts.https {
            return Ok(parts);
        }
        if self.creds.is_some() {
            return Err(
                "etcd credentials need an https:// endpoint; over http:// the password is sent unencrypted"
                    .to_string(),
            );
        }
        let loopback = parts.host.eq_ignore_ascii_case("localhost")
            || parts
                .host
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        if !loopback {
            return Err(format!(
                "A remote etcd server needs an https:// endpoint; http:// is allowed only for localhost and loopback addresses: {}",
                self.endpoint
            ));
        }
        Ok(parts)
    }

    /// Reuses the token when there is one; `None` without credentials.
    fn ensure_token(&mut self) -> Result<Option<onetdns_core::SecretString>, String> {
        let Some((user, pass)) = &self.creds else {
            return Ok(None);
        };
        if self.token.is_some() {
            return Ok(self.token.clone());
        }
        let body = format!(
            "{{\"name\":{},\"password\":{}}}",
            onetdns_core::json::escape(user),
            onetdns_core::json::escape(pass)
        );
        let answer = self.request(AUTHENTICATE, &body)?;
        let token = answer
            .get("token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "The etcd authentication response has no token".to_string())?;
        self.token = Some(token.to_string().into());
        Ok(self.token.clone())
    }

    /// Gets a new token and retries once when the server rejects the current one; retrying only
    /// once keeps wrong credentials from signing in endlessly. Refuses https without roots, since
    /// TLS that does not verify the server would let any server feed zones.
    fn request(&mut self, path: &str, body: &str) -> Result<Paid<Json>, String> {
        let endpoint = self.checked_endpoint()?;
        if endpoint.https && self.tls.is_none() {
            return Err(
                "An https etcd endpoint needs a CA to verify the server; the system trust store is not used"
                    .to_string(),
            );
        }
        let scheme = if endpoint.https { "https" } else { "http" };
        let url = format!("{scheme}://{}{path}", endpoint.authority);
        let token = if path == AUTHENTICATE {
            None
        } else {
            self.ensure_token()?
        };
        match self.post(&url, body, token.as_deref()) {
            Err(HttpError::Unauthorized) if token.is_some() => {
                self.token = None;
                let fresh = self.ensure_token()?;
                self.post(&url, body, fresh.as_deref())
                    .map_err(|e| e.to_string())
            }
            result => result.map_err(|e| e.to_string()),
        }
    }

    /// A new connection per call; etcd is called a few times per reload, so keeping one open is
    /// not worth the state. A redirect is an error: `check` judged the endpoint, not where a
    /// redirect would lead.
    fn post(&self, url: &str, body: &str, token: Option<&str>) -> Result<Paid<Json>, HttpError> {
        let mut req = onetdns_http::post(url, Some(HTTP_TIMEOUT))
            .budget(Arc::new(Budget::new(SOURCE_BYTES)))
            .header("Content-Type", "application/json")
            .body_string(body)
            .no_redirects();
        if let Some(token) = token {
            req = req.header("Authorization", token);
        }
        if let Some(roots) = &self.tls {
            req = req.roots(roots.clone());
        }
        if let Some(resolver) = &self.resolver {
            req = req.resolver(resolver.clone());
        }
        let resp = req.call()?;
        match resp.status {
            200 => Ok(resp.into_json()?),
            401 => Err(HttpError::Unauthorized),
            status => {
                let mut said = Vec::new();
                // What arrived says more than the status alone.
                let _ = resp.body.take(200).read_to_end(&mut said);
                let said = String::from_utf8_lossy(&said);
                Err(HttpError::Other(format!(
                    "etcd returned HTTP error {status}: {said}"
                )))
            }
        }
    }

    /// The keys under the prefix. With `keys_only`, values are left out: change detection needs
    /// only keys and revisions, not the zone text every cycle.
    fn range(&mut self, keys_only: bool) -> Result<Paid<Json>, String> {
        let key = b64(self.prefix.as_bytes());
        let range_end = b64(&prefix_end(self.prefix.as_bytes()));
        let keys_only = if keys_only { ",\"keys_only\":true" } else { "" };
        let query = format!("{{\"key\":\"{key}\",\"range_end\":\"{range_end}\"{keys_only}}}");
        self.request("/v3/kv/range", &query)
    }

    fn read_changes(&mut self) -> Result<Option<ZoneStore>, String> {
        if self.seen.is_some() {
            let now = Revisions::of(&*self.range(true)?)?;
            if self.seen.as_ref() == Some(&now) {
                return Ok(None);
            }
        }
        let answer = self.range(false)?;
        let revisions = Revisions::of(&answer)?;
        let mut read = SourceZones::default();
        for (entry, (key, _)) in entries(&answer).zip(&revisions.keys) {
            let origin = key
                .strip_prefix(&self.prefix)
                .ok_or_else(|| format!("etcd returned a key outside the prefix: '{key}'"))?;
            // The prefix itself names no zone.
            if !origin.is_empty() {
                let text = text_field(entry, "value")
                    .map_err(|error| format!("The value of etcd key {key} {error}"))?;
                read.push(origin.to_string(), self.held.read_row(origin, &text)?)?;
            }
        }
        self.seen = Some(revisions);
        Ok(self.held.replace(read))
    }
}

impl ZoneSource for EtcdZoneSource {
    fn check(&self) -> Result<(), String> {
        self.checked_endpoint().map(drop)
    }

    fn poll(&mut self) -> Result<Option<ZoneStore>, String> {
        let changes = self.read_changes();
        if changes.is_err() {
            // What answers next may be another cluster that reached the same revisions.
            self.seen = None;
        }
        changes
    }

    fn describe(&self) -> String {
        format!("etcd({}, prefix={})", self.endpoint, self.prefix)
    }
}

fn entries(answer: &Json) -> impl Iterator<Item = &Json> {
    let pairs = answer.get("kvs").and_then(Json::as_array);
    pairs.into_iter().flatten()
}

/// The text in a field, which etcd sends in base64 and leaves out when it is empty.
fn text_field(entry: &Json, key: &str) -> Result<String, &'static str> {
    let Some(field) = entry.get(key) else {
        return Ok(String::new());
    };
    let bytes = field.as_str().and_then(b64_decode).ok_or("is not base64")?;
    String::from_utf8(bytes).map_err(|_| "is not valid UTF-8")
}

/// etcd sends 64-bit numbers as strings or numbers.
fn num_field(j: &Json, key: &str) -> u64 {
    match j.get(key) {
        Some(v) => v
            .as_str()
            .and_then(|s| s.parse().ok())
            .or_else(|| v.as_u64())
            .unwrap_or(0),
        None => 0,
    }
}

/// The prefix with its last byte incremented. When every byte is 0xff there is nothing to
/// increment, and the single 0 byte returned means all keys to etcd.
fn prefix_end(prefix: &[u8]) -> Vec<u8> {
    let mut end = prefix.to_vec();
    for i in (0..end.len()).rev() {
        if end[i] < 0xff {
            end[i] += 1;
            end.truncate(i + 1);
            return end;
        }
    }
    vec![0]
}

#[derive(Debug)]
enum HttpError {
    /// Kept apart so the caller can drop the token and sign in again.
    Unauthorized,
    Other(String),
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HttpError::Unauthorized => write!(f, "etcd HTTP 401 (authentication failed)"),
            HttpError::Other(s) => write!(f, "{s}"),
        }
    }
}

impl From<onetdns_http::HttpError> for HttpError {
    fn from(error: onetdns_http::HttpError) -> Self {
        HttpError::Other(match error {
            onetdns_http::HttpError::NoRoom => format!(
                "The etcd answer exceeds the size limit ({} MiB)",
                SOURCE_BYTES >> 20
            ),
            error => format!("etcd request failed: {error}"),
        })
    }
}

struct EndpointParts {
    https: bool,
    /// Also the name the TLS certificate is checked against.
    host: String,
    /// As written, for the request URL.
    authority: String,
}

/// Refuses a path or control characters, which would end up in the request URL.
fn endpoint_parts(endpoint: &str) -> Result<EndpointParts, String> {
    let (https, authority) = endpoint
        .strip_prefix("https://")
        .map(|rest| (true, rest))
        .or_else(|| endpoint.strip_prefix("http://").map(|rest| (false, rest)))
        .ok_or_else(|| {
            format!("The etcd endpoint must start with `http://` or `https://`: {endpoint}")
        })?;
    let authority = authority.trim_end_matches('/');
    if authority.is_empty() || authority.contains('/') || authority.chars().any(char::is_control) {
        return Err(format!("Invalid etcd endpoint: {endpoint}"));
    }
    let default_port = if https { 443 } else { 80 };
    let (host, _) = crate::endpoint::split_host_port(authority, default_port)
        .ok_or_else(|| format!("Invalid etcd endpoint: {endpoint}"))?;
    Ok(EndpointParts {
        https,
        host,
        authority: authority.to_string(),
    })
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// etcd's JSON carries keys and values in base64.
fn b64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[(n >> 18) as usize & 0x3f] as char);
        out.push(B64[(n >> 12) as usize & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

/// `None` on a character outside the alphabet.
fn b64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &c in s.as_bytes() {
        if c == b'=' || c.is_ascii_whitespace() {
            continue;
        }
        acc = (acc << 6) | val(c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
#[path = "../tests/unit/etcd.rs"]
mod tests;
