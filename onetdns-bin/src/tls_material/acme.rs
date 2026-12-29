//! ACME certificate issuance. The protocol is only JSON and signatures, so it is handled here
//! without a separate client. This server answers the challenges itself: dns-01 through its own
//! DNS answers, http-01 through the control plane.

use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use onetdns_core::json::{self, Json};
use onetdns_core::memory::Paid;
use onetdns_core::MutexExt;
use onetdns_http::Resp;

/// Pending dns-01 answers, by name.
static DNS01: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();

fn dns01_store() -> &'static Mutex<HashMap<String, String>> {
    DNS01.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn set_dns01(name: &str, txt: &str) {
    dns01_store().lock_recover().insert(
        name.trim_end_matches('.').to_ascii_lowercase(),
        txt.to_string(),
    );
}

/// `None` when no challenge is pending for the name.
pub fn dns01_txt(name: &str) -> Option<String> {
    dns01_store()
        .lock_recover()
        .get(&name.trim_end_matches('.').to_ascii_lowercase())
        .cloned()
}

/// Must run once the challenge ends, or the name keeps answering the value.
pub(crate) fn clear_dns01(name: &str) {
    dns01_store()
        .lock_recover()
        .remove(&name.trim_end_matches('.').to_ascii_lowercase());
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn b64url(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64URL[(n >> 18) as usize & 0x3f] as char);
        out.push(B64URL[(n >> 12) as usize & 0x3f] as char);
        if chunk.len() > 1 {
            out.push(B64URL[(n >> 6) as usize & 0x3f] as char);
        }
        if chunk.len() > 2 {
            out.push(B64URL[n as usize & 0x3f] as char);
        }
    }
    out
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let mut b = Vec::new();
        let mut l = len;
        while l > 0 {
            b.push((l & 0xff) as u8);
            l >>= 8;
        }
        b.reverse();
        out.push(0x80 | b.len() as u8);
        out.extend_from_slice(&b);
    }
}

pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    der_len(content.len(), &mut v);
    v.extend_from_slice(content);
    v
}

pub(crate) fn seq(content: &[u8]) -> Vec<u8> {
    tlv(0x30, content)
}

/// SubjectPublicKeyInfo header for an uncompressed P-256 key.
const SPKI_PREFIX: &[u8] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
const OID_EXTENSION_REQUEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];

/// A P-256 key for the account or the certificate.
pub struct AccountKey {
    signing: SigningKey,
}

impl AccountKey {
    pub fn generate() -> AccountKey {
        let secret = loop {
            let mut b = Zeroizing::new([0u8; 32]);
            onetdns_tls::sys::fill_random(&mut b[..]);
            if let Ok(sk) = p256::SecretKey::from_slice(&b[..]) {
                break sk;
            }
        };
        AccountKey {
            signing: SigningKey::from(secret),
        }
    }

    /// Accepts PKCS#8 and SEC1 (`EC PRIVATE KEY`).
    pub fn from_pkcs8_pem(pem: &str) -> Option<AccountKey> {
        let der = pem_block(pem, "PRIVATE KEY").or_else(|| pem_block(pem, "EC PRIVATE KEY"))?;
        use p256::pkcs8::DecodePrivateKey;
        let secret = p256::SecretKey::from_pkcs8_der(&der)
            .ok()
            .or_else(|| p256::SecretKey::from_sec1_der(&der).ok())?;
        Some(AccountKey {
            signing: SigningKey::from(secret),
        })
    }

    pub fn to_pkcs8_pem(&self) -> Zeroizing<String> {
        use p256::pkcs8::EncodePrivateKey;
        let der = p256::SecretKey::from(self.signing.clone())
            .to_pkcs8_der()
            .expect("Could not convert the P-256 private key to PKCS#8");
        der_to_pem(der.as_bytes(), "PRIVATE KEY")
    }

    fn coords(&self) -> ([u8; 32], [u8; 32]) {
        let vk = self.signing.verifying_key();
        let point = vk.to_sec1_point(false);
        let x: [u8; 32] = point
            .x()
            .expect("P-256 public key is missing its x coordinate")
            .as_slice()
            .try_into()
            .unwrap();
        let y: [u8; 32] = point
            .y()
            .expect("P-256 public key is missing its y coordinate")
            .as_slice()
            .try_into()
            .unwrap();
        (x, y)
    }

    /// Members in lexicographic order with no whitespace: the thumbprint hashes this exact string,
    /// so another order would name another account.
    pub fn jwk_json(&self) -> String {
        let (x, y) = self.coords();
        format!(
            "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
            b64url(&x),
            b64url(&y)
        )
    }

    /// The JWK thumbprint, which identifies the account.
    pub fn thumbprint(&self) -> String {
        b64url(&sha256(self.jwk_json().as_bytes()))
    }

    pub fn key_authorization(&self, token: &str) -> String {
        format!("{token}.{}", self.thumbprint())
    }

    pub fn dns01_value(&self, token: &str) -> String {
        b64url(&sha256(self.key_authorization(token).as_bytes()))
    }

    /// r||s, as JWS ES256 expects.
    fn sign_raw(&self, msg: &[u8]) -> Vec<u8> {
        let sig: Signature = self.signing.sign(msg);
        sig.to_bytes().to_vec()
    }

    fn sign_der(&self, msg: &[u8]) -> Vec<u8> {
        let sig: Signature = self.signing.sign(msg);
        sig.to_der().as_bytes().to_vec()
    }

    /// The protected header carries the JWK before the account exists and the account URL after.
    pub fn jws(&self, url: &str, payload: &str, nonce: &str, kid: Option<&str>) -> String {
        let protected = match kid {
            Some(k) => format!(
                "{{\"alg\":\"ES256\",\"kid\":{},\"nonce\":{},\"url\":{}}}",
                json::escape(k),
                json::escape(nonce),
                json::escape(url)
            ),
            None => format!(
                "{{\"alg\":\"ES256\",\"jwk\":{},\"nonce\":{},\"url\":{}}}",
                self.jwk_json(),
                json::escape(nonce),
                json::escape(url)
            ),
        };
        let p_b64 = b64url(protected.as_bytes());
        let payload_b64 = if payload.is_empty() {
            String::new()
        } else {
            b64url(payload.as_bytes())
        };
        let signing_input = format!("{p_b64}.{payload_b64}");
        let sig = b64url(&self.sign_raw(signing_input.as_bytes()));
        format!(
            "{{\"protected\":\"{p_b64}\",\"payload\":\"{payload_b64}\",\"signature\":\"{sig}\"}}"
        )
    }
}

/// The first domain is the subject CN and every domain goes into subjectAltName, which modern
/// clients read.
pub fn build_csr(domains: &[String], cert_key: &AccountKey) -> Vec<u8> {
    let (x, y) = cert_key.coords();
    let mut point = vec![0x04];
    point.extend_from_slice(&x);
    point.extend_from_slice(&y);
    let mut spki = SPKI_PREFIX.to_vec();
    spki.extend_from_slice(&point);

    let cn = domains.first().cloned().unwrap_or_default();
    let mut attr = tlv(0x06, OID_CN);
    attr.extend(tlv(0x0c, cn.as_bytes()));
    let subject = seq(&tlv(0x31, &seq(&attr)));

    let mut san_names = Vec::new();
    for d in domains {
        san_names.extend(tlv(0x82, d.as_bytes()));
    }
    let san_value = seq(&san_names);
    let mut san_ext = tlv(0x06, OID_SAN);
    san_ext.extend(tlv(0x04, &san_value));
    let extensions = seq(&seq(&san_ext));

    let mut ext_req = tlv(0x06, OID_EXTENSION_REQUEST);
    ext_req.extend(tlv(0x31, &extensions));
    let attributes = tlv(0xa0, &seq(&ext_req));

    let mut cri = tlv(0x02, &[0x00]);
    cri.extend(subject);
    cri.extend(spki);
    cri.extend(attributes);
    let cri = seq(&cri);

    let sig = cert_key.sign_der(&cri);
    let mut sig_bits = vec![0x00];
    sig_bits.extend_from_slice(&sig);

    let mut csr = cri;
    csr.extend(seq(&tlv(0x06, OID_ECDSA_SHA256)));
    csr.extend(tlv(0x03, &sig_bits));
    seq(&csr)
}

fn pem_block(pem: &str, label: &str) -> Option<Zeroizing<Vec<u8>>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let s = pem.find(&begin)? + begin.len();
    let e = pem[s..].find(&end)? + s;
    b64_decode(&pem[s..e])
}

fn der_to_pem(der: &[u8], label: &str) -> Zeroizing<String> {
    let b64 = b64_std(der);
    let mut body = Zeroizing::new(String::new());
    for line in b64.as_bytes().chunks(64) {
        body.push_str(&String::from_utf8_lossy(line));
        body.push('\n');
    }
    Zeroizing::new(format!(
        "-----BEGIN {label}-----\n{}-----END {label}-----\n",
        body.as_str()
    ))
}

const B64STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub(crate) fn b64_std(data: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::new());
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64STD[(n >> 18) as usize & 0x3f] as char);
        out.push(B64STD[(n >> 12) as usize & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            B64STD[(n >> 6) as usize & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64STD[n as usize & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

pub(crate) fn b64_decode(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }
    let mut out = Zeroizing::new(Vec::new());
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &c in s.as_bytes() {
        if c == b'=' {
            break;
        }
        if c.is_ascii_whitespace() {
            continue;
        }
        let v = val(c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// URLs from the CA's directory.
pub struct Directory {
    pub new_nonce: String,
    pub new_account: String,
    pub new_order: String,
}

pub enum Provision<'a> {
    Dns01(&'a dyn Fn(&str, &str)),

    Http01(&'a dyn Fn(&str, &str)),
}

pub struct AcmeClient {
    key: AccountKey,
    dir: Directory,
    nonce: Option<String>,
    account_url: Option<String>,
    timeout: Duration,
    resolver: onetdns_http::HostResolver,
    /// Ends every request soon after it is set; see `onetdns_http::Req::stop_on`.
    stop: Arc<AtomicBool>,
}

impl AcmeClient {
    pub fn new(
        key: AccountKey,
        directory_url: &str,
        timeout: Duration,
        resolver: onetdns_http::HostResolver,
        stop: Arc<AtomicBool>,
    ) -> Result<Self, String> {
        let directory = onetdns_http::get(directory_url, Some(timeout))
            .resolver(resolver.clone())
            .stop_on(stop.clone())
            .call()
            .and_then(Resp::into_json)
            .map_err(|e| format!("Could not fetch the ACME directory: {e}"))?;
        let get = |k: &str| directory.get(k)?.as_str().map(String::from);
        let dir = Directory {
            new_nonce: get("newNonce").ok_or("ACME directory has no newNonce URL")?,
            new_account: get("newAccount")
                .ok_or("ACME directory has no account registration URL")?,
            new_order: get("newOrder").ok_or("ACME directory has no certificate order URL")?,
        };
        Ok(AcmeClient {
            key,
            dir,
            nonce: None,
            account_url: None,
            timeout,
            resolver,
            stop,
        })
    }

    /// Uses the nonce from the previous response when there is one, saving a round trip.
    fn fresh_nonce(&mut self) -> Result<String, String> {
        if let Some(n) = self.nonce.take() {
            return Ok(n);
        }
        let resp = onetdns_http::get(&self.dir.new_nonce, Some(self.timeout))
            .resolver(self.resolver.clone())
            .stop_on(self.stop.clone())
            .call()
            .map_err(|e| format!("Could not fetch a nonce: {e}"))?;
        replay_nonce(&resp).ok_or("Response has no Replay-Nonce header".to_string())
    }

    /// Keeps the nonce the response carries.
    fn send(&mut self, url: &str, payload: &str, jwk: bool) -> Result<Resp, String> {
        let nonce = self.fresh_nonce()?;
        let kid = if jwk {
            None
        } else {
            self.account_url.as_deref()
        };
        let body = self.key.jws(url, payload, &nonce, kid);
        let resp = onetdns_http::post(url, Some(self.timeout))
            .header("Content-Type", "application/jose+json")
            .resolver(self.resolver.clone())
            .stop_on(self.stop.clone())
            .body_bytes(body.into_bytes())
            .call()
            .map_err(|e| format!("Could not send the request to the ACME server ({url}): {e}"))?;
        self.nonce = replay_nonce(&resp);
        Ok(resp)
    }

    /// The CA's 2xx answer to a signed request, or `failed` with the reason the CA gave. A request
    /// refused for its nonce goes once more with the nonce the refusal carries, which RFC 8555 has
    /// the CA accept.
    fn post(&mut self, url: &str, payload: &str, jwk: bool, failed: &str) -> Result<Resp, String> {
        let answer = match answered(self.send(url, payload, jwk)?) {
            Err(problem) if problem.bad_nonce => answered(self.send(url, payload, jwk)?),
            answer => answer,
        };
        answer.map_err(|problem| format!("{failed} (HTTP {}): {}", problem.status, problem.detail))
    }

    /// Reads an object of the CA, which answers only signed requests, and how long the CA asks to
    /// wait before reading it again.
    fn object(&mut self, url: &str) -> Result<(Paid<Json>, Option<Duration>), String> {
        let failed = format!("Could not read the ACME server's answer ({url})");
        let resp = self.post(url, "", false, &failed)?;
        let retry_after = retry_after(&resp);
        let object = resp.into_json().map_err(|e| format!("{failed}: {e}"))?;
        Ok((object, retry_after))
    }

    /// Waits between reads as long as it has waited so far, or longer when Retry-After asks, so
    /// the reads grow with the logarithm of the time the CA takes, whatever the CA asks.
    fn poll<T>(
        &mut self,
        url: &str,
        settled: impl Fn(&Json) -> Option<Result<T, String>>,
    ) -> Result<T, String> {
        let started = Instant::now();
        loop {
            let (object, retry_after) = self.object(url)?;
            if let Some(result) = settled(&object) {
                return result;
            }
            let wait = retry_after.unwrap_or_default().max(started.elapsed());
            if crate::threads::sleep_or(wait, &[&self.stop]) {
                return Err("Stopped while waiting for the ACME server".to_string());
            }
        }
    }

    pub fn register_account(&mut self, contact_email: Option<&str>) -> Result<String, String> {
        let payload = match contact_email {
            Some(email) => format!(
                "{{\"termsOfServiceAgreed\":true,\"contact\":[{}]}}",
                json::escape(&format!("mailto:{email}"))
            ),
            None => "{\"termsOfServiceAgreed\":true}".to_string(),
        };
        let url = self.dir.new_account.clone();
        let resp = self.post(&url, &payload, true, "Could not register the ACME account")?;
        let url = resp
            .header("location")
            .ok_or("Account response has no Location header")?;
        self.account_url = Some(url.to_string());
        Ok(url.to_string())
    }

    /// Places the order, answers each domain's challenge, submits the CSR and waits for issuance.
    pub fn issue(
        &mut self,
        domains: &[String],
        cert_key: &AccountKey,
        provision: &Provision,
    ) -> Result<String, String> {
        if self.account_url.is_none() {
            return Err(
                "The ACME account is not registered yet; register the account first".to_string(),
            );
        }
        let order = self.new_order(domains)?;
        for authz_url in &order.authorizations {
            self.do_authz(authz_url, provision)?;
        }
        let csr = build_csr(domains, cert_key);
        self.finalize(&order.finalize, &csr)?;
        let cert_url = self.poll_order_cert(&order.url)?;
        self.download_cert(&cert_url)
    }

    fn new_order(&mut self, domains: &[String]) -> Result<Order, String> {
        let ids: Vec<String> = domains
            .iter()
            .map(|d| format!("{{\"type\":\"dns\",\"value\":{}}}", json::escape(d)))
            .collect();
        let payload = format!("{{\"identifiers\":[{}]}}", ids.join(","));
        let url = self.dir.new_order.clone();
        let failed = "Could not create the ACME certificate order";
        let resp = self.post(&url, &payload, false, failed)?;
        let url = resp
            .header("location")
            .ok_or("Order response has no Location header")?
            .to_string();
        let order = resp
            .into_json()
            .map_err(|e| format!("Could not read the ACME certificate order: {e}"))?;
        let finalize = order
            .get("finalize")
            .and_then(|v| v.as_str())
            .ok_or("Order response has no finalize URL")?
            .to_string();
        Ok(Order {
            url,
            finalize,
            authorizations: str_array(&order, "authorizations"),
        })
    }

    /// Sets the answer before asking for validation and clears it afterwards; otherwise the name
    /// keeps answering the challenge value.
    fn do_authz(&mut self, authz_url: &str, provision: &Provision) -> Result<(), String> {
        let (authz, _) = self.object(authz_url)?;
        if status(&authz) == Some("valid") {
            return Ok(());
        }
        let domain = authz
            .get("identifier")
            .and_then(|i| i.get("value"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let challenges = authz.get("challenges").and_then(|v| v.as_array());
        let want_type = match provision {
            Provision::Dns01(_) => "dns-01",
            Provision::Http01(_) => "http-01",
        };
        let (chall_url, token) = challenges
            .into_iter()
            .flatten()
            .find_map(|c| {
                let t = c.get("type").and_then(|v| v.as_str())?;
                if t != want_type {
                    return None;
                }
                Some((
                    c.get("url").and_then(|v| v.as_str())?.to_string(),
                    c.get("token").and_then(|v| v.as_str())?.to_string(),
                ))
            })
            .ok_or(format!(
                "No {want_type} challenge in the domain authorization"
            ))?;

        match provision {
            Provision::Dns01(f) => {
                let name = format!("_acme-challenge.{domain}");
                f(&name, &self.key.dns01_value(&token));
            }
            Provision::Http01(f) => {
                f(&token, &self.key.key_authorization(&token));
            }
        }

        let failed = format!("Could not ask the CA to validate {domain}");
        let result = self
            .post(&chall_url, "{}", false, &failed)
            .and_then(|_| self.poll_authz(authz_url));
        match provision {
            Provision::Dns01(_) => clear_dns01(&format!("_acme-challenge.{domain}")),
            Provision::Http01(_) => onetdns_control::clear_acme_http01(&token),
        }
        result
    }

    fn poll_authz(&mut self, authz_url: &str) -> Result<(), String> {
        self.poll(authz_url, |authz| match status(authz) {
            Some("pending") => None,
            Some("valid") => Some(Ok(())),
            _ => Some(Err(authz_failure(authz))),
        })
    }

    fn finalize(&mut self, finalize_url: &str, csr_der: &[u8]) -> Result<(), String> {
        let payload = format!("{{\"csr\":{}}}", json::escape(&b64url(csr_der)));
        let failed = "Could not finalize the ACME certificate order";
        self.post(finalize_url, &payload, false, failed)?;
        Ok(())
    }

    fn poll_order_cert(&mut self, order_url: &str) -> Result<String, String> {
        self.poll(order_url, |order| match status(order) {
            Some("processing") => None,
            Some("valid") => Some(
                order
                    .get("certificate")
                    .and_then(|v| v.as_str())
                    .map(String::from)
                    .ok_or_else(|| "Order has no certificate download URL".to_string()),
            ),
            _ => Some(Err(format!(
                "ACME certificate order failed: {}",
                order.to_text()
            ))),
        })
    }

    fn download_cert(&mut self, cert_url: &str) -> Result<String, String> {
        let failed = "Could not download the ACME certificate";
        let resp = self.post(cert_url, "", false, failed)?;
        let chain = resp.into_text().map_err(|e| format!("{failed}: {e}"))?;
        Ok(chain.into_parts().0)
    }
}

fn replay_nonce(resp: &Resp) -> Option<String> {
    resp.header("replay-nonce").map(String::from)
}

fn status(object: &Json) -> Option<&str> {
    object.get("status")?.as_str()
}

/// What the CA said when it refused a request.
struct Problem {
    status: u16,
    bad_nonce: bool,
    detail: String,
}

/// The response when it is a 2xx, or else the problem document RFC 8555 has the CA send.
fn answered(resp: Resp) -> Result<Resp, Problem> {
    let status = resp.status;
    if (200..300).contains(&status) {
        return Ok(resp);
    }
    let text = match resp.into_text() {
        Ok(text) => text.into_parts().0,
        Err(error) => {
            return Err(Problem {
                status,
                bad_nonce: false,
                detail: error.to_string(),
            })
        }
    };
    let problem = json::parse(&text).ok();
    let field = |key| problem.as_ref()?.get(key)?.as_str();
    Err(Problem {
        status,
        bad_nonce: field("type") == Some("urn:ietf:params:acme:error:badNonce"),
        detail: field("detail").map_or_else(|| text.clone(), String::from),
    })
}

/// A date in place of seconds counts as none.
fn retry_after(resp: &Resp) -> Option<Duration> {
    let secs = resp.header("retry-after")?.trim().parse().ok()?;
    Some(Duration::from_secs(secs))
}

struct Order {
    url: String,
    finalize: String,
    authorizations: Vec<String>,
}

pub struct IssueParams {
    pub directory_url: String,
    pub domains: Vec<String>,
    pub contact: Option<String>,
    pub challenge: String,
    /// Generated when absent.
    pub account_key_pem: Option<Zeroizing<String>>,
    /// Registers the account without requesting a certificate.
    pub account_only: bool,
}

/// The account key is reused for the next issuance.
pub struct IssueResult {
    pub account_url: String,
    pub account_key_pem: Zeroizing<String>,
    pub cert_pem: Option<String>,
    pub cert_key_pem: Option<Zeroizing<String>>,
}

/// With `account_only` it stops after registration, to obtain the account key ahead of issuance.
/// `stop` is the generation's shutdown flag: an issuance in progress when it ends is abandoned
/// rather than holding up the shutdown.
pub fn run_issue(
    p: IssueParams,
    timeout: Duration,
    resolver: onetdns_http::HostResolver,
    stop: Arc<AtomicBool>,
) -> Result<IssueResult, String> {
    let account_key = match &p.account_key_pem {
        Some(pem) => {
            AccountKey::from_pkcs8_pem(pem.as_str()).ok_or("Could not parse the account key PEM")?
        }
        None => AccountKey::generate(),
    };
    let account_key_pem = account_key.to_pkcs8_pem();

    let mut client = AcmeClient::new(account_key, &p.directory_url, timeout, resolver, stop)?;
    let account_url = client.register_account(p.contact.as_deref())?;

    if p.account_only {
        return Ok(IssueResult {
            account_url,
            account_key_pem,
            cert_pem: None,
            cert_key_pem: None,
        });
    }
    if p.domains.is_empty() {
        return Err("No domains to issue a certificate for; set acme_domains".to_string());
    }

    let cert_key = AccountKey::generate();
    let cert_key_pem = cert_key.to_pkcs8_pem();

    let http01 = |token: &str, keyauth: &str| onetdns_control::set_acme_http01(token, keyauth);
    let dns01 = |name: &str, txt: &str| set_dns01(name, txt);
    let provision = match p.challenge.as_str() {
        "dns01" => Provision::Dns01(&dns01),
        "http01" => Provision::Http01(&http01),
        other => return Err(format!("Unsupported ACME challenge type: {other}")),
    };

    let cert_pem = client.issue(&p.domains, &cert_key, &provision)?;

    Ok(IssueResult {
        account_url,
        account_key_pem,
        cert_pem: Some(cert_pem),
        cert_key_pem: Some(cert_key_pem),
    })
}

/// The CA gives the reason on the challenge that failed.
fn authz_failure(authz: &Json) -> String {
    let domain = authz
        .get("identifier")
        .and_then(|i| i.get("value"))
        .and_then(|v| v.as_str())
        .unwrap_or("the domain");
    let detail = authz
        .get("challenges")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .find_map(|c| c.get("error")?.get("detail")?.as_str());
    match detail {
        Some(detail) => format!("The CA could not validate {domain}: {detail}"),
        None => format!("The CA could not validate {domain}: {}", authz.to_text()),
    }
}

fn str_array(j: &Json, key: &str) -> Vec<String> {
    j.get(key)
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64url_no_padding() {
        assert_eq!(b64url(b"abc"), "YWJj");
        assert_eq!(b64url(b"a"), "YQ");
        assert_eq!(b64url(b"ab"), "YWI");

        assert_eq!(b64url(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn jwk_is_canonical_and_thumbprint_stable() {
        let k = AccountKey::generate();
        let jwk = k.jwk_json();

        assert!(jwk.starts_with("{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\""));
        assert!(jwk.contains("\",\"y\":\""));

        assert_eq!(k.thumbprint(), k.thumbprint());
        assert!(!k.thumbprint().contains('='));
    }

    #[test]
    fn key_authorization_and_dns01() {
        let k = AccountKey::generate();
        let ka = k.key_authorization("tok123");
        assert!(ka.starts_with("tok123."));
        assert_eq!(ka, format!("tok123.{}", k.thumbprint()));

        let d = k.dns01_value("tok123");
        assert_eq!(d.len(), 43);
    }

    #[test]
    fn dns01_challenge_can_be_removed() {
        set_dns01("_Acme-Challenge.Example.", "proof");
        assert_eq!(
            dns01_txt("_acme-challenge.example"),
            Some("proof".to_string())
        );
        clear_dns01("_ACME-CHALLENGE.EXAMPLE.");
        assert_eq!(dns01_txt("_acme-challenge.example"), None);
    }

    #[test]
    fn a_failed_authorization_reports_the_ca_reason() {
        let body = r#"{"identifier":{"type":"dns","value":"dns.example"},"status":"invalid","challenges":[{"type":"dns-01","url":"https://ca.example/chall/1","status":"invalid","error":{"type":"urn:ietf:params:acme:error:unauthorized","detail":"No TXT record found at _acme-challenge.dns.example","status":403},"token":"t"}]}"#;
        let authz = json::parse(body).unwrap();
        assert_eq!(
            authz_failure(&authz),
            "The CA could not validate dns.example: No TXT record found at _acme-challenge.dns.example"
        );
    }

    #[test]
    fn account_key_pem_roundtrip() {
        let k = AccountKey::generate();
        let pem = k.to_pkcs8_pem();
        assert!(pem.contains("BEGIN PRIVATE KEY"));
        let k2 = AccountKey::from_pkcs8_pem(&pem).unwrap();

        assert_eq!(k.thumbprint(), k2.thumbprint());
    }

    #[test]
    fn jws_structure_and_signature_verifies() {
        let k = AccountKey::generate();
        let jws = k.jws("https://acme.test/x", "{\"a\":1}", "nonce123", None);
        let j = json::parse(&jws).unwrap();
        let protected = j.get("protected").and_then(|v| v.as_str()).unwrap();
        let payload = j.get("payload").and_then(|v| v.as_str()).unwrap();
        let sig = j.get("signature").and_then(|v| v.as_str()).unwrap();

        use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
        let vk: VerifyingKey = *k.signing.verifying_key();
        let signing_input = format!("{protected}.{payload}");
        let sig_bytes = b64_decode(&sig.replace('-', "+").replace('_', "/")).unwrap();
        let signature = Signature::from_slice(sig_bytes.as_slice()).unwrap();
        assert!(vk.verify(signing_input.as_bytes(), &signature).is_ok());

        let mut hdr_bytes = b64_decode(protected).unwrap();
        let hdr = String::from_utf8(std::mem::take(&mut *hdr_bytes)).unwrap();
        assert!(hdr.contains("\"alg\":\"ES256\"") && hdr.contains("\"jwk\""));
    }

    #[test]
    fn csr_has_spki_and_san() {
        let k = AccountKey::generate();
        let domains = vec!["a.test".to_string(), "b.test".to_string()];
        let csr = build_csr(&domains, &k);
        assert_eq!(csr[0], 0x30);

        assert!(csr.windows(6).any(|w| w == b"a.test"));
        assert!(csr.windows(6).any(|w| w == b"b.test"));
    }

    type Seen = Arc<Mutex<Vec<(String, String)>>>;

    fn reply(status: &str, headers: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\nReplay-Nonce: \
             next\r\n{headers}\r\n{body}",
            body.len()
        )
    }

    fn signed_nonce(body: &[u8]) -> Option<String> {
        let jws = json::parse(std::str::from_utf8(body).ok()?).ok()?;
        let protected = b64_decode(jws.get("protected")?.as_str()?)?;
        let header = json::parse(std::str::from_utf8(&protected).ok()?).ok()?;
        Some(header.get("nonce")?.as_str()?.to_string())
    }

    fn fake_ca(
        requests: usize,
        answer: impl Fn(usize) -> String + Send + 'static,
    ) -> (AcmeClient, String, Seen) {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let directory = format!(
            "{{\"newNonce\":\"{base}/nonce\",\"newAccount\":\"{base}/account\",\"newOrder\":\"{base}/order\"}}"
        );
        let seen = Seen::default();
        let log = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(requests) {
                let mut reader = BufReader::new(stream.unwrap());
                let mut head = String::new();
                reader.read_line(&mut head).unwrap();
                let path = head.split(' ').nth(1).unwrap().to_string();
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    match line.split_once(':') {
                        Some((name, value)) if name.eq_ignore_ascii_case("content-length") => {
                            length = value.trim().parse().unwrap();
                        }
                        Some(_) => {}
                        None => break,
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let response = match path.as_str() {
                    "/directory" => reply("200 OK", "", &directory),
                    "/nonce" => reply("200 OK", "", ""),
                    _ => {
                        let mut log = log.lock().unwrap();
                        log.push((path, signed_nonce(&body).unwrap()));
                        answer(log.len())
                    }
                };
                reader.get_mut().write_all(response.as_bytes()).unwrap();
            }
        });
        let resolver: onetdns_http::HostResolver = Arc::new(|_, _| Ok(Vec::new()));
        let url = format!("{base}/directory");
        let key = AccountKey::generate();
        let timeout = Duration::from_secs(5);
        let client = AcmeClient::new(key, &url, timeout, resolver, Arc::default()).unwrap();
        (client, base, seen)
    }

    const BAD_NONCE: &str =
        "{\"type\":\"urn:ietf:params:acme:error:badNonce\",\"detail\":\"stale\"}";

    #[test]
    fn a_refused_nonce_is_replaced_by_the_one_the_refusal_carries() {
        let (mut client, _, seen) = fake_ca(4, |count| match count {
            1 => reply("400 Bad Request", "", BAD_NONCE).replace("next", "carried"),
            _ => reply(
                "201 Created",
                "Location: http://acme.test/account/1\r\n",
                "{}",
            ),
        });
        let account = client.register_account(None).unwrap();
        assert_eq!(account, "http://acme.test/account/1");
        let nonces: Vec<String> = seen.lock().unwrap().iter().map(|s| s.1.clone()).collect();
        assert_eq!(nonces, ["next", "carried"]);
    }

    #[test]
    fn a_nonce_refused_twice_fails_with_the_ca_reason() {
        let (mut client, _, seen) = fake_ca(4, |_| reply("400 Bad Request", "", BAD_NONCE));
        let error = client.register_account(None).unwrap_err();
        assert!(
            error.contains("HTTP 400") && error.ends_with("stale"),
            "{error}"
        );
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    #[test]
    fn a_refused_read_fails_at_once_with_the_ca_reason() {
        let unauthorized =
            "{\"type\":\"urn:ietf:params:acme:error:unauthorized\",\"detail\":\"not yours\"}";
        let (mut client, base, seen) =
            fake_ca(3, move |_| reply("403 Forbidden", "", unauthorized));
        let error = client.poll_authz(&format!("{base}/authz")).unwrap_err();
        assert!(
            error.contains("HTTP 403") && error.ends_with("not yours"),
            "{error}"
        );
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[test]
    fn polling_waits_as_long_as_the_ca_asks() {
        let (mut client, base, seen) = fake_ca(4, |count| match count {
            1 => reply("200 OK", "Retry-After: 1\r\n", "{\"status\":\"pending\"}"),
            _ => reply("200 OK", "", "{\"status\":\"valid\"}"),
        });
        let started = std::time::Instant::now();
        client.poll_authz(&format!("{base}/authz")).unwrap();
        assert!(started.elapsed() >= Duration::from_secs(1));
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    #[test]
    fn an_authorization_without_a_status_is_a_failure() {
        let (mut client, base, _) = fake_ca(3, |_| reply("200 OK", "", "{}"));
        let error = client.poll_authz(&format!("{base}/authz")).unwrap_err();
        assert!(error.starts_with("The CA could not validate"), "{error}");
    }

    #[test]
    fn a_valid_authorization_is_not_validated_again() {
        let valid = "{\"status\":\"valid\",\"identifier\":{\"type\":\"dns\",\"value\":\"a.test\"}}";
        let (mut client, base, seen) = fake_ca(3, move |_| reply("200 OK", "", valid));
        let provision = Provision::Dns01(&|_, _| panic!("검증이 끝난 이름에 답을 걸었습니다"));
        client
            .do_authz(&format!("{base}/authz"), &provision)
            .unwrap();
        assert_eq!(seen.lock().unwrap().len(), 1);
    }
}
