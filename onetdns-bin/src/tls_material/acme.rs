use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use onetdns_core::json::{self, Json};
use onetdns_core::signal::Signal;
use onetdns_core::{to_base64url, MutexExt};
use onetdns_http::{json_of, Resp};
use onetdns_tls::x509::{certificate_request, generate_p256};
use onetdns_tls::{p256_from_pem, p256_to_pem};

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

pub fn dns01_txt(name: &str) -> Option<String> {
    dns01_store()
        .lock_recover()
        .get(&name.trim_end_matches('.').to_ascii_lowercase())
        .cloned()
}

/// Run once the challenge ends, or the name keeps answering the value.
pub(crate) fn clear_dns01(name: &str) {
    dns01_store()
        .lock_recover()
        .remove(&name.trim_end_matches('.').to_ascii_lowercase());
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

pub struct AccountKey {
    signing: SigningKey,
}

impl AccountKey {
    pub fn generate() -> AccountKey {
        AccountKey {
            signing: SigningKey::from(generate_p256()),
        }
    }

    pub fn from_pem(pem: &str) -> Option<AccountKey> {
        let signing = SigningKey::from(p256_from_pem(pem.as_bytes())?);
        Some(AccountKey { signing })
    }

    pub fn to_pem(&self) -> Zeroizing<String> {
        p256_to_pem(&p256::SecretKey::from(self.signing.clone()))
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

    /// The thumbprint hashes this exact string: lexicographic order, no whitespace.
    pub fn jwk_json(&self) -> String {
        let (x, y) = self.coords();
        format!(
            "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
            to_base64url(&x),
            to_base64url(&y)
        )
    }

    pub fn thumbprint(&self) -> String {
        to_base64url(&sha256(self.jwk_json().as_bytes()))
    }

    pub fn key_authorization(&self, token: &str) -> String {
        format!("{token}.{}", self.thumbprint())
    }

    pub fn dns01_value(&self, token: &str) -> String {
        to_base64url(&sha256(self.key_authorization(token).as_bytes()))
    }

    /// r||s, as JWS ES256 expects.
    fn sign_raw(&self, msg: &[u8]) -> Vec<u8> {
        let sig: Signature = self.signing.sign(msg);
        sig.to_bytes().to_vec()
    }

    /// The JWK goes in until the account exists, its URL after.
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
        let p_b64 = to_base64url(protected.as_bytes());
        let payload_b64 = if payload.is_empty() {
            String::new()
        } else {
            to_base64url(payload.as_bytes())
        };
        let signing_input = format!("{p_b64}.{payload_b64}");
        let sig = to_base64url(&self.sign_raw(signing_input.as_bytes()));
        format!(
            "{{\"protected\":\"{p_b64}\",\"payload\":\"{payload_b64}\",\"signature\":\"{sig}\"}}"
        )
    }
}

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
    resolver: onetdns_http::HostResolver,
    stop: Arc<Signal>,
}

impl AcmeClient {
    pub fn new(
        key: AccountKey,
        directory_url: &str,
        resolver: onetdns_http::HostResolver,
        stop: Arc<Signal>,
    ) -> Result<Self, String> {
        let failed = |e| format!("Could not fetch the ACME directory: {e}");
        let directory = onetdns_http::get(directory_url, None)
            .resolver(resolver.clone())
            .stop_on(stop.clone())
            .call()
            .and_then(Resp::into_bytes)
            .map_err(failed)?;
        let directory = json_of(&directory).map_err(failed)?;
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
            resolver,
            stop,
        })
    }

    fn fresh_nonce(&mut self) -> Result<String, String> {
        if let Some(n) = self.nonce.take() {
            return Ok(n);
        }
        let resp = onetdns_http::get(&self.dir.new_nonce, None)
            .resolver(self.resolver.clone())
            .stop_on(self.stop.clone())
            .call()
            .map_err(|e| format!("Could not fetch a nonce: {e}"))?;
        replay_nonce(&resp).ok_or("Response has no Replay-Nonce header".to_string())
    }

    fn send(&mut self, url: &str, payload: &str, jwk: bool) -> Result<Resp, String> {
        let nonce = self.fresh_nonce()?;
        let kid = if jwk {
            None
        } else {
            self.account_url.as_deref()
        };
        let body = self.key.jws(url, payload, &nonce, kid);
        let resp = onetdns_http::post(url, None)
            .header("Content-Type", "application/jose+json")
            .resolver(self.resolver.clone())
            .stop_on(self.stop.clone())
            .body_bytes(body.into_bytes())
            .call()
            .map_err(|e| format!("Could not send the request to the ACME server ({url}): {e}"))?;
        self.nonce = replay_nonce(&resp);
        Ok(resp)
    }

    /// RFC 8555: one refused for its nonce may go again with the new one.
    fn post(&mut self, url: &str, payload: &str, jwk: bool, failed: &str) -> Result<Resp, String> {
        let answer = match answered(self.send(url, payload, jwk)?) {
            Err(problem) if problem.bad_nonce => answered(self.send(url, payload, jwk)?),
            answer => answer,
        };
        answer.map_err(|problem| format!("{failed} (HTTP {}): {}", problem.status, problem.detail))
    }

    fn object<T>(
        &mut self,
        url: &str,
        read: impl FnOnce(&Json) -> T,
    ) -> Result<(T, Option<Duration>), String> {
        let failed = format!("Could not read the ACME server's answer ({url})");
        let resp = self.post(url, "", false, &failed)?;
        let retry_after = retry_after(&resp);
        let failed = |e| format!("{failed}: {e}");
        let object = resp.into_bytes().map_err(failed)?;
        let read = read(&*json_of(&object).map_err(failed)?);
        Ok((read, retry_after))
    }

    /// As long as it has waited so far, so the reads grow with the time's logarithm.
    fn poll<T>(
        &mut self,
        url: &str,
        settled: impl Fn(&Json) -> Option<Result<T, String>>,
    ) -> Result<T, String> {
        let started = Instant::now();
        loop {
            let (result, retry_after) = self.object(url, &settled)?;
            if let Some(result) = result {
                return result;
            }
            let wait = retry_after.unwrap_or_default().max(started.elapsed());
            if self.stop.sleep(wait) {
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
        let csr = certificate_request(domains, &cert_key.signing);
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
        let failed = |e| format!("Could not read the ACME certificate order: {e}");
        let order = resp.into_bytes().map_err(failed)?;
        let order = json_of(&order).map_err(failed)?;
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

    /// Cleared afterwards, or the name keeps answering the challenge value.
    fn do_authz(&mut self, authz_url: &str, provision: &Provision) -> Result<(), String> {
        let want_type = match provision {
            Provision::Dns01(_) => "dns-01",
            Provision::Http01(_) => "http-01",
        };
        let (challenge, _) = self.object(authz_url, |authz| {
            (status(authz) != Some("valid")).then(|| Challenge::of(authz, want_type))
        })?;
        let Some(challenge) = challenge else {
            return Ok(());
        };
        let Challenge { domain, url, token } = challenge.ok_or(format!(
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
            .post(&url, "{}", false, &failed)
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
        let payload = format!("{{\"csr\":{}}}", json::escape(&to_base64url(csr_der)));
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
            _ => Some(Err(format!("ACME certificate order failed: {order}"))),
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

struct Challenge {
    domain: String,
    url: String,
    token: String,
}

impl Challenge {
    fn of(authz: &Json, kind: &str) -> Option<Self> {
        let domain = authz
            .get("identifier")
            .and_then(|i| i.get("value"))
            .and_then(|v| v.as_str());
        authz.get("challenges")?.as_array()?.iter().find_map(|c| {
            let text = |key| c.get(key).and_then(Json::as_str);
            (text("type")? == kind).then_some(())?;
            Some(Self {
                domain: domain.unwrap_or_default().to_string(),
                url: text("url")?.to_string(),
                token: text("token")?.to_string(),
            })
        })
    }
}

fn status<'a>(object: &'a Json<'_>) -> Option<&'a str> {
    object.get("status")?.as_str()
}

struct Problem {
    status: u16,
    bad_nonce: bool,
    detail: String,
}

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
    pub account_key_pem: Option<Zeroizing<String>>,
    pub account_only: bool,
}

pub struct IssueResult {
    pub account_url: String,
    pub account_key_pem: Zeroizing<String>,
    pub cert_pem: Option<String>,
    pub cert_key_pem: Option<Zeroizing<String>>,
}

pub fn run_issue(
    p: IssueParams,
    resolver: onetdns_http::HostResolver,
    stop: Arc<Signal>,
) -> Result<IssueResult, String> {
    let account_key = match &p.account_key_pem {
        Some(pem) => {
            AccountKey::from_pem(pem.as_str()).ok_or("Could not parse the account key PEM")?
        }
        None => AccountKey::generate(),
    };
    let account_key_pem = account_key.to_pem();

    let mut client = AcmeClient::new(account_key, &p.directory_url, resolver, stop)?;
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
    let cert_key_pem = cert_key.to_pem();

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
        None => format!("The CA could not validate {domain}: {authz}"),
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
#[path = "../../tests/unit/tls_material/acme.rs"]
mod tests;
