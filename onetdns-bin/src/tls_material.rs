pub(crate) mod acme;
pub(crate) mod revoke;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use onetdns_config::{Config, KeyExchange};
use onetdns_core::fs::{read_regular, read_regular_text};
use onetdns_core::pem;
use onetdns_core::signal::Signal;
use onetdns_core::MutexExt;
use onetdns_tls::{Identity, SelfSigned, ServerConfig, TrustStore, X509};
use zeroize::Zeroizing;

use crate::atomic_file::{atomic_write_private, commit_cert_key, rollback_cert_key};
use crate::config::apply_config_edit;
use crate::config::edit::{
    remove_config_key, rewrite_config_kv, rewrite_config_string_array, toml_quote,
};
use crate::error::{BoxResult, Context};
use crate::generation::ConfigTextSlot;
use crate::transport::TlsSlots;

/// One for all transports: a client that pinned one could not connect over another.
#[derive(Clone)]
pub(crate) struct TlsMaterial {
    pub(crate) identity: Arc<Identity>,
    pub(crate) client_ca: Option<Arc<TrustStore>>,
}

impl TlsMaterial {
    pub(crate) fn load(cfg: &Config, self_signed_file: Option<&Path>) -> Result<Self, String> {
        Ok(Self {
            identity: Arc::new(served_identity(cfg, self_signed_file)?),
            client_ca: client_ca(cfg)?,
        })
    }

    /// Reads the key only when the certificate changed.
    pub(crate) fn refreshed(
        &self,
        cfg: &Config,
        cert: &Path,
        key: &Path,
    ) -> Result<(Self, Vec<&'static str>), String> {
        let (mut fresh, mut changed) = (self.clone(), Vec::new());
        if read_chain(cert)? != self.identity.chain() {
            fresh.identity = Arc::new(load_identity(cert, key)?);
            changed.push("tls_cert");
        }
        let client_ca = client_ca(cfg)?;
        let contents = |store: &Option<Arc<TrustStore>>| store.as_ref().map(|ca| ca.cache_key());
        if contents(&client_ca) != contents(&self.client_ca) {
            fresh.client_ca = client_ca;
            changed.push("tls_client_ca");
        }
        Ok((fresh, changed))
    }
}

pub(crate) fn served_identity(
    cfg: &Config,
    self_signed_file: Option<&Path>,
) -> Result<Identity, String> {
    match TlsSource::of(cfg) {
        Some(TlsSource::SelfSigned(host)) => {
            onetdns_core::warn!(event = "tls.self_signed_in_use", host = %host, "Serving TLS with a self-signed certificate; clients connect only if they trust it or skip certificate verification");
            Ok(self_signed_identity(host, self_signed_file))
        }
        Some(TlsSource::Files(cert, key)) => load_identity(cert, key),
        None => Err("There is no TLS certificate for the encrypted DNS listening addresses; set tls_cert and tls_key, or tls_self_signed_host".to_string()),
    }
}

pub(crate) fn load_identity(cert: &Path, key: &Path) -> Result<Identity, String> {
    let (chain, secret) = (read_pem(cert)?, Zeroizing::new(read_pem(key)?));
    Identity::from_pem(&chain, &secret)
        .map_err(|error| format!("{error}: {} / {}", cert.display(), key.display()))
}

fn read_chain(cert: &Path) -> Result<Vec<Vec<u8>>, String> {
    let chain: Option<_> = pem::certificates(&read_pem(cert)?).collect();
    chain.ok_or_else(|| format!("The certificate file is corrupted: {}", cert.display()))
}

fn read_pem(path: &Path) -> Result<Vec<u8>, String> {
    read_regular(path).map_err(|error| format!("Could not read {}: {error}", path.display()))
}

pub(crate) enum TlsSource<'a> {
    SelfSigned(&'a str),
    Files(&'a Path, &'a Path),
}

impl<'a> TlsSource<'a> {
    pub(crate) fn of(cfg: &'a Config) -> Option<Self> {
        if let Some(host) = &cfg.tls_self_signed_host {
            return Some(Self::SelfSigned(host));
        }
        match (&cfg.tls_cert, &cfg.tls_key) {
            (Some(cert), Some(key)) => Some(Self::Files(cert, key)),
            _ => None,
        }
    }

    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::SelfSigned(_) => "self_signed",
            Self::Files(..) => "files",
        }
    }
}

/// Stamps and Apple profiles pin this certificate, so it must outlive a restart.
pub(crate) fn self_signed_file(config_path: Option<&Path>) -> Option<PathBuf> {
    Some(config_path?.parent()?.join("tls-self-signed.pem"))
}

/// A kept certificate with less left is replaced.
const SELF_SIGNED_RENEW_SECS: i64 = 30 * 86400;

fn self_signed_identity(host: &str, file: Option<&Path>) -> Identity {
    // Listener setup and a hot apply can both get here.
    static CREATE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = CREATE.lock_recover();
    if let Some(identity) = file.and_then(|file| kept_self_signed(file, host)) {
        return identity;
    }
    let made = SelfSigned::server(host);
    if let Some(file) = file {
        keep_self_signed(file, host, &made);
    }
    made.into_identity()
}

fn keep_self_signed(file: &Path, host: &str, made: &SelfSigned) {
    let text = [made.certificate_pem().as_str(), &made.key_pem()].concat();
    match atomic_write_private(file, Zeroizing::new(text).as_bytes()) {
        Ok(()) => {
            onetdns_core::info!(event = "tls.self_signed_created", host = %host, path = %file.display(), "Created a self-signed certificate and saved it for later starts")
        }
        Err(error) => {
            onetdns_core::warn!(event = "tls.self_signed_save_failed", path = %file.display(), %error, "Could not save the self-signed certificate; a new one will be made at the next start, and clients that pinned this one will stop connecting")
        }
    }
}

fn kept_self_signed(file: &Path, host: &str) -> Option<Identity> {
    if !file.exists() {
        return None;
    }
    let identity = match load_identity(file, file) {
        Ok(identity) => identity,
        Err(error) => {
            onetdns_core::warn!(event = "tls.self_signed_unreadable", path = %file.display(), %error, "Could not use the saved self-signed certificate; making a new one");
            return None;
        }
    };
    let leaf = X509::parse(&identity.chain()[0]).ok()?;
    let usable = leaf.matches_hostname(host)
        && leaf.not_after - onetdns_core::unix_now() as i64 > SELF_SIGNED_RENEW_SECS;
    usable.then_some(identity)
}

pub(crate) fn self_signed_is_kept(file: Option<&Path>, leaf: &[u8]) -> bool {
    let kept = file.and_then(|file| read_chain(file).ok());
    kept.is_some_and(|chain| chain.first().is_some_and(|kept| kept == leaf))
}

pub(crate) fn native_tls_config(
    cfg: &Config,
    alpn: &[&[u8]],
    material: &TlsMaterial,
    ticket_key: Option<Zeroizing<[u8; 32]>>,
) -> Arc<ServerConfig> {
    let config = ServerConfig::new(material.identity.clone())
        .with_alpn(alpn.iter().map(|protocol| protocol.to_vec()).collect())
        .with_key_exchange(key_exchange_policy(cfg.tls_key_exchange));
    Arc::new(match &material.client_ca {
        Some(store) => config.with_client_ca(store.clone()),
        None => {
            let mut resumption = onetdns_tls::ServerResumption::secure_default();
            if let Some(key) = ticket_key {
                resumption.ticketer = Arc::new(onetdns_tls::Ticketer::from_key(*key));
            }
            config.with_resumption(resumption)
        }
    })
}

/// Without `tls_client_ca`: browsers present no client certificate.
pub(crate) fn control_tls_config(cfg: &Config, material: &TlsMaterial) -> Arc<ServerConfig> {
    Arc::new(
        ServerConfig::new(material.identity.clone())
            .with_alpn(vec![b"http/1.1".to_vec()])
            .with_resumption(onetdns_tls::ServerResumption::secure_default())
            .with_key_exchange(key_exchange_policy(cfg.control_tls_key_exchange)),
    )
}

pub(crate) fn install_upstream_tls_policy(cfg: &Config, resolver: onetdns_http::HostResolver) {
    revoke::install_revocation_policy(cfg, resolver);
    onetdns_forward::set_key_exchange_policy(key_exchange_policy(cfg.upstream_tls_key_exchange));
}

fn key_exchange_policy(setting: KeyExchange) -> onetdns_tls::KeyExchangePolicy {
    match setting {
        KeyExchange::PreferHybrid => onetdns_tls::KeyExchangePolicy::PreferHybrid,
        KeyExchange::RequireHybrid => onetdns_tls::KeyExchangePolicy::RequireHybrid,
    }
}

pub(crate) fn client_ca(cfg: &Config) -> Result<Option<Arc<TrustStore>>, String> {
    let Some(path) = &cfg.tls_client_ca else {
        return Ok(None);
    };
    let pem = read_regular(path).map_err(|error| {
        format!(
            "Could not read the mTLS CA file ({}): {error}",
            path.display()
        )
    })?;
    let store = TrustStore::try_from_pem(&pem).map_err(|error| {
        format!("The mTLS CA file contains a corrupted or unsupported certificate: {error}")
    })?;
    Ok(Some(Arc::new(store)))
}

pub(crate) fn cachedb_redis_roots(ca: Option<&std::path::Path>) -> Result<Arc<TrustStore>, String> {
    let Some(path) = ca else {
        return Ok(TrustStore::system().clone());
    };
    let pem = read_regular(path).map_err(|error| {
        format!(
            "Could not read the shared cache TLS CA file ({}): {error}",
            path.display()
        )
    })?;
    let roots = TrustStore::try_from_pem(&pem).map_err(|error| {
        format!(
            "The shared cache TLS CA file contains a corrupted or unsupported certificate: {error}"
        )
    })?;
    Ok(Arc::new(roots))
}

pub(crate) fn gen_cert(host: String, cert_out: PathBuf, key_out: PathBuf) -> BoxResult<()> {
    let made = SelfSigned::server(&host);
    let (cert_pem, key_pem) = (made.certificate_pem(), made.key_pem());
    commit_cert_key(&cert_out, cert_pem.as_bytes(), &key_out, key_pem.as_bytes()).with_context(
        || {
            format!(
                "Could not save the certificate or private key file: {} / {}",
                cert_out.display(),
                key_out.display()
            )
        },
    )?;
    println!(
        "Created a self-signed certificate: {} / {} (host={host})",
        cert_out.display(),
        key_out.display()
    );
    Ok(())
}

pub(crate) struct TlsMaterialInfo {
    pub(crate) parsed: Vec<X509>,
    pub(crate) all_times_valid: bool,
    pub(crate) chain_links_valid: bool,
    pub(crate) chain_constraints_valid: bool,
    pub(crate) self_signed: bool,
}

pub(crate) fn inspect_chain(certs: &[Vec<u8>]) -> Result<TlsMaterialInfo, String> {
    let parsed: Vec<X509> = certs
        .iter()
        .map(|der| X509::parse(der).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    let leaf = parsed
        .first()
        .ok_or("The certificate chain is empty".to_string())?;
    let self_signed = leaf.issuer_raw == leaf.subject_raw;
    let now = onetdns_core::unix_now() as i64;
    let all_times_valid = parsed.iter().all(|cert| cert.valid_at(now));

    let chain_links_valid = if parsed.len() == 1 {
        self_signed && leaf.verify_signed_by(leaf).is_ok()
    } else {
        parsed.windows(2).all(|pair| {
            pair[0].issuer_raw == pair[1].subject_raw && pair[0].verify_signed_by(&pair[1]).is_ok()
        })
    };
    let leaf_usage_valid = leaf.allows_tls_leaf_usage() && leaf.allows_server_auth();
    let issuer_constraints_valid = parsed.iter().enumerate().skip(1).all(|(index, cert)| {
        let below_ca_count = index.saturating_sub(1) as u32;
        cert.is_ca
            && cert.allows_cert_sign()
            && cert.path_len.is_none_or(|limit| below_ca_count <= limit)
    });
    let chain_constraints_valid = leaf_usage_valid && issuer_constraints_valid;
    Ok(TlsMaterialInfo {
        parsed,
        all_times_valid,
        chain_links_valid,
        chain_constraints_valid,
        self_signed,
    })
}

/// Material that cannot be served would fail every new connection.
fn require_servable(identity: &Identity) -> Result<(), String> {
    let info = inspect_chain(identity.chain())?;
    if !info.all_times_valid {
        return Err(
            "The certificate chain contains a certificate that is not yet valid or has expired"
                .to_string(),
        );
    }
    if !info.chain_links_valid {
        return Err("The certificate chain is incomplete or its signatures and issuers do not link correctly".to_string());
    }
    if !info.chain_constraints_valid {
        return Err(
            "A certificate's basicConstraints, keyUsage, EKU, or pathLen does not fit a server chain"
                .to_string(),
        );
    }
    Ok(())
}

pub(crate) fn tls_configure(
    body: &str,
    cfg_cert: &Option<std::path::PathBuf>,
    cfg_key: &Option<std::path::PathBuf>,
    path: &Option<std::path::PathBuf>,
    prev: &ConfigTextSlot,
    reload: &Signal,
) -> Result<String, String> {
    use std::path::PathBuf;
    let j = onetdns_core::json::parse(body)
        .map_err(|e| format!("Could not parse the JSON request body: {e}"))?;
    if !matches!(j, onetdns_core::json::Json::Obj(_)) {
        return Err("The TLS settings request must be a JSON object".into());
    }
    let getstr = |k: &str| {
        j.get(k)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let inline_cert = getstr("certificate_chain");
    let inline_key = getstr("private_key");
    let requested_cert_path = getstr("cert_path");
    let requested_key_path = getstr("key_path");
    if inline_cert.is_some() != inline_key.is_some()
        || requested_cert_path.is_some() != requested_key_path.is_some()
    {
        return Err(
            "The certificate and private key, or the certificate path and private key path, must be given together".into(),
        );
    }

    let (cert_path, key_path, chain_len, material_backup) = if let (Some(cpem), Some(kpem)) =
        (inline_cert, inline_key)
    {
        let identity = Identity::from_pem(cpem.as_bytes(), kpem.as_bytes())
            .map_err(|e| format!("PEM certificate and private key validation failed: {e}"))?;
        let chain_len = identity.chain().len();
        require_servable(&identity)?;
        let beside = |name: &str| {
            path.as_deref()
                .and_then(Path::parent)
                .map(|dir| dir.join(name))
        };
        let cert_p = requested_cert_path
            .map(PathBuf::from)
            .or_else(|| cfg_cert.clone())
            .or_else(|| beside("tls-cert.pem"));
        let key_p = requested_key_path
            .map(PathBuf::from)
            .or_else(|| cfg_key.clone())
            .or_else(|| beside("tls-key.pem"));
        let (Some(cert_p), Some(key_p)) = (cert_p, key_p) else {
            return Err("There is no configuration file to save the certificate next to".into());
        };
        let backup = commit_cert_key(&cert_p, cpem.as_bytes(), &key_p, kpem.as_bytes())
            .map_err(|e| format!("Could not save the certificate and private key: {e}"))?;
        (cert_p, key_p, chain_len, Some(backup))
    } else {
        let cert_p = requested_cert_path
            .map(PathBuf::from)
            .ok_or("Enter a cert_path file path or a certificate_chain value")?;
        let key_p = requested_key_path
            .map(PathBuf::from)
            .ok_or("Enter a key_path file path or a private_key value")?;
        let identity = load_identity(&cert_p, &key_p)?;
        let chain_len = identity.chain().len();
        require_servable(&identity)?;
        (cert_p, key_p, chain_len, None)
    };

    let cert_s = cert_path.display().to_string();
    let key_s = key_path.display().to_string();
    let config_result = apply_config_edit(path, prev, reload, |text| {
        serve_tls_files(text, &cert_path, &key_path)
    });
    if let Err(config_err) = config_result {
        if let Some(backup) = &material_backup {
            if let Err(rollback_err) = rollback_cert_key(&cert_path, &key_path, backup) {
                return Err(format!(
                    "Saving the configuration failed, and the certificate and private key could not be restored either: configuration error={config_err}; restore error={rollback_err}"
                ));
            }
        }
        return Err(config_err);
    }
    onetdns_core::info!(event = "tls.cert_installed", cert = %cert_s, key = %key_s, "Verified and saved the TLS certificate; the listeners reload with it");
    Ok(format!(
        "{{\"configured\":true,\"chain_len\":{chain_len},\"reloading\":true,\"cert\":{},\"key\":{}}}",
        onetdns_core::json::escape(&cert_s),
        onetdns_core::json::escape(&key_s)
    ))
}

/// `tls_self_signed_host` takes precedence, so it goes.
fn serve_tls_files(text: &str, cert: &Path, key: &Path) -> Result<String, String> {
    let out = rewrite_config_kv(text, "tls_cert", &toml_quote(&cert.display().to_string()))?;
    let out = rewrite_config_kv(&out, "tls_key", &toml_quote(&key.display().to_string()))?;
    remove_config_key(&out, "tls_self_signed_host")
}

/// Let's Encrypt.
pub(crate) const DEFAULT_ACME_DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";

pub(crate) struct AcmeRequest {
    directory: String,
    domains: Vec<String>,
    contact: Option<String>,
    challenge: String,
    account_only: bool,
}

impl AcmeRequest {
    pub(crate) fn parse(body: &str, cfg: &Config) -> Result<Self, String> {
        let j = onetdns_core::json::parse(body)
            .map_err(|e| format!("Could not parse the JSON request body: {e}"))?;
        let bstr = |k: &str| j.get(k).and_then(|v| v.as_str()).map(String::from);
        let request = Self {
            directory: bstr("directory")
                .or_else(|| cfg.acme_directory_url.clone())
                .unwrap_or_else(|| DEFAULT_ACME_DIRECTORY.to_string()),
            domains: j
                .get("domains")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_else(|| cfg.acme_domains.clone()),
            contact: bstr("contact").or_else(|| cfg.acme_contact_email.clone()),
            challenge: bstr("challenge").unwrap_or_else(|| cfg.acme_challenge.clone()),
            account_only: j
                .get("account_only")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        };
        onetdns_config::validate_acme_request(
            Some(&request.directory),
            &request.domains,
            request.contact.as_deref(),
            &request.challenge,
        )?;
        Ok(request)
    }

    fn renewal(cfg: &Config) -> Option<Self> {
        if cfg.acme_domains.is_empty() {
            return None;
        }
        Some(Self {
            directory: cfg.acme_directory_url.clone()?,
            domains: cfg.acme_domains.clone(),
            contact: cfg.acme_contact_email.clone(),
            challenge: cfg.acme_challenge.clone(),
            account_only: false,
        })
    }

    pub(crate) fn recorded_in(&self, cfg: &Config) -> bool {
        cfg.acme_directory_url.as_deref() == Some(self.directory.as_str())
            && (self.domains.is_empty() || cfg.acme_domains == self.domains)
            && cfg.acme_challenge == self.challenge
            && (self.contact.is_none() || cfg.acme_contact_email == self.contact)
    }

    /// Before issuing: DNS-01 is answered only while `acme_directory_url` is set.
    pub(crate) fn record(&self, text: &str) -> Result<String, String> {
        let mut out = rewrite_config_kv(text, "acme_directory_url", &toml_quote(&self.directory))?;
        out = rewrite_config_kv(&out, "acme_challenge", &toml_quote(&self.challenge))?;
        if !self.domains.is_empty() {
            out = rewrite_config_string_array(&out, "acme_domains", &self.domains)?;
        }
        if let Some(contact) = &self.contact {
            out = rewrite_config_kv(&out, "acme_contact_email", &toml_quote(contact))?;
        }
        Ok(out)
    }
}

pub(crate) struct AcmeFiles {
    account_key: Option<PathBuf>,
    pub(crate) cert: PathBuf,
    pub(crate) key: PathBuf,
}

impl AcmeFiles {
    pub(crate) fn of(cfg: &Config, config_path: Option<&Path>) -> Option<Self> {
        let beside = |name: &str| config_path.and_then(Path::parent).map(|dir| dir.join(name));
        let (cert, key) = match (
            &cfg.acme_cert_file,
            &cfg.acme_key_file,
            &cfg.tls_cert,
            &cfg.tls_key,
        ) {
            (Some(cert), Some(key), _, _) => (PathBuf::from(cert), PathBuf::from(key)),
            (None, None, Some(cert), Some(key)) => (cert.clone(), key.clone()),
            _ => (beside("acme-cert.pem")?, beside("acme-key.pem")?),
        };
        let account_key = cfg
            .acme_account_key_file
            .as_ref()
            .map(PathBuf::from)
            .or_else(|| beside("acme-account-key.pem"));
        Some(Self {
            account_key,
            cert,
            key,
        })
    }

    pub(crate) fn needs_serving(&self, cfg: &Config) -> bool {
        match (&cfg.tls_cert, &cfg.tls_key) {
            (Some(cert), Some(key)) if *cert == self.cert && *key == self.key => {
                cfg.tls_self_signed_host.is_some()
            }
            (Some(_), Some(_)) => false,
            _ => true,
        }
    }

    pub(crate) fn serve(&self, text: &str) -> Result<String, String> {
        serve_tls_files(text, &self.cert, &self.key)
    }
}

pub(crate) fn acme_issue(
    request: &AcmeRequest,
    files: &AcmeFiles,
    cfg: &Config,
    resolver: onetdns_http::HostResolver,
    tls_slots: Option<Arc<TlsSlots>>,
    stop: Arc<Signal>,
) -> Result<(String, bool), String> {
    let account_key_pem = match &files.account_key {
        Some(path) => match read_regular_text(path) {
            Ok(pem) => Some(Zeroizing::new(pem)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(format!(
                    "Could not read the ACME account key ({}): {error}",
                    path.display()
                ));
            }
        },
        None => None,
    };

    let params = acme::IssueParams {
        directory_url: request.directory.clone(),
        domains: request.domains.clone(),
        contact: request.contact.clone(),
        challenge: request.challenge.clone(),
        account_key_pem,
        account_only: request.account_only,
    };
    let res = acme::run_issue(params, resolver, stop)?;

    if let Some(path) = &files.account_key {
        if !path.exists() {
            atomic_write_private(path, res.account_key_pem.as_bytes())
                .map_err(|e| format!("Could not save the ACME account key: {e}"))?;
        }
    }

    let (Some(cert), Some(key)) = (&res.cert_pem, &res.cert_key_pem) else {
        return Ok((res.account_url, false));
    };
    commit_cert_key(&files.cert, cert.as_bytes(), &files.key, key.as_bytes())
        .map_err(|e| format!("Could not save the certificate and private key: {e}"))?;
    onetdns_core::info!(event = "acme.certificate_issued", account = %res.account_url, domains = %request.domains.join(","), cert = %files.cert.display(), "Issued a new certificate through ACME");
    // Issuance only writes the files.
    if let Some(slots) = &tls_slots {
        match slots.refresh_certificate_files(cfg) {
            Ok(swapped) if !swapped.is_empty() => onetdns_core::info!(
                event = "tls.certificate_reloaded",
                changed = %swapped.join(","),
                "Replaced the TLS certificate without closing listening addresses"
            ),
            Ok(_) => {}
            Err(error) => onetdns_core::warn!(
                event = "tls.certificate_reload_failed",
                %error,
                "Could not load the issued certificate on the running listeners; keeping the previous certificate"
            ),
        }
    }
    Ok((res.account_url, true))
}

const ACME_RENEWAL_CHECK: Duration = Duration::from_secs(6 * 60 * 60);

/// Keeps a crash-looping server from asking the CA at every start.
const ACME_RENEWAL_FIRST_CHECK: Duration = Duration::from_secs(10 * 60);

/// With a third of the lifetime left, as Let's Encrypt advises.
fn renewal_due(not_before: i64, not_after: i64, now: i64) -> bool {
    now >= not_after - (not_after - not_before).max(0) / 3
}

#[derive(Clone)]
pub(crate) struct AcmeRenewal {
    pub(crate) runtime_cfg: Arc<onetdns_core::SnapshotCell<Config>>,
    pub(crate) tls_slots: Arc<std::sync::Mutex<Option<Arc<TlsSlots>>>>,
    pub(crate) resolver: onetdns_http::HostResolver,
    pub(crate) config_path: Option<PathBuf>,
}

impl AcmeRenewal {
    pub(crate) fn spawn(self, stop: Arc<Signal>) -> std::io::Result<std::thread::JoinHandle<()>> {
        static NEXT_CHECK: std::sync::Mutex<Option<onetdns_core::Uptime>> =
            std::sync::Mutex::new(None);
        std::thread::Builder::new()
            .name("acme-renew".into())
            .spawn(move || loop {
                if stop.sleep(Duration::from_secs(60)) {
                    break;
                }
                let now = onetdns_core::Uptime::now();
                {
                    let mut next = NEXT_CHECK.lock_recover();
                    if now < *next.get_or_insert(now + ACME_RENEWAL_FIRST_CHECK) {
                        continue;
                    }
                    *next = Some(now + ACME_RENEWAL_CHECK);
                }
                self.renew_if_due(&stop);
            })
    }

    fn renew_if_due(&self, stop: &Arc<Signal>) {
        let cfg = self.runtime_cfg.load();
        let Some(request) = AcmeRequest::renewal(&cfg) else {
            return;
        };
        let Some(files) = AcmeFiles::of(&cfg, self.config_path.as_deref()) else {
            return;
        };
        // The first certificate is requested by hand.
        let chain = read_chain(&files.cert).unwrap_or_default();
        let Some(leaf) = chain.first().and_then(|der| X509::parse(der).ok()) else {
            return;
        };
        let now = onetdns_core::unix_now() as i64;
        if !renewal_due(leaf.not_before, leaf.not_after, now) {
            return;
        }
        let days_left = (leaf.not_after - now).div_euclid(86_400);
        let slots = self.tls_slots.lock_recover().clone();
        match acme_issue(
            &request,
            &files,
            &cfg,
            self.resolver.clone(),
            slots,
            stop.clone(),
        ) {
            Ok(_) => onetdns_core::info!(
                event = "acme.certificate_renewed",
                domains = %request.domains.join(","),
                "Renewed the ACME certificate"
            ),
            Err(error) => onetdns_core::warn!(
                event = "acme.renewal_failed",
                %error,
                days_left,
                "Could not renew the ACME certificate"
            ),
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/tls_material.rs"]
mod tests;
