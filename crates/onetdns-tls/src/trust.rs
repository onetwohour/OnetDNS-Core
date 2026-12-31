//! A root the peer sends is matched against the store, whose copy sets the constraints.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use onetdns_core::pem;

use crate::x509::{entities, Entity, IpConstraint, NameConstraints, X509};
use crate::TlsError;

#[derive(Debug, Clone)]
pub struct TrustStore {
    roots: Vec<X509>,
    certificate_pins: Vec<[u8; 32]>,
    cache_key: [u8; 32],
}

impl Default for TrustStore {
    fn default() -> Self {
        Self::empty()
    }
}

impl TrustStore {
    pub fn empty() -> Self {
        TrustStore {
            roots: Vec::new(),
            certificate_pins: Vec::new(),
            cache_key: [0; 32],
        }
    }

    /// In subject order, which `roots_named` searches.
    fn from_certificates(certificates: impl IntoIterator<Item = X509>) -> Self {
        let mut store = Self::empty();
        for certificate in certificates {
            store.add(certificate);
        }
        store
            .roots
            .sort_by(|a, b| a.subject_raw.cmp(&b.subject_raw));
        store
    }

    fn roots_named(&self, subject: &[u8]) -> &[X509] {
        let start = self
            .roots
            .partition_point(|root| root.subject_raw.as_slice() < subject);
        let len = self.roots[start..].partition_point(|root| root.subject_raw == subject);
        &self.roots[start..start + len]
    }

    /// A non-CA certificate becomes a pin.
    fn add(&mut self, certificate: X509) {
        let mut key_material = [0u8; 65];
        key_material[..32].copy_from_slice(&self.cache_key);
        key_material[32] = u8::from(certificate.is_ca);
        key_material[33..].copy_from_slice(&certificate.cert_sha256);
        self.cache_key
            .copy_from_slice(&crate::keyschedule::Hash::Sha256.digest(&key_material));
        if certificate.is_ca {
            self.roots.push(certificate);
        } else {
            self.certificate_pins.push(certificate.cert_sha256);
        }
    }

    pub fn from_ders<'a, I: IntoIterator<Item = &'a [u8]>>(ders: I) -> Self {
        Self::from_certificates(ders.into_iter().filter_map(|der| X509::parse(der).ok()))
    }

    pub fn from_pem(pem: &[u8]) -> Self {
        let ders = pem::certificates(pem).flatten();
        Self::from_certificates(ders.filter_map(|der| X509::parse(&der).ok()))
    }

    /// For bundles the operator names: skipping would lose a root meant to be trusted.
    pub fn try_from_pem(pem: &[u8]) -> Result<Self, TlsError> {
        let certificates: Result<Vec<_>, _> = pem::certificates(pem)
            .map(|der| X509::parse(&der.ok_or(TlsError::Decode)?))
            .collect();
        let store = Self::from_certificates(certificates?);
        if store.is_empty() {
            return Err(TlsError::BadCert);
        }
        Ok(store)
    }

    pub fn len(&self) -> usize {
        self.roots.len() + self.certificate_pins.len()
    }

    pub fn is_empty(&self) -> bool {
        self.roots.is_empty() && self.certificate_pins.is_empty()
    }

    pub fn cache_key(&self) -> [u8; 32] {
        self.cache_key
    }

    /// As in OpenSSL, `SSL_CERT_FILE` replaces the OS store.
    pub fn system() -> &'static Arc<TrustStore> {
        static SYSTEM: OnceLock<Arc<TrustStore>> = OnceLock::new();
        SYSTEM.get_or_init(|| Arc::new(load_system_store(std::env::var_os("SSL_CERT_FILE"))))
    }
}

/// Skipped ones are logged, as a server only they reach will fail validation.
fn load_system_store(ssl_cert_file: Option<OsString>) -> TrustStore {
    let bundle = ssl_cert_file.filter(|path| !path.is_empty());
    let ders = match &bundle {
        Some(path) => read_pem_bundle(Path::new(path)),
        None => load_system_root_ders(),
    };
    let mut skipped = 0usize;
    let store = TrustStore::from_certificates(ders.iter().filter_map(|der| match X509::parse(der) {
        Ok(certificate) => Some(certificate),
        Err(error) => {
            skipped += 1;
            let sha256 = onetdns_core::to_hex(&crate::keyschedule::Hash::Sha256.digest(der));
            onetdns_core::debug!(event = "tls.system_root_skipped", sha256 = %sha256, error = %error, "Skipped a system root certificate that could not be parsed; servers that chain only to it fail verification");
            None
        }
    }));
    if store.is_empty() {
        match &bundle {
            Some(path) => onetdns_core::error!(event = "tls.system_roots_empty", path = %Path::new(path).display(), found = ders.len(), "Could not load any certificate from the SSL_CERT_FILE bundle; cannot verify encrypted upstream DNS server certificates"),
            None => onetdns_core::error!(event = "tls.system_roots_empty", found = ders.len(), "Could not load any system root certificates; cannot verify encrypted upstream DNS server certificates"),
        }
    } else if skipped > 0 {
        onetdns_core::info!(event = "tls.system_roots_loaded", roots = store.len(), skipped = skipped, "Loaded system root certificates; the skipped ones could not be parsed and are not trusted");
    } else {
        onetdns_core::debug!(
            event = "tls.system_roots_loaded",
            roots = store.len(),
            "Loaded system root certificates"
        );
    }
    store
}

#[cfg(windows)]
fn load_system_root_ders() -> Vec<Vec<u8>> {
    use core::ffi::c_void;

    #[repr(C)]
    struct CertContext {
        cert_encoding_type: u32,
        pb_cert_encoded: *const u8,
        cb_cert_encoded: u32,
        p_cert_info: *mut c_void,
        h_cert_store: *mut c_void,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CertOpenSystemStoreW(h_prov: *mut c_void, sz_subsystem: *const u16) -> *mut c_void;
        fn CertEnumCertificatesInStore(
            h_store: *mut c_void,
            p_prev: *const CertContext,
        ) -> *const CertContext;
        fn CertCloseStore(h_store: *mut c_void, dw_flags: u32) -> i32;
    }

    let mut out = Vec::new();
    let name: Vec<u16> = "ROOT".encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let store = CertOpenSystemStoreW(core::ptr::null_mut(), name.as_ptr());
        if store.is_null() {
            return out;
        }
        let mut ctx = CertEnumCertificatesInStore(store, core::ptr::null());
        while !ctx.is_null() {
            let c = &*ctx;
            if !c.pb_cert_encoded.is_null() && c.cb_cert_encoded > 0 {
                let der = std::slice::from_raw_parts(c.pb_cert_encoded, c.cb_cert_encoded as usize)
                    .to_vec();
                out.push(der);
            }
            ctx = CertEnumCertificatesInStore(store, ctx);
        }
        CertCloseStore(store, 0);
    }
    out
}

#[cfg(not(windows))]
fn load_system_root_ders() -> Vec<Vec<u8>> {
    /// Root bundle paths differ by distribution.
    const PATHS: &[&str] = &[
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ];
    PATHS
        .iter()
        .map(|path| read_pem_bundle(Path::new(path)))
        .find(|ders| !ders.is_empty())
        .unwrap_or_default()
}

fn read_pem_bundle(path: &Path) -> Vec<Vec<u8>> {
    onetdns_core::fs::read_regular(path)
        .map(|pem| pem::certificates(&pem).flatten().collect())
        .unwrap_or_default()
}

/// A second certificate the peer sent may never have been verified.
pub fn verify_chain<'c>(
    chain: impl IntoIterator<Item = &'c [u8]>,
    store: &TrustStore,
    hostname: &str,
    now: i64,
) -> Result<Vec<X509>, TlsError> {
    verify_chain_for(chain.into_iter(), store, ChainUsage::Server(hostname), now)
}

pub fn verify_client_chain<'c>(
    chain: impl IntoIterator<Item = &'c [u8]>,
    store: &TrustStore,
    now: i64,
) -> Result<X509, TlsError> {
    let mut path = verify_chain_for(chain.into_iter(), store, ChainUsage::Client, now)?;
    Ok(path.swap_remove(0))
}

/// A prefix of the key would not do: RSA and ML-DSA keys can share one.
pub(crate) fn client_identity(certificate: &X509) -> String {
    let mut out = String::with_capacity(5 + certificate.spki_sha256.len() * 2);
    out.push_str("mtls:");
    onetdns_core::push_hex(&mut out, &certificate.spki_sha256);
    out
}

#[derive(Clone, Copy)]
enum ChainUsage<'a> {
    Server(&'a str),
    Client,
}

fn verify_chain_for<'c>(
    mut chain: impl Iterator<Item = &'c [u8]>,
    store: &TrustStore,
    usage: ChainUsage<'_>,
    now: i64,
) -> Result<Vec<X509>, TlsError> {
    let der = chain.next().ok_or(TlsError::BadCert)?;
    let leaf = X509::parse(der)?;
    let fits = match usage {
        ChainUsage::Server(hostname) => {
            leaf.matches_hostname(hostname) && leaf.allows_server_auth()
        }
        ChainUsage::Client => leaf.allows_client_auth(),
    };
    if !fits || !leaf.allows_tls_leaf_usage() {
        return Err(TlsError::BadCert);
    }
    if !leaf.valid_at(now) {
        return Err(TlsError::CertificateExpired);
    }

    if store.certificate_pins.contains(&leaf.cert_sha256) {
        return Ok(vec![leaf]);
    }
    if let Some(root) = store
        .roots_named(&leaf.subject_raw)
        .iter()
        .find(|root| root.cert_sha256 == leaf.cert_sha256)
    {
        if !root.allows_cert_sign() || !allows_chain_usage(root, usage) {
            return Err(TlsError::BadCert);
        }
        return Ok(vec![root.clone()]);
    }
    path_to_root((der, leaf), chain, store, usage, now)
}

fn allows_chain_usage(cert: &X509, usage: ChainUsage<'_>) -> bool {
    match usage {
        ChainUsage::Server(_) => cert.allows_server_auth(),
        ChainUsage::Client => cert.allows_client_auth(),
    }
}

struct Step<'c> {
    der: &'c [u8],
    /// The step this one may have signed.
    signed: usize,
}

struct Unused<'c>(BTreeMap<(Entity<'c>, usize), &'c [u8]>);

impl<'c> Unused<'c> {
    fn new(certs: impl Iterator<Item = &'c [u8]>) -> Self {
        let subject = |(at, der)| Some(((entities(der).ok()?.1, at), der));
        Self(certs.enumerate().filter_map(subject).collect())
    }

    fn first(&self, from: Entity<'c>) -> Option<(Entity<'c>, usize)> {
        let (&first, _) = self.0.range((from, 0)..).next()?;
        (first.0.name == from.name).then_some(first)
    }

    fn take(&mut self, issuer: Entity<'c>) -> impl Iterator<Item = &'c [u8]> + use<'_, 'c> {
        let keyed = issuer.key_id.is_some()
            && self
                .first(issuer)
                .is_some_and(|(subject, _)| subject == issuer);
        let from = if keyed {
            issuer
        } else {
            Entity {
                key_id: None,
                ..issuer
            }
        };
        std::iter::from_fn(move || {
            let first = self.first(from)?;
            (!keyed || first.0 == issuer).then(|| self.0.remove(&first))?
        })
    }
}

/// RFC 8446: above the leaf any order goes, and some may lead nowhere.
fn path_to_root<'c>(
    (der, leaf): (&'c [u8], X509),
    above: impl Iterator<Item = &'c [u8]>,
    store: &TrustStore,
    usage: ChainUsage<'_>,
    now: i64,
) -> Result<Vec<X509>, TlsError> {
    let mut unused = Unused::new(above);
    let mut steps = vec![Step { der, signed: 0 }];
    let mut failure = TlsError::UnknownCa;
    let mut misses = 0;
    let mut at = 0;
    while let Some(step) = steps.get(at) {
        let (issuer, _) = entities(step.der)?;
        let mut miss = false;
        for root in store.roots_named(issuer.name) {
            if !root.valid_at(now) {
                failure = TlsError::CertificateExpired;
                continue;
            }
            miss = true;
            match descend(root, (&steps, at), &leaf, usage, now) {
                Ok(path) => return Ok(path),
                Err(error) => failure = error,
            }
        }
        // The peer picks these checks, so a second miss ends the walk.
        misses += usize::from(miss);
        if misses == 2 {
            break;
        }
        steps.extend(unused.take(issuer).map(|der| Step { der, signed: at }));
        at += 1;
    }
    Err(failure)
}

/// From the root down, so the peer gets checks only of what a real CA signed.
fn descend(
    root: &X509,
    (steps, mut at): (&[Step<'_>], usize),
    leaf: &X509,
    usage: ChainUsage<'_>,
    now: i64,
) -> Result<Vec<X509>, TlsError> {
    let mut path = Vec::new();
    // RFC 5280: non-self-issued intermediates still allowed below.
    let mut below = root.path_len;
    while at != 0 {
        let step = &steps[at];
        let cert = X509::parse(step.der)?;
        check_link(root, &path, &cert, usage, now)?;
        if cert.subject_raw != cert.issuer_raw {
            below = match below {
                Some(0) => return Err(TlsError::BadCert),
                left => left.map(|left| left - 1),
            };
        }
        below = match (below, cert.path_len) {
            (Some(left), Some(own)) => Some(left.min(own)),
            (left, own) => left.or(own),
        };
        path.push(cert);
        at = step.signed;
    }
    check_link(root, &path, leaf, usage, now)?;
    path.push(leaf.clone());
    path.reverse();
    path.push(root.clone());
    Ok(path)
}

fn check_link(
    root: &X509,
    above: &[X509],
    cert: &X509,
    usage: ChainUsage<'_>,
    now: i64,
) -> Result<(), TlsError> {
    let issuer = above.last().unwrap_or(root);
    if !issuer.is_ca || !issuer.allows_cert_sign() || !allows_chain_usage(issuer, usage) {
        return Err(TlsError::BadCert);
    }
    if cert.verify_signed_by(issuer).is_err() {
        return Err(TlsError::BadCert);
    }
    if !cert.valid_at(now) {
        return Err(TlsError::CertificateExpired);
    }
    let mut above = above.iter().chain([root]);
    let allowed = above.all(|above| {
        let constraints = above.name_constraints.as_ref();
        constraints.is_none_or(|nc| name_constraints_ok(nc, &cert.san_dns, &cert.san_ip))
    });
    if allowed {
        Ok(())
    } else {
        Err(TlsError::BadCert)
    }
}

/// Every constraint above in the chain applies.
fn name_constraints_ok(
    nc: &NameConstraints,
    dns_sans: &[String],
    ip_sans: &[std::net::IpAddr],
) -> bool {
    for san in dns_sans {
        if nc.excluded_dns.iter().any(|ex| dns_in_subtree(san, ex)) {
            return false;
        }
    }
    if !nc.permitted_dns.is_empty()
        && dns_sans
            .iter()
            .any(|san| !nc.permitted_dns.iter().any(|p| dns_in_subtree(san, p)))
    {
        return false;
    }

    for san in ip_sans {
        if nc.excluded_ip.iter().any(|ex| ip_in_subtree(*san, ex)) {
            return false;
        }
    }
    if !nc.permitted_ip.is_empty()
        && ip_sans
            .iter()
            .any(|san| !nc.permitted_ip.iter().any(|p| ip_in_subtree(*san, p)))
    {
        return false;
    }
    true
}

fn ip_in_subtree(ip: std::net::IpAddr, constraint: &IpConstraint) -> bool {
    match (ip, constraint.address) {
        (std::net::IpAddr::V4(ip), std::net::IpAddr::V4(base)) => {
            let prefix = constraint.prefix_len.min(32);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(ip) & mask) == (u32::from(base) & mask)
        }
        (std::net::IpAddr::V6(ip), std::net::IpAddr::V6(base)) => {
            let prefix = constraint.prefix_len.min(128);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(ip) & mask) == (u128::from(base) & mask)
        }
        _ => false,
    }
}

/// Only at label boundaries.
fn dns_in_subtree(name: &str, constraint: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let c = constraint
        .trim_end_matches('.')
        .trim_start_matches('.')
        .to_ascii_lowercase();
    if c.is_empty() {
        return true;
    }
    name == c || name.ends_with(&format!(".{c}"))
}

#[cfg(test)]
#[path = "../tests/unit/trust.rs"]
mod tests;
