//! Trust store and chain validation: the peer's chain is followed up to a root this side trusts,
//! checking signatures, validity, usage, name constraints, and path length.
//!
//! A root the peer sends is never trusted as is. It is matched against the store, and the store's
//! copy supplies the constraints; otherwise a copy without constraints would escape name
//! constraints.

use std::ffi::OsString;
use std::path::Path;
use std::sync::OnceLock;

use crate::x509::{IpConstraint, NameConstraints, X509};
use crate::TlsError;

#[derive(Debug, Clone)]
pub struct TrustStore {
    roots: Vec<X509>,
    /// SHA-256 of trusted non-CA certificates; a leaf matching one is trusted without a chain.
    certificate_pins: Vec<[u8; 32]>,
    /// Ties connection and session caches to this trust policy.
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

    /// Roots are kept in subject order, which `roots_named` searches.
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

    /// Skips entries that cannot be read.
    pub fn from_pem(pem: &[u8]) -> Self {
        Self::from_certificates(
            pem_certs(pem)
                .iter()
                .filter_map(|der| X509::parse(der).ok()),
        )
    }

    /// Fails if any entry is broken. For bundles the operator names: skipping silently would start
    /// without a root meant to be trusted.
    pub fn try_from_pem(pem: &[u8]) -> Result<Self, TlsError> {
        const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
        const END: &[u8] = b"-----END CERTIFICATE-----";
        let mut certificates = Vec::new();
        let mut rest = pem;
        while let Some(begin) = find(rest, BEGIN) {
            let after = &rest[begin + BEGIN.len()..];
            let end = find(after, END).ok_or(TlsError::Decode)?;
            let der = base64_decode(&after[..end]).ok_or(TlsError::Decode)?;
            certificates.push(X509::parse(&der)?);
            rest = &after[end + END.len()..];
        }
        let store = Self::from_certificates(certificates);
        if store.is_empty() {
            return Err(TlsError::BadCert);
        }
        Ok(store)
    }

    /// Roots plus certificate pins.
    pub fn len(&self) -> usize {
        self.roots.len() + self.certificate_pins.len()
    }

    pub fn is_empty(&self) -> bool {
        self.roots.is_empty() && self.certificate_pins.is_empty()
    }

    pub fn cache_key(&self) -> [u8; 32] {
        self.cache_key
    }

    /// Read on the first call in the process; later calls get a copy. Roots added to the OS store
    /// take effect after a restart. The default client config holds this store, so reading it per
    /// call would reread and parse the whole store on every connection.
    ///
    /// As in OpenSSL, a PEM bundle named by `SSL_CERT_FILE` replaces the OS store.
    pub fn system() -> TrustStore {
        static SYSTEM: OnceLock<TrustStore> = OnceLock::new();
        SYSTEM
            .get_or_init(|| load_system_store(std::env::var_os("SSL_CERT_FILE")))
            .clone()
    }
}

/// Certificates that fail to parse are not trusted and are skipped, with their fingerprint and
/// reason logged; a server reachable only through such a root fails validation, and this log is
/// where to look.
///
/// Loading none is reported as an error: every encrypted upstream would then fail validation, which
/// at the connection looks like nothing more than a validation failure.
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
    /// Root bundle paths differ by distribution; the first one found is used.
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

/// Empty when the file cannot be read or holds no certificate.
fn read_pem_bundle(path: &Path) -> Vec<Vec<u8>> {
    onetdns_core::fs::read_regular(path)
        .map(|pem| pem_certs(&pem))
        .unwrap_or_default()
}

/// Returns the validated path: from the leaf to the store's copy of the root. Certificates the peer
/// sent that are not on the path are left out; a leaf trusted by pin is returned alone.
///
/// Without name matching, anyone with a valid certificate could stand in for another name. The
/// leaf's issuer comes from this path, not from the chain the peer sent: when a root issued the
/// leaf directly, the second certificate the peer sent was never verified.
pub fn verify_chain<'c>(
    chain: impl IntoIterator<Item = &'c [u8], IntoIter: Clone>,
    store: &TrustStore,
    hostname: &str,
    now: i64,
) -> Result<Vec<X509>, TlsError> {
    verify_chain_for(chain.into_iter(), store, ChainUsage::Server(hostname), now)
}

/// No name matching. Returns the client's certificate.
pub fn verify_client_chain<'c>(
    chain: impl IntoIterator<Item = &'c [u8], IntoIter: Clone>,
    store: &TrustStore,
    now: i64,
) -> Result<X509, TlsError> {
    let mut path = verify_chain_for(chain.into_iter(), store, ChainUsage::Client, now)?;
    Ok(path.swap_remove(0))
}

/// The name a verified client certificate gives its connection: `mtls:` and the hex SHA-256 of its
/// SubjectPublicKeyInfo. A prefix of the key would not do: RSA and ML-DSA keys can be made to share
/// one.
pub(crate) fn client_identity(certificate: &X509) -> String {
    let mut out = String::with_capacity(5 + certificate.spki_sha256.len() * 2);
    out.push_str("mtls:");
    onetdns_core::push_hex(&mut out, &certificate.spki_sha256);
    out
}

#[derive(Clone, Copy)]
/// Each use requires a different key usage.
enum ChainUsage<'a> {
    /// The name being connected to.
    Server(&'a str),
    Client,
}

/// UnknownCa when no certificate in the chain has its issuer in the store; CertificateExpired when
/// a certificate on the path is outside its validity; BadCert when the path is wrong in any other
/// way.
fn verify_chain_for<'c>(
    chain: impl Iterator<Item = &'c [u8]> + Clone,
    store: &TrustStore,
    usage: ChainUsage<'_>,
    now: i64,
) -> Result<Vec<X509>, TlsError> {
    let mut above = chain.clone();
    let leaf = X509::parse(above.next().ok_or(TlsError::BadCert)?)?;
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
    let anchor = anchor_for(&leaf, above, store, now)?;
    descend(anchor, chain, leaf, usage, now)
}

fn allows_chain_usage(cert: &X509, usage: ChainUsage<'_>) -> bool {
    match usage {
        ChainUsage::Server(_) => cert.allows_server_auth(),
        ChainUsage::Client => cert.allows_client_auth(),
    }
}

/// Where the chain reaches the store.
struct Anchor<'s> {
    /// The chain index of the certificate a trusted root signed; 0 when that is the leaf.
    depth: usize,
    /// That certificate, unless it is the leaf.
    signed: Option<X509>,
    /// The store's copy: the peer's could be one with the name constraints stripped.
    root: &'s X509,
}

/// Walks up from the leaf, while each certificate names the next as its issuer, to the first one a
/// trusted root signed. Peers often send their root as a copy cross-signed by an older root this
/// side does not know, so the walk stops there instead of going to the top.
///
/// UnknownCa when no issuer name on the way matches a trusted root. BadCert when a root with a
/// matching issuer name exists but the signature does not match or the root cannot sign
/// certificates; RFC 8446 defines unknown_ca as an issuer that cannot be found and has a bad
/// signature reported as bad_certificate. CertificateExpired when the matching root is outside its
/// validity.
fn anchor_for<'c, 's>(
    leaf: &X509,
    mut above: impl Iterator<Item = &'c [u8]>,
    store: &'s TrustStore,
    now: i64,
) -> Result<Anchor<'s>, TlsError> {
    let mut issuer: &[u8] = &leaf.issuer_raw;
    let mut current = None;
    let mut depth = 0;
    let mut failure = None;
    let mut misses = 0;
    loop {
        let roots = store.roots_named(issuer);
        if !roots.is_empty() {
            let signed = current.map(X509::parse).transpose()?;
            let cert = signed.as_ref().unwrap_or(leaf);
            let mut miss = false;
            for root in roots {
                let tried = if !root.allows_cert_sign() {
                    TlsError::BadCert
                } else if !root.valid_at(now) {
                    TlsError::CertificateExpired
                } else if cert.verify_signed_by(root).is_ok() {
                    return Ok(Anchor {
                        depth,
                        signed,
                        root,
                    });
                } else {
                    miss = true;
                    TlsError::BadCert
                };
                failure.get_or_insert(tried);
            }
            // A root whose key did not sign is stale, and the chain then carries its replacement
            // cross-signed just above; the peer picks these checks, so a second miss ends the walk.
            misses += usize::from(miss);
            if misses == 2 {
                break;
            }
        }
        let Some(der) = above.next() else { break };
        let (next_issuer, subject) = crate::x509::names(der)?;
        if subject != issuer {
            break;
        }
        current = Some(der);
        depth += 1;
        issuer = next_issuer;
    }
    Err(failure.unwrap_or(TlsError::UnknownCa))
}

/// Checks the path from the root down and stops at the first certificate that fails: below a
/// trusted root, the peer can only make this side check certificates a real CA signed. A key seen
/// twice is a loop of cross-signed CAs, which could otherwise repeat for as long as the message.
fn descend<'c>(
    anchor: Anchor<'_>,
    chain: impl Iterator<Item = &'c [u8]> + Clone,
    leaf: X509,
    usage: ChainUsage<'_>,
    now: i64,
) -> Result<Vec<X509>, TlsError> {
    let mut path = vec![anchor.root.clone()];
    // Non-self-issued intermediates still allowed below, as RFC 5280 counts them.
    let mut below = anchor.root.path_len;
    let mut step = |cert: X509, verified: bool, is_leaf: bool| {
        let issuer = path.last().ok_or(TlsError::Internal)?;
        if !issuer.is_ca || !issuer.allows_cert_sign() || !allows_chain_usage(issuer, usage) {
            return Err(TlsError::BadCert);
        }
        if !verified && cert.verify_signed_by(issuer).is_err() {
            return Err(TlsError::BadCert);
        }
        if !cert.valid_at(now) {
            return Err(TlsError::CertificateExpired);
        }
        if !is_leaf {
            if path
                .iter()
                .any(|above| above.spki_sha256 == cert.spki_sha256)
            {
                return Err(TlsError::BadCert);
            }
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
        }
        if path
            .iter()
            .filter_map(|above| above.name_constraints.as_ref())
            .any(|nc| !name_constraints_ok(nc, &cert.san_dns, &cert.san_ip))
        {
            return Err(TlsError::BadCert);
        }
        path.push(cert);
        Ok(())
    };
    if let Some(signed) = anchor.signed {
        step(signed, true, false)?;
        // Read again, not kept from the walk: that could hold every entry of the message.
        for depth in (1..anchor.depth).rev() {
            let der = chain.clone().nth(depth).ok_or(TlsError::Internal)?;
            step(X509::parse(der)?, false, false)?;
        }
    }
    step(leaf, anchor.depth == 0, true)?;
    path.reverse();
    Ok(path)
}

/// Every constraint above in the chain applies, so an intermediate CA that issued a name outside
/// its own constraints is caught here.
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

fn pem_certs(pem: &[u8]) -> Vec<Vec<u8>> {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(b) = find(rest, BEGIN) {
        let after = &rest[b + BEGIN.len()..];
        let Some(e) = find(after, END) else { break };
        if let Some(der) = base64_decode(&after[..e]) {
            out.push(der);
        }
        rest = &after[e + END.len()..];
    }
    out
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

pub(crate) fn base64_decode(input: &[u8]) -> Option<Vec<u8>> {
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
    for &c in input {
        if c == b'=' || c.is_ascii_whitespace() {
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

#[cfg(test)]
#[path = "../tests/unit/trust.rs"]
mod tests;
