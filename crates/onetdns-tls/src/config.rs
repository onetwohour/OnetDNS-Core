use std::sync::Arc;

use crate::cert::CertificateList;
use crate::identity::Identity;
use crate::keyschedule::suite_params;
use crate::msg::is_host_name;
use crate::negotiate::KeyExchangePolicy;
use crate::sys::now_epoch;
use crate::trust::{verify_chain, TrustStore};
use crate::x509::{peer_host, PeerHost, X509};
use crate::TlsError;

#[derive(Clone)]
pub struct ServerConfig {
    pub identity: Arc<Identity>,

    pub alpn: Vec<Vec<u8>>,

    pub client_ca: Option<Arc<TrustStore>>,

    pub resumption: Option<ServerResumption>,

    pub key_exchange: KeyExchangePolicy,
}

#[derive(Clone)]
pub struct ServerResumption {
    pub ticketer: Arc<crate::session::Ticketer>,

    pub lifetime_secs: u32,

    pub max_early_data: u32,
}

impl ServerResumption {
    /// RFC 8446 requires anti-replay for 0-RTT, and this crate has none.
    pub fn secure_default() -> Self {
        ServerResumption {
            ticketer: Arc::new(crate::session::Ticketer::new()),
            lifetime_secs: 7200,

            max_early_data: 0,
        }
    }
}

impl ServerConfig {
    pub fn new(identity: impl Into<Arc<Identity>>) -> Self {
        ServerConfig {
            identity: identity.into(),
            alpn: Vec::new(),
            client_ca: None,
            resumption: None,
            key_exchange: KeyExchangePolicy::PreferHybrid,
        }
    }

    pub fn with_alpn(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.alpn = protocols;
        self
    }

    pub fn with_client_ca(mut self, store: impl Into<Arc<TrustStore>>) -> Self {
        self.client_ca = Some(store.into());
        self
    }

    pub fn with_resumption(mut self, r: ServerResumption) -> Self {
        self.resumption = Some(r);
        self
    }

    pub fn with_key_exchange(mut self, policy: KeyExchangePolicy) -> Self {
        self.key_exchange = policy;
        self
    }
}

#[derive(Debug, Clone, Copy)]
/// Only for tests and settings that accept the risk explicitly.
pub struct InsecureVerifier(());

impl InsecureVerifier {
    pub fn dangerously_disable_certificate_verification() -> Self {
        Self(())
    }
}

#[derive(Clone)]
pub struct ClientConfig {
    pub server_name: String,

    pub verify_name: bool,

    pub roots: Option<Arc<TrustStore>>,

    pub insecure_verifier: Option<InsecureVerifier>,

    pub alpn: Vec<Vec<u8>>,

    pub identity: Option<Arc<Identity>>,

    pub session: Option<crate::session::TlsSession>,

    pub enable_early_data: bool,

    pub send_key_share: bool,

    pub key_exchange: KeyExchangePolicy,
}

pub(crate) fn alpn_protocols_are_valid(protocols: &[Vec<u8>]) -> bool {
    let mut total = 0;
    for (i, protocol) in protocols.iter().enumerate() {
        if protocol.is_empty()
            || protocol.len() > usize::from(u8::MAX)
            || protocols[..i].contains(protocol)
        {
            return false;
        }
        total += 1 + protocol.len();
    }
    total <= usize::from(u16::MAX)
}

pub(crate) fn client_config_wire_is_valid(cfg: &ClientConfig) -> bool {
    if !is_host_name(cfg.server_name.as_bytes()) || !alpn_protocols_are_valid(&cfg.alpn) {
        return false;
    }
    cfg.session.as_ref().is_none_or(|session| {
        session.server_name == cfg.server_name
            && suite_params(session.suite).is_some_and(|(hash, _)| session.psk.len() == hash.len())
            && !session.ticket.is_empty()
            && session.ticket.len() <= u16::MAX as usize
            && session.server_transport_params.len() <= u16::MAX as usize
            && session.alpn.as_ref().is_none_or(|protocol| {
                !protocol.is_empty()
                    && protocol.len() <= u8::MAX as usize
                    && cfg.alpn.contains(protocol)
            })
    })
}

pub(crate) fn server_config_wire_is_valid(cfg: &ServerConfig) -> bool {
    alpn_protocols_are_valid(&cfg.alpn)
        && cfg.resumption.as_ref().is_none_or(|resumption| {
            resumption.lifetime_secs <= crate::session::MAX_TICKET_LIFETIME_SECS
        })
}

impl Default for ClientConfig {
    fn default() -> Self {
        ClientConfig {
            server_name: String::new(),
            verify_name: true,
            roots: None,
            insecure_verifier: None,
            alpn: Vec::new(),
            identity: None,
            session: None,
            enable_early_data: false,
            send_key_share: true,
            key_exchange: KeyExchangePolicy::PreferHybrid,
        }
    }
}

impl ClientConfig {
    pub(crate) fn verified(
        &self,
        certificates: CertificateList<'_>,
    ) -> Result<Vec<X509>, TlsError> {
        let leaf = certificates.leaf().ok_or(TlsError::Decode)?;
        let Some(store) = &self.roots else {
            let leaf = X509::parse(leaf)?;
            if self.insecure_verifier.is_none()
                || (self.verify_name && !leaf.matches_hostname(&self.server_name))
            {
                return Err(TlsError::BadCert);
            }
            return Ok(vec![leaf]);
        };
        verify_chain(certificates.iter(), store, &self.server_name, now_epoch())
    }

    /// RFC 6066: no IP addresses, and no trailing dot.
    pub(crate) fn sni(&self) -> Option<&str> {
        match peer_host(&self.server_name) {
            PeerHost::Name(name) if !name.is_empty() => Some(name),
            _ => None,
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/config.rs"]
mod tests;
