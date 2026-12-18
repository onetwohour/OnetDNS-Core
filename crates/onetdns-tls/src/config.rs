//! How an endpoint is set up: certificates and keys, trust, ALPN, and resumption.

use std::sync::Arc;

use crate::cert::certificate_chain_is_valid;
use crate::keyschedule::suite_params;
use crate::msg::consts::*;
use crate::negotiate::KeyExchangePolicy;
use crate::x509::X509;

#[derive(Clone)]
pub struct ServerConfig {
    pub cert_chain: Vec<Vec<u8>>,
    pub sign_scheme: u16,
    /// Signs without holding the key directly.
    pub sign: Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>,

    pub alpn: Vec<Vec<u8>>,

    /// Client certificates are required only when set.
    pub client_ca: Option<crate::trust::TrustStore>,

    /// Without it every connection does a full handshake.
    pub resumption: Option<ServerResumption>,

    pub key_exchange: KeyExchangePolicy,
}

#[derive(Clone)]
pub struct ServerResumption {
    pub ticketer: Arc<crate::session::Ticketer>,

    pub lifetime_secs: u32,

    /// 0 refuses early data.
    pub max_early_data: u32,
}

impl ServerResumption {
    /// Keep `max_early_data` at 0. This crate has no anti-replay: no single-use tickets, no
    /// ClientHello recording, no freshness window, and RFC 8446 requires one of them before a
    /// server accepts 0-RTT. 0-RTT data also lacks forward secrecy.
    pub fn secure_default() -> Self {
        ServerResumption {
            ticketer: Arc::new(crate::session::Ticketer::new()),
            lifetime_secs: 7200,

            max_early_data: 0,
        }
    }
}

impl ServerConfig {
    pub fn from_pkcs8(cert_der: Vec<u8>, key_pkcs8_der: &[u8]) -> Option<Self> {
        Self::from_chain_pkcs8(vec![cert_der], key_pkcs8_der)
    }

    pub fn from_chain_pkcs8(cert_chain: Vec<Vec<u8>>, key_pkcs8_der: &[u8]) -> Option<Self> {
        if !certificate_chain_is_valid(&cert_chain, false) {
            return None;
        }
        let (sign_scheme, sign, public_key) = signing_key_from_pkcs8_der(key_pkcs8_der)?;
        let leaf = X509::parse(&cert_chain[0]).ok()?;
        if leaf.public_key != public_key {
            return None;
        }
        Some(ServerConfig {
            cert_chain,
            sign_scheme,
            sign,
            alpn: Vec::new(),
            client_ca: None,
            resumption: None,
            key_exchange: KeyExchangePolicy::PreferHybrid,
        })
    }

    pub fn with_alpn(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.alpn = protocols;
        self
    }

    pub fn with_client_ca(mut self, store: crate::trust::TrustStore) -> Self {
        self.client_ca = Some(store);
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

#[derive(Clone)]
pub struct ClientCert {
    pub chain: Vec<Vec<u8>>,
    pub sign_scheme: u16,
    pub sign: Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>,
}

impl ClientCert {
    pub fn from_pkcs8(chain: Vec<Vec<u8>>, key_pkcs8_der: &[u8]) -> Option<Self> {
        if !certificate_chain_is_valid(&chain, false) {
            return None;
        }
        let (sign_scheme, sign) = signer_from_pkcs8_der(key_pkcs8_der)?;
        Some(ClientCert {
            chain,
            sign_scheme,
            sign,
        })
    }
}

pub(crate) type Signer = Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

/// Picks the signer from the key type: ECDSA P-256 or ML-DSA-44.
pub fn signer_from_pkcs8_der(der: &[u8]) -> Option<(u16, Signer)> {
    signing_key_from_pkcs8_der(der).map(|(scheme, sign, _)| (scheme, sign))
}

/// The public key of a private key `signer_from_pkcs8_der` accepts, as a certificate carries it.
pub fn pkcs8_public_key(der: &[u8]) -> Option<Vec<u8>> {
    signing_key_from_pkcs8_der(der).map(|(_, _, public_key)| public_key)
}

fn signing_key_from_pkcs8_der(der: &[u8]) -> Option<(u16, Signer, Vec<u8>)> {
    use p256::pkcs8::DecodePrivateKey;
    if let Ok(secret) = p256::SecretKey::from_pkcs8_der(der) {
        use p256::elliptic_curve::sec1::ToSec1Point;
        let public_key = secret.public_key().to_sec1_point(false).as_bytes().to_vec();
        let signing = p256::ecdsa::SigningKey::from(secret);
        let f = move |content: &[u8]| -> Vec<u8> {
            use p256::ecdsa::{signature::Signer, Signature};
            let sig: Signature = signing.sign(content);
            sig.to_der().as_bytes().to_vec()
        };
        return Some((ECDSA_SECP256R1_SHA256, Arc::new(f), public_key));
    }
    let key = ml_dsa_44_from_pkcs8(der)?;
    let public_key = key.verifying_key().encode().to_vec();
    let f = move |content: &[u8]| -> Vec<u8> {
        key.sign_deterministic(content, &[])
            .expect("an empty context is always accepted")
            .encode()
            .to_vec()
    };
    Some((MLDSA44, Arc::new(f), public_key))
}

/// The seed form of RFC 9881, or the form carrying both seed and expanded key, whose seed is used.
/// The expanded-only form is refused: ml-dsa reads it only through a deprecated API.
fn ml_dsa_44_from_pkcs8(der: &[u8]) -> Option<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa44>> {
    use crate::der::{self, Der};
    const SEED: u8 = 0x80;
    let mut outer = Der::new(der);
    let mut info = Der::new(outer.expect(der::SEQUENCE).ok()?);
    if !outer.is_empty() || !matches!(info.expect(der::INTEGER).ok()?, [0] | [1]) {
        return None;
    }
    let mut algorithm = Der::new(info.expect(der::SEQUENCE).ok()?);
    if algorithm.expect(der::OID).ok()? != crate::x509::OID_ML_DSA_44 || !algorithm.is_empty() {
        return None;
    }
    let mut private_key = Der::new(info.expect(der::OCTET_STRING).ok()?);
    let choice = private_key.next().ok()?;
    if !private_key.is_empty() {
        return None;
    }
    let seed = match choice.tag {
        SEED => choice.value,
        der::SEQUENCE => {
            let mut both = choice.der();
            let seed = both.expect(der::OCTET_STRING).ok()?;
            if both.expect(der::OCTET_STRING).ok()?.len() != 2560 || !both.is_empty() {
                return None;
            }
            seed
        }
        _ => return None,
    };
    let seed = ml_dsa::Seed::try_from(seed).ok()?;
    Some(ml_dsa::ExpandedSigningKey::from_seed(&seed))
}

#[derive(Debug, Clone, Copy)]
/// Disables certificate verification. Only for tests and settings that accept the risk
/// explicitly.
pub struct InsecureVerifier(());

impl InsecureVerifier {
    pub fn dangerously_disable_certificate_verification() -> Self {
        Self(())
    }
}

pub struct ClientConfig {
    pub server_name: String,

    pub verify_name: bool,

    pub roots: Option<crate::trust::TrustStore>,

    /// Accepts any certificate when `roots` is None.
    pub insecure_verifier: Option<InsecureVerifier>,

    pub alpn: Vec<Vec<u8>>,

    pub client_cert: Option<ClientCert>,

    pub session: Option<crate::session::TlsSession>,

    pub enable_early_data: bool,

    pub send_key_share: bool,

    pub key_exchange: KeyExchangePolicy,
}

pub(crate) fn alpn_protocols_are_valid(protocols: &[Vec<u8>]) -> bool {
    let mut total = 0usize;
    let mut seen = std::collections::HashSet::new();
    for protocol in protocols {
        if protocol.is_empty() || protocol.len() > u8::MAX as usize || !seen.insert(protocol) {
            return false;
        }
        let Some(next) = total.checked_add(1 + protocol.len()) else {
            return false;
        };
        total = next;
    }
    total <= u16::MAX as usize
}

/// Checked before the handshake.
pub(crate) fn client_config_wire_is_valid(cfg: &ClientConfig) -> bool {
    let server_name = cfg.server_name.as_bytes();
    if server_name.is_empty()
        || server_name.len() > 253
        || !server_name.is_ascii()
        || server_name.contains(&0)
        || !alpn_protocols_are_valid(&cfg.alpn)
    {
        return false;
    }
    if cfg
        .client_cert
        .as_ref()
        .is_some_and(|certificate| !certificate_chain_is_valid(&certificate.chain, false))
    {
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
    certificate_chain_is_valid(&cfg.cert_chain, false)
        && alpn_protocols_are_valid(&cfg.alpn)
        && cfg.resumption.as_ref().is_none_or(|resumption| {
            resumption.lifetime_secs <= crate::session::MAX_TICKET_LIFETIME_SECS
        })
}

impl Default for ClientConfig {
    fn default() -> Self {
        ClientConfig {
            server_name: String::new(),
            verify_name: true,
            roots: Some(crate::trust::TrustStore::system()),
            insecure_verifier: None,
            alpn: Vec::new(),
            client_cert: None,
            session: None,
            enable_early_data: false,
            send_key_share: true,
            key_exchange: KeyExchangePolicy::PreferHybrid,
        }
    }
}

impl ClientConfig {
    /// RFC 6066 forbids IP addresses in SNI and wants names without the trailing dot. When
    /// connecting by address no SNI is sent, the certificate is checked by IP SAN, and a
    /// server_name extension in the reply is refused.
    pub(crate) fn sni(&self) -> Option<&str> {
        match crate::x509::peer_host(&self.server_name) {
            crate::x509::PeerHost::Name(name) if !name.is_empty() => Some(name),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{der_tlv, ml_dsa_44_cert, ml_dsa_44_pkcs8};

    #[test]
    /// Without anti-replay, 0 is a correctness condition, not a policy.
    fn secure_resumption_default_refuses_early_data() {
        assert_eq!(
            ServerResumption::secure_default().max_early_data,
            0,
            "안티리플레이 없이 0-RTT를 받으면 재생된 질의를 그대로 처리한다"
        );
    }

    #[test]
    fn invalid_wire_configuration_is_rejected_before_handshake() {
        let mut cfg = ClientConfig {
            server_name: "dns.example".to_string(),
            alpn: vec![b"h2".to_vec()],
            ..Default::default()
        };
        assert!(client_config_wire_is_valid(&cfg));

        cfg.alpn.push(b"h2".to_vec());
        assert!(!client_config_wire_is_valid(&cfg));
        cfg.alpn.pop();

        cfg.session = Some(crate::session::TlsSession {
            server_name: "dns.example".to_string(),
            suite: TLS_AES_128_GCM_SHA256,
            psk: vec![0; 31],
            ticket: vec![1],
            lifetime_secs: 60,
            age_add: 0,
            max_early_data: 0,
            alpn: Some(b"h2".to_vec()),
            server_transport_params: Vec::new(),
            obtained_at_ms: 0,
        });
        assert!(!client_config_wire_is_valid(&cfg));
        cfg.session.as_mut().unwrap().psk.push(0);
        assert!(client_config_wire_is_valid(&cfg));
        cfg.session.as_mut().unwrap().alpn = Some(b"h3".to_vec());
        assert!(!client_config_wire_is_valid(&cfg));

        let mut server = ServerConfig {
            cert_chain: vec![vec![1]],
            sign_scheme: ECDSA_SECP256R1_SHA256,
            sign: Arc::new(|_| Vec::new()),
            alpn: Vec::new(),
            client_ca: None,
            resumption: Some(ServerResumption {
                ticketer: Arc::new(crate::session::Ticketer::from_key([1; 32])),
                lifetime_secs: crate::session::MAX_TICKET_LIFETIME_SECS,
                max_early_data: 0,
            }),
            key_exchange: Default::default(),
        };
        assert!(server_config_wire_is_valid(&server));
        server.resumption.as_mut().unwrap().lifetime_secs += 1;
        assert!(!server_config_wire_is_valid(&server));
    }

    #[test]
    /// RFC 9881 allows a seed, an expanded key, or both; only forms with a seed are read.
    fn ml_dsa_44_keys_load_only_with_a_seed() {
        use crate::der::{OCTET_STRING, SEQUENCE};
        let seed = [0x43; 32];
        let (cert, seed_form) = ml_dsa_44_cert(seed, "dns.test", false, None);
        assert!(ServerConfig::from_pkcs8(cert.clone(), &seed_form).is_some());

        let expanded = der_tlv(OCTET_STRING, &[0; 2560]);
        let both = [der_tlv(OCTET_STRING, &seed), expanded.clone()].concat();
        let both = ml_dsa_44_pkcs8(&der_tlv(SEQUENCE, &both));
        assert!(ServerConfig::from_pkcs8(cert.clone(), &both).is_some());
        assert!(ServerConfig::from_pkcs8(cert.clone(), &ml_dsa_44_pkcs8(&expanded)).is_none());

        let (_, other_key) = ml_dsa_44_cert([0x44; 32], "dns.test", false, None);
        assert!(
            ServerConfig::from_pkcs8(cert, &other_key).is_none(),
            "인증서와 다른 키는 거부해야 합니다"
        );
    }
}
