//! Trust in TLS upstreams: the system roots, the revocation hook run after each handshake, the key
//! exchange policy, and the scope that ties cached connections to them.

use std::sync::{Arc, OnceLock};

use onetdns_tls::{KeyExchangePolicy, TrustStore};

use crate::ForwardError;

/// Read once and shared by every TLS upstream.
pub(crate) fn system_trust() -> Arc<TrustStore> {
    static S: OnceLock<Arc<TrustStore>> = OnceLock::new();
    S.get_or_init(|| Arc::new(TrustStore::system())).clone()
}

type RevocationHook = Arc<dyn Fn(&[onetdns_tls::X509], &str) -> Result<(), String> + Send + Sync>;

/// Ties the connection cache to the trust store and the policies a connection is made under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct TlsCacheScope {
    /// Identifies the trust store contents.
    trust: [u8; 32],
    /// Bumped whenever the revocation hook changes.
    revocation_generation: u64,
    key_exchange: KeyExchangePolicy,
}

impl TlsCacheScope {
    /// What a connection cached under this scope is made with.
    pub(crate) fn key_exchange(self) -> KeyExchangePolicy {
        self.key_exchange
    }
}

struct Policy {
    revocation: Option<RevocationHook>,
    revocation_generation: u64,
    key_exchange: KeyExchangePolicy,
}

/// Per thread in tests, so a policy one test installs does not reach the exchanges of tests running
/// beside it.
fn with_policy<R>(f: impl FnOnce(&mut Policy) -> R) -> R {
    const UNSET: Policy = Policy {
        revocation: None,
        revocation_generation: 0,
        key_exchange: KeyExchangePolicy::PreferHybrid,
    };
    #[cfg(not(test))]
    {
        static POLICY: std::sync::Mutex<Policy> = std::sync::Mutex::new(UNSET);
        f(&mut POLICY.lock().unwrap_or_else(|error| error.into_inner()))
    }
    #[cfg(test)]
    {
        thread_local! {
            static POLICY: std::cell::RefCell<Policy> = const { std::cell::RefCell::new(UNSET) };
        }
        POLICY.with(|policy| f(&mut policy.borrow_mut()))
    }
}

pub(crate) fn tls_cache_scope(trust: &TrustStore) -> TlsCacheScope {
    let trust = trust.cache_key();
    with_policy(|policy| TlsCacheScope {
        trust,
        revocation_generation: policy
            .revocation
            .as_ref()
            .map_or(0, |_| policy.revocation_generation),
        key_exchange: policy.key_exchange,
    })
}

/// Runs right after the TLS handshake, before a query is sent, so no query goes to an upstream with
/// a revoked certificate. The hook gets the verified chain, where the certificate after the leaf is
/// the leaf's issuer.
pub fn set_revocation_hook(
    f: Box<dyn Fn(&[onetdns_tls::X509], &str) -> Result<(), String> + Send + Sync>,
) {
    with_policy(|policy| {
        policy.revocation_generation = next_generation(policy.revocation_generation);
        policy.revocation = Some(Arc::from(f));
    });
}

pub fn clear_revocation_hook() {
    with_policy(|policy| {
        policy.revocation_generation = next_generation(policy.revocation_generation);
        policy.revocation = None;
    });
}

fn next_generation(generation: u64) -> u64 {
    generation
        .checked_add(1)
        .expect("Revocation policy generations exhausted")
}

/// Connections and tickets cached under another policy are not used again.
pub fn set_key_exchange_policy(key_exchange: KeyExchangePolicy) {
    with_policy(|policy| policy.key_exchange = key_exchange);
}

/// For a connection that is not cached; a cached one takes its scope's.
pub(crate) fn key_exchange_policy() -> KeyExchangePolicy {
    with_policy(|policy| policy.key_exchange)
}

/// Passes when no hook is installed: revocation checking is optional and enforced only when on.
pub(crate) fn check_revocation(
    verified_chain: &[onetdns_tls::X509],
    host: &str,
) -> Result<(), ForwardError> {
    let hook = with_policy(|policy| policy.revocation.clone());
    if let Some(hook) = hook {
        hook(verified_chain, host)
            .map_err(|e| ForwardError::Io(format!("Certificate revocation check failed: {e}")))?;
    }
    Ok(())
}
