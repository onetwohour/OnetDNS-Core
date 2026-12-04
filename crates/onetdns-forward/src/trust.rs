//! Trust in TLS upstreams: the system roots, the revocation hook run after each handshake, and the
//! scope that ties cached connections to both.

use std::sync::{Arc, OnceLock};

use onetdns_tls::TrustStore;

use crate::ForwardError;

/// Read once and shared by every TLS upstream.
pub(crate) fn system_trust() -> Arc<TrustStore> {
    static S: OnceLock<Arc<TrustStore>> = OnceLock::new();
    S.get_or_init(|| Arc::new(TrustStore::system())).clone()
}

type RevocationHook = Arc<dyn Fn(&[onetdns_tls::X509], &str) -> Result<(), String> + Send + Sync>;

/// Ties the connection cache to the trust store and revocation policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct TlsCacheScope {
    /// Identifies the trust store contents.
    trust: [u8; 32],
    /// Bumped whenever the revocation hook changes.
    revocation_generation: u64,
}

struct RevocationPolicy {
    hook: Option<RevocationHook>,
    generation: u64,
}

/// Per thread in tests, so a hook one test installs does not reach the exchanges of tests running
/// beside it.
fn with_revocation_policy<R>(f: impl FnOnce(&mut RevocationPolicy) -> R) -> R {
    const UNSET: RevocationPolicy = RevocationPolicy {
        hook: None,
        generation: 0,
    };
    #[cfg(not(test))]
    {
        static POLICY: std::sync::Mutex<RevocationPolicy> = std::sync::Mutex::new(UNSET);
        f(&mut POLICY.lock().unwrap_or_else(|error| error.into_inner()))
    }
    #[cfg(test)]
    {
        thread_local! {
            static POLICY: std::cell::RefCell<RevocationPolicy> =
                const { std::cell::RefCell::new(UNSET) };
        }
        POLICY.with(|policy| f(&mut policy.borrow_mut()))
    }
}

pub(crate) fn tls_cache_scope(trust: &TrustStore) -> TlsCacheScope {
    TlsCacheScope {
        trust: trust.cache_key(),
        revocation_generation: with_revocation_policy(|policy| {
            policy.hook.as_ref().map_or(0, |_| policy.generation)
        }),
    }
}

/// Runs right after the TLS handshake, before a query is sent, so no query goes to an upstream with
/// a revoked certificate. The hook gets the verified chain, where the certificate after the leaf is
/// the leaf's issuer.
pub fn set_revocation_hook(
    f: Box<dyn Fn(&[onetdns_tls::X509], &str) -> Result<(), String> + Send + Sync>,
) {
    with_revocation_policy(|policy| {
        policy.generation = policy
            .generation
            .checked_add(1)
            .expect("Revocation policy generations exhausted");
        policy.hook = Some(Arc::from(f));
    });
}

pub fn clear_revocation_hook() {
    with_revocation_policy(|policy| {
        policy.generation = policy
            .generation
            .checked_add(1)
            .expect("Revocation policy generations exhausted");
        policy.hook = None;
    });
}

/// Passes when no hook is installed: revocation checking is optional and enforced only when on.
pub(crate) fn check_revocation(
    verified_chain: &[onetdns_tls::X509],
    host: &str,
) -> Result<(), ForwardError> {
    let hook = with_revocation_policy(|policy| policy.hook.clone());
    if let Some(hook) = hook {
        hook(verified_chain, host)
            .map_err(|e| ForwardError::Io(format!("Certificate revocation check failed: {e}")))?;
    }
    Ok(())
}
