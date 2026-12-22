//! Trust in TLS upstreams: the system roots, the revocation hook run after each handshake, the key
//! exchange policy, and the scope that ties cached connections to them.

use std::sync::{Arc, OnceLock};

use onetdns_tls::{KeyExchangePolicy, TrustStore};

use crate::ForwardError;

/// Read once and shared by every TLS upstream.
pub(crate) fn system_trust() -> &'static Arc<TrustStore> {
    static S: OnceLock<Arc<TrustStore>> = OnceLock::new();
    S.get_or_init(|| Arc::new(TrustStore::system()))
}

type RevocationHook = Arc<dyn Fn(&[onetdns_tls::X509], &str) -> Result<(), String> + Send + Sync>;

/// Ties the connection cache to the trust store and the policies a connection is made under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct TlsCacheScope {
    /// Identifies the trust store contents.
    trust: [u8; 32],
    /// Identifies the revocation hook; 0 when none is installed.
    revocation_generation: u64,
    key_exchange: KeyExchangePolicy,
}

impl TlsCacheScope {
    /// What a connection cached under this scope is made with.
    pub(crate) fn key_exchange(self) -> KeyExchangePolicy {
        self.key_exchange
    }

    /// Whether a connection made under this scope has its certificate checked for revocation.
    pub(crate) fn checks_revocation(self) -> bool {
        self.revocation_generation != 0
    }
}

#[derive(Clone)]
struct Policy {
    revocation: Option<RevocationHook>,
    revocation_generation: u64,
    key_exchange: KeyExchangePolicy,
}

const UNSET: Policy = Policy {
    revocation: None,
    revocation_generation: 0,
    key_exchange: KeyExchangePolicy::PreferHybrid,
};

/// Read for every connection and replaced only with the config, so a read takes no lock another
/// thread holds.
#[cfg(not(test))]
static POLICY: std::sync::LazyLock<onetdns_core::SnapshotCell<Policy>> =
    std::sync::LazyLock::new(|| onetdns_core::SnapshotCell::from_pointee(UNSET));

#[cfg(test)]
thread_local! {
    /// Per thread in tests, so a policy one test installs does not reach the exchanges of tests
    /// running beside it.
    static POLICY: std::cell::RefCell<Policy> = const { std::cell::RefCell::new(UNSET) };
}

fn read_policy<R>(f: impl FnOnce(&Policy) -> R) -> R {
    #[cfg(not(test))]
    return f(&POLICY.load());
    #[cfg(test)]
    POLICY.with(|policy| f(&policy.borrow()))
}

fn change_policy(f: impl FnOnce(&Policy) -> Policy) {
    #[cfg(not(test))]
    POLICY.update(f);
    #[cfg(test)]
    POLICY.with(|policy| {
        let next = f(&policy.borrow());
        *policy.borrow_mut() = next;
    });
}

/// Whether connections made now have their certificate checked for revocation.
pub(crate) fn checks_revocation() -> bool {
    read_policy(|policy| policy.revocation.is_some())
}

pub(crate) fn tls_cache_scope(trust: &TrustStore) -> TlsCacheScope {
    let trust = trust.cache_key();
    read_policy(|policy| TlsCacheScope {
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
    let hook: RevocationHook = Arc::from(f);
    change_policy(|policy| Policy {
        revocation: Some(hook),
        revocation_generation: next_generation(policy.revocation_generation),
        ..policy.clone()
    });
}

pub fn clear_revocation_hook() {
    change_policy(|policy| Policy {
        revocation: None,
        revocation_generation: next_generation(policy.revocation_generation),
        ..policy.clone()
    });
}

fn next_generation(generation: u64) -> u64 {
    generation
        .checked_add(1)
        .expect("Revocation policy generations exhausted")
}

/// Connections and tickets cached under another policy are not used again.
pub fn set_key_exchange_policy(key_exchange: KeyExchangePolicy) {
    change_policy(|policy| Policy {
        key_exchange,
        ..policy.clone()
    });
}

/// For a connection that is not cached; a cached one takes its scope's.
pub(crate) fn key_exchange_policy() -> KeyExchangePolicy {
    read_policy(|policy| policy.key_exchange)
}

pub(crate) fn check_revocation(
    verified_chain: &[onetdns_tls::X509],
    host: &str,
) -> Result<(), ForwardError> {
    RevocationCheck::current().run(verified_chain, host)
}

/// The revocation hook in force where a connection is decided on, so a thread that makes the
/// connection for it runs that hook rather than whatever its own read of the policy finds.
pub(crate) struct RevocationCheck(Option<RevocationHook>);

impl RevocationCheck {
    pub(crate) fn current() -> Self {
        RevocationCheck(read_policy(|policy| policy.revocation.clone()))
    }

    /// Passes when no hook is installed: revocation checking is optional and enforced only when on.
    pub(crate) fn run(
        &self,
        verified_chain: &[onetdns_tls::X509],
        host: &str,
    ) -> Result<(), ForwardError> {
        if let Some(hook) = &self.0 {
            hook(verified_chain, host).map_err(|e| {
                ForwardError::Io(format!("Certificate revocation check failed: {e}"))
            })?;
        }
        Ok(())
    }
}
