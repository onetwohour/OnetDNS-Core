//! Trust in TLS upstreams: the revocation hook run after each handshake, the key exchange policy,
//! and the scope that ties cached connections to them and to the trust store.

use std::sync::mpsc::{sync_channel, Receiver, TryRecvError};
use std::sync::Arc;

use onetdns_core::poll::{pipe, Pipe};
use onetdns_tls::{KeyExchangePolicy, TrustStore, X509};

use crate::ForwardError;

type RevocationHook = Arc<dyn Fn(&[X509], &str) -> Result<(), String> + Send + Sync>;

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

    /// What a server must still pass on a connection made under this scope.
    pub(crate) fn clearance(self) -> Clearance {
        if self.revocation_generation == 0 {
            Clearance::Given
        } else {
            Clearance::Owed(RevocationCheck::current())
        }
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

fn policy<R>(f: impl FnOnce(&onetdns_core::SnapshotCell<Policy>) -> R) -> R {
    #[cfg(not(test))]
    return f(&POLICY);
    #[cfg(test)]
    tests::POLICY.with(f)
}

fn read_policy<R>(f: impl FnOnce(&Policy) -> R) -> R {
    policy(|policy| f(&policy.load()))
}

fn change_policy(f: impl FnOnce(&Policy) -> Policy) {
    policy(|policy| policy.update(f));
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
pub fn set_revocation_hook(f: Box<dyn Fn(&[X509], &str) -> Result<(), String> + Send + Sync>) {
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

/// The revocation hook in force when a connection is made, which its certificate is checked with
/// whatever the policy is by then.
pub(crate) struct RevocationCheck(Option<RevocationHook>);

impl RevocationCheck {
    pub(crate) fn current() -> Self {
        RevocationCheck(read_policy(|policy| policy.revocation.clone()))
    }

    /// Passes when no hook is installed: revocation checking is optional and enforced only when on.
    pub(crate) fn run(&self, verified_chain: &[X509], host: &str) -> Result<(), ForwardError> {
        if let Some(hook) = &self.0 {
            hook(verified_chain, host).map_err(|e| {
                ForwardError::Io(format!("Certificate revocation check failed: {e}"))
            })?;
        }
        Ok(())
    }

    /// Runs on a thread of its own: the check may wait on the network.
    fn start(self, verified_chain: &[X509], host: &str) -> Result<Checking, ForwardError> {
        let (done, running) = pipe()?;
        let (tell, verdict) = sync_channel(1);
        let (chain, host) = (verified_chain.to_vec(), host.to_owned());
        std::thread::Builder::new()
            .name("revocation-check".into())
            .spawn(move || {
                let _ = tell.send(self.run(&chain, &host));
                drop(running);
            })?;
        Ok(Checking { done, verdict })
    }
}

/// Whether a server whose handshake is over may be asked.
pub(crate) enum Clearance {
    Owed(RevocationCheck),
    Checking(Checking),
    Given,
    Refused,
}

/// A revocation check running on another thread.
pub(crate) struct Checking {
    /// Readable once `verdict` has the outcome.
    done: Pipe,
    verdict: Receiver<Result<(), ForwardError>>,
}

impl Clearance {
    /// Whether the server may be asked. The first call starts the check. A `resumed` connection
    /// presents no certificate, and the one its ticket came from was checked.
    pub(crate) fn settle(
        &mut self,
        resumed: bool,
        verified_chain: &[X509],
        host: &str,
    ) -> Result<bool, ForwardError> {
        let refused = |why: &str| Err(ForwardError::Io(why.into()));
        *self = match std::mem::replace(self, Clearance::Refused) {
            Clearance::Owed(check) if !resumed => {
                Clearance::Checking(check.start(verified_chain, host)?)
            }
            Clearance::Checking(checking) => match checking.verdict.try_recv() {
                Ok(verdict) => verdict.map(|()| Clearance::Given)?,
                Err(TryRecvError::Empty) => Clearance::Checking(checking),
                Err(TryRecvError::Disconnected) => {
                    return refused("The certificate revocation check stopped");
                }
            },
            Clearance::Owed(_) | Clearance::Given => Clearance::Given,
            Clearance::Refused => return refused("The server's certificate was refused"),
        };
        Ok(self.is_given())
    }

    pub(crate) fn is_given(&self) -> bool {
        matches!(self, Clearance::Given)
    }

    /// What turns readable when a running check ends.
    pub(crate) fn checking(&self) -> Option<&Pipe> {
        match self {
            Clearance::Checking(checking) => Some(&checking.done),
            _ => None,
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/trust.rs"]
mod tests;
