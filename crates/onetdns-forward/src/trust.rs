use std::sync::mpsc::{sync_channel, Receiver, TryRecvError};
use std::sync::{Arc, Mutex};

use onetdns_core::poll::{pipe, Pipe};
use onetdns_core::MutexExt;
use onetdns_tls::{ClientConfig, KeyExchangePolicy, TlsSession, TrustStore, X509};

use crate::ForwardError;

type RevocationHook = Arc<dyn Fn(&[X509], &str) -> Result<(), String> + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct TlsCacheScope {
    trust: [u8; 32],
    revocation_generation: u64,
    key_exchange: KeyExchangePolicy,
}

impl TlsCacheScope {
    /// 0-RTT stays off: an on-path attacker could replay it, and it has no forward secrecy.
    pub(crate) fn client_config(
        self,
        host: &str,
        alpn: &[u8],
        trust: &Arc<TrustStore>,
        session: Option<TlsSession>,
    ) -> ClientConfig {
        ClientConfig {
            server_name: host.to_string(),
            roots: Some(trust.clone()),
            alpn: vec![alpn.to_vec()],
            session,
            enable_early_data: false,
            key_exchange: self.key_exchange,
            ..Default::default()
        }
    }

    pub(crate) fn clearance(self, host: &Arc<str>) -> Clearance {
        if self.revocation_generation == 0 {
            Clearance::Given
        } else {
            Clearance::Owed(RevocationCheck::current(), host.clone())
        }
    }
}

/// A resumed connection skips the certificate, so a session belongs to its policy.
#[derive(Default)]
pub(crate) struct Resumption(Mutex<Option<(TlsCacheScope, TlsSession)>>);

impl Resumption {
    pub(crate) fn session(&self, scope: TlsCacheScope) -> Option<TlsSession> {
        let kept = self.0.lock_recover();
        let (of, session) = kept.as_ref()?;
        (*of == scope).then(|| session.clone())
    }

    pub(crate) fn keep(&self, scope: TlsCacheScope, session: TlsSession) {
        *self.0.lock_recover() = Some((scope, session));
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

/// The certificate after the leaf is the leaf's issuer.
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

pub fn set_key_exchange_policy(key_exchange: KeyExchangePolicy) {
    change_policy(|policy| Policy {
        key_exchange,
        ..policy.clone()
    });
}

pub(crate) struct RevocationCheck(Option<RevocationHook>);

impl RevocationCheck {
    pub(crate) fn current() -> Self {
        RevocationCheck(read_policy(|policy| policy.revocation.clone()))
    }

    pub(crate) fn run(&self, verified_chain: &[X509], host: &str) -> Result<(), ForwardError> {
        if let Some(hook) = &self.0 {
            hook(verified_chain, host).map_err(|e| {
                ForwardError::Certificate(format!("Certificate revocation check failed: {e}"))
            })?;
        }
        Ok(())
    }

    /// On a thread of its own, as the check may wait on the network.
    fn start(self, verified_chain: &[X509], host: Arc<str>) -> Result<Checking, ForwardError> {
        let (done, running) = pipe()?;
        let (tell, verdict) = sync_channel(1);
        let chain = verified_chain.to_vec();
        std::thread::Builder::new()
            .name("revocation-check".into())
            .spawn(move || {
                let _ = tell.send(self.run(&chain, &host));
                drop(running);
            })?;
        Ok(Checking { done, verdict })
    }
}

pub(crate) enum Clearance {
    Owed(RevocationCheck, Arc<str>),
    Checking(Checking),
    Given,
    Refused,
}

pub(crate) struct Checking {
    done: Pipe,
    verdict: Receiver<Result<(), ForwardError>>,
}

impl Clearance {
    /// A resumed connection shows no certificate; the one its ticket came from was checked.
    pub(crate) fn settle(
        &mut self,
        resumed: bool,
        verified_chain: &[X509],
    ) -> Result<bool, ForwardError> {
        let refused = |why: &str| Err(ForwardError::Certificate(why.into()));
        *self = match std::mem::replace(self, Clearance::Refused) {
            Clearance::Owed(check, host) if !resumed => {
                Clearance::Checking(check.start(verified_chain, host)?)
            }
            Clearance::Checking(checking) => match checking.verdict.try_recv() {
                Ok(verdict) => verdict.map(|()| Clearance::Given)?,
                Err(TryRecvError::Empty) => Clearance::Checking(checking),
                Err(TryRecvError::Disconnected) => {
                    return refused("The certificate revocation check stopped");
                }
            },
            Clearance::Owed(..) | Clearance::Given => Clearance::Given,
            Clearance::Refused => return refused("The server's certificate was refused"),
        };
        Ok(self.is_given())
    }

    pub(crate) fn is_given(&self) -> bool {
        matches!(self, Clearance::Given)
    }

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
