use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::{Snapshot, SnapshotCell, Uptime};
use onetdns_http2::{H2Client, H2Error};
use onetdns_tls::{client_handshake, TlsStream, TrustStore};

use super::Landed;
use crate::connect::connect_upstream;
use crate::trust::{RevocationCheck, TlsCacheScope};
use crate::ForwardError;

/// Servers ask clients to fetch their keys once a day.
const KEPT_FOR: Duration = Duration::from_secs(24 * 60 * 60);

const RENEWED_WITHIN: Duration = Duration::from_secs(300);

/// Without a session, so the server cannot tell one fetch from another client's.
pub(crate) fn key_configs(
    (addr, server_name): (SocketAddr, &str),
    path: &str,
    trust: &Arc<TrustStore>,
    scope: TlsCacheScope,
    deadline: Instant,
) -> Result<Vec<u8>, ForwardError> {
    let cfg = scope.client_config(server_name, b"h2", trust, None);
    let mut tcp = connect_upstream(addr, deadline)?;
    let mut tls = client_handshake(&mut tcp, cfg).map_err(ForwardError::Tls)?;
    RevocationCheck::current()
        .run(tls.verified_chain(), server_name)
        .inspect_err(|_| tls.reject_peer_certificate(&mut tcp))?;
    let configs = H2Client::connect(TlsStream::new(tls, tcp))
        .and_then(|mut client| client.key_configs(server_name, path));
    configs.map_err(|error| match error {
        H2Error::BadStatus(status) => ForwardError::Io(format!("Key config status {status}")),
        H2Error::NoRoom => ForwardError::Busy,
        _ => ForwardError::Io("Could not fetch the key config".into()),
    })
}

pub(crate) struct Fetched<K> {
    key: K,
    renew_in: Duration,
    expires_in: Duration,
}

impl<K> Fetched<K> {
    pub(crate) fn expiring(key: K, expires_in: Duration, renew_in: Duration) -> Self {
        Self {
            key,
            renew_in,
            expires_in,
        }
    }

    pub(crate) fn daily(key: K) -> Self {
        Self {
            key,
            renew_in: KEPT_FOR / 2 + random_within(KEPT_FOR / 2),
            expires_in: Duration::MAX,
        }
    }
}

struct Held<K> {
    key: Arc<K>,
    scope: TlsCacheScope,
    expires_at: Uptime,
    tried_at: Uptime,
    renew_at: Uptime,
}

impl<K> Held<K> {
    fn usable_until(&self) -> Uptime {
        self.expires_at.min(self.tried_at + KEPT_FOR)
    }

    fn due_at(&self, renew_at: Uptime) -> Self {
        Held {
            key: self.key.clone(),
            renew_at,
            ..*self
        }
    }
}

pub(super) struct Keys<K>(SnapshotCell<Option<Held<K>>>);

impl<K> Default for Keys<K> {
    fn default() -> Self {
        Self(SnapshotCell::from_pointee(None))
    }
}

impl<K> Keys<K> {
    pub(super) fn current(&self, scope: TlsCacheScope) -> Option<Current<K>> {
        let held = self.0.load();
        let usable = |held: &Held<K>| held.scope == scope && Uptime::now() < held.usable_until();
        let usable = Option::as_ref(&held).is_some_and(usable);
        usable.then_some(Current(held))
    }

    pub(super) fn is_fresh(&self, scope: TlsCacheScope) -> bool {
        self.current(scope)
            .is_some_and(|current| Uptime::now() < current.held().renew_at)
    }

    pub(super) fn settle(
        &self,
        scope: TlsCacheScope,
        fetched: Result<Fetched<K>, ForwardError>,
    ) -> Landed {
        let now = Uptime::now();
        match fetched {
            Ok(fetched) => {
                self.0.store(Arc::new(Some(Held {
                    key: Arc::new(fetched.key),
                    scope,
                    expires_at: now + fetched.expires_in,
                    tried_at: now,
                    renew_at: now + fetched.renew_in,
                })));
                Ok(())
            }
            Err(error) => {
                let renew_at = now + random_within(RENEWED_WITHIN);
                self.0.update(|held| {
                    Some(Held {
                        tried_at: now,
                        ..held.as_ref()?.due_at(renew_at)
                    })
                });
                Err(error)
            }
        }
    }

    /// Never at once: a fetch right after a query would show the server who sent it.
    pub(super) fn renew_at(&self, used: &Current<K>) -> Uptime {
        let planned = Option::as_ref(&self.0.load()).map(|held| held.renew_at);
        planned
            .filter(|at| Uptime::now() < *at)
            .unwrap_or_else(|| self.renew_soon(used))
    }

    /// The earliest of many picks would drift to the start of the window, so the first one stands.
    pub(super) fn renew_soon(&self, used: &Current<K>) -> Uptime {
        let now = Uptime::now();
        let is_soon = |at: Uptime| now < at && at <= now + RENEWED_WITHIN;
        let owed =
            |held: &Held<K>| Arc::ptr_eq(&held.key, &used.held().key) && !is_soon(held.renew_at);
        if Option::as_ref(&self.0.load()).is_some_and(owed) {
            let picked = now + random_within(RENEWED_WITHIN);
            self.0.update(|held| {
                let held = held.as_ref()?;
                Some(held.due_at(if owed(held) { picked } else { held.renew_at }))
            });
        }
        Option::as_ref(&self.0.load()).map_or(now, |held| held.renew_at)
    }
}

pub(super) struct Current<K>(Snapshot<Option<Held<K>>>);

impl<K> Current<K> {
    fn held(&self) -> &Held<K> {
        Option::as_ref(&self.0).expect("only a held key is current")
    }

    pub(super) fn key(&self) -> &K {
        &self.held().key
    }
}

fn random_within(span: Duration) -> Duration {
    let draw = u32::from_le_bytes(onetdns_core::rng::random_array());
    span.mul_f64(f64::from(draw) / f64::from(u32::MAX))
}

#[cfg(test)]
#[path = "../../tests/unit/sealed/keys.rs"]
mod tests;
