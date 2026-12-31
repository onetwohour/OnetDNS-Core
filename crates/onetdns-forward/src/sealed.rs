mod keys;

use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use onetdns_core::flight::{FlightTable, Follower};
use onetdns_core::workers::{Closures, Pool};
use onetdns_core::Uptime;
use onetdns_proto::{Message, Question};
use onetdns_tls::TrustStore;

use crate::deadline::deadline_after;
use crate::trust::{tls_cache_scope, TlsCacheScope};
use crate::{answers, note_upstream_connect_failure, ForwardError};
pub(crate) use keys::{key_configs, Fetched};
use keys::{Current, Keys};

type Landed = Result<(), ForwardError>;

/// By the address of the sealer, which its fetch keeps alive.
type FetchKey = (usize, TlsCacheScope);

pub(crate) type KeyWait = Follower<FetchKey, Landed>;

static FETCHES: LazyLock<Arc<FlightTable<FetchKey, Landed>>> =
    LazyLock::new(|| Arc::new(FlightTable::new(|| Err(ForwardError::Busy))));

static FETCHERS: LazyLock<Arc<Pool<Closures>>> =
    LazyLock::new(|| Pool::new("forward-keys", Closures, usize::MAX));

pub(crate) trait Sealing: Send + Sync + 'static {
    type Key: Send + Sync + 'static;
    type Pending: 'static;

    const PROTOCOL: &'static str;

    /// Otherwise it is sent as 0, as RFC 8484 has it.
    const SENDS_ID: bool;

    fn server(&self) -> (SocketAddr, &str);

    fn fetch(
        &self,
        trust: &Arc<TrustStore>,
        scope: TlsCacheScope,
        deadline: Instant,
    ) -> Result<Fetched<Self::Key>, ForwardError>;

    fn seal(
        &self,
        key: &Self::Key,
        query: &[u8],
        over_udp: bool,
    ) -> Result<(Vec<u8>, Self::Pending), ForwardError>;

    fn open(
        &self,
        key: &Self::Key,
        pending: &Self::Pending,
        answer: &[u8],
    ) -> Result<Vec<u8>, ForwardError>;

    fn cut_short(&self, _pending: &Self::Pending) {}

    fn shows_another_key(_status: u16) -> bool {
        false
    }
}

pub(crate) trait Sealer: Send + Sync {
    fn seal(
        self: Arc<Self>,
        query: &[u8],
        over_udp: bool,
        trust: &TrustStore,
    ) -> Result<Option<Box<dyn Sealed>>, ForwardError>;

    fn fetch(self: Arc<Self>, trust: &Arc<TrustStore>, timeout: Duration) -> KeyWait;
}

pub(crate) trait Sealed {
    fn packet(&self) -> &[u8];

    fn drop_packet(&mut self);

    fn open(&self, question: &Question, answer: &[u8]) -> Result<Message, ForwardError>;

    fn cut_short(&self);

    fn refused(&self, status: u16) -> ForwardError;

    fn renew_at(&self) -> Uptime;
}

pub(crate) struct Keeper<S: Sealing> {
    server: S,
    keys: Keys<S::Key>,
}

impl<S: Sealing> Keeper<S> {
    pub(crate) fn new(server: S) -> Arc<Self> {
        Arc::new(Self {
            server,
            keys: Keys::default(),
        })
    }

    fn fetch_now(
        &self,
        trust: &Arc<TrustStore>,
        scope: TlsCacheScope,
        timeout: Duration,
    ) -> Landed {
        let fetched = self
            .server
            .fetch(trust, scope, deadline_after(timeout))
            .inspect_err(|error| {
                let (addr, name) = self.server.server();
                note_upstream_connect_failure(S::PROTOCOL, addr, name, error);
            });
        self.keys.settle(scope, fetched)
    }
}

impl<S: Sealing> Sealer for Keeper<S> {
    fn seal(
        self: Arc<Self>,
        query: &[u8],
        over_udp: bool,
        trust: &TrustStore,
    ) -> Result<Option<Box<dyn Sealed>>, ForwardError> {
        let Some(current) = self.keys.current(tls_cache_scope(trust)) else {
            return Ok(None);
        };
        let mut query = Cow::Borrowed(query);
        if !S::SENDS_ID {
            if let Some(id) = query.to_mut().get_mut(..2) {
                id.fill(0);
            }
        }
        let id = *query.first_chunk().ok_or(ForwardError::BadResponse)?;
        let (packet, pending) = self.server.seal(current.key(), &query, over_udp)?;
        Ok(Some(Box::new(Asked {
            keeper: self,
            current,
            packet,
            pending,
            id: u16::from_be_bytes(id),
        })))
    }

    fn fetch(self: Arc<Self>, trust: &Arc<TrustStore>, timeout: Duration) -> KeyWait {
        let scope = tls_cache_scope(trust);
        let key = (Arc::as_ptr(&self) as usize, scope);
        let (wait, leader) = FETCHES.follow(FETCHES.hashed(key), Instant::now());
        let Some(leader) = leader else {
            return wait;
        };
        // One may have landed since the caller looked.
        if self.keys.is_fresh(scope) {
            leader.finish(&Ok(()));
            return wait;
        }
        let trust = trust.clone();
        // A refused job drops the leader, which fails those who wait.
        let _ = FETCHERS.submit(Box::new(move || {
            leader.finish(&self.fetch_now(&trust, scope, timeout));
        }));
        wait
    }
}

struct Asked<S: Sealing> {
    keeper: Arc<Keeper<S>>,
    current: Current<S::Key>,
    packet: Vec<u8>,
    pending: S::Pending,
    id: u16,
}

impl<S: Sealing> Sealed for Asked<S> {
    fn packet(&self) -> &[u8] {
        &self.packet
    }

    fn drop_packet(&mut self) {
        self.packet = Vec::new();
    }

    fn open(&self, question: &Question, answer: &[u8]) -> Result<Message, ForwardError> {
        let server = &self.keeper.server;
        let opened = server.open(self.current.key(), &self.pending, answer)?;
        Message::parse(&opened)
            .ok()
            .filter(|answer| answers(question, answer, Some(self.id)))
            .ok_or(ForwardError::BadResponse)
    }

    fn cut_short(&self) {
        self.keeper.server.cut_short(&self.pending);
    }

    fn refused(&self, status: u16) -> ForwardError {
        let changed = S::shows_another_key(status);
        if changed {
            self.keeper.keys.renew_soon(&self.current);
        }
        let hint = if changed {
            "; its key may have changed"
        } else {
            ""
        };
        ForwardError::Io(format!("{} status {status}{hint}", S::PROTOCOL))
    }

    fn renew_at(&self) -> Uptime {
        self.keeper.keys.renew_at(&self.current)
    }
}

#[cfg(test)]
#[path = "../tests/unit/sealed.rs"]
mod tests;
