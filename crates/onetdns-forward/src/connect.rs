use std::cell::Cell;
use std::collections::HashMap;
use std::hash::Hash;
use std::marker::PhantomData;
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::tcp::DeadlineTcp;
use onetdns_core::upstream;
use onetdns_tls::{client_handshake, ClientConfig, TlsConnection, TlsError};

use crate::socks5;
use crate::trust::{RevocationCheck, TlsCacheScope};
use crate::upstream::Endpoint;
use crate::ForwardError;

pub(crate) type TlsKey = (Endpoint, String, TlsCacheScope);

pub(crate) type UpstreamTcp = DeadlineTcp<upstream::Socket<TcpStream>>;

pub(crate) type Connected = (UpstreamTcp, TlsConnection, Duration);

pub(crate) enum TlsFailure {
    Tcp(ForwardError),
    Handshake(TlsError),
    Revoked(ForwardError),
}

type QuerySource = (Option<std::net::Ipv4Addr>, Option<std::net::Ipv6Addr>);

static QUERY_SRC: std::sync::LazyLock<onetdns_core::SnapshotCell<QuerySource>> =
    std::sync::LazyLock::new(|| onetdns_core::SnapshotCell::from_pointee((None, None)));

thread_local! {
    static TRIAL_SRC: Cell<Option<QuerySource>> = const { Cell::new(None) };
}

pub fn set_query_source(v4: Option<std::net::Ipv4Addr>, v6: Option<std::net::Ipv6Addr>) {
    QUERY_SRC.store(Arc::new((v4, v6)));
}

pub fn trial_query_source(
    v4: Option<std::net::Ipv4Addr>,
    v6: Option<std::net::Ipv6Addr>,
) -> TrialSource {
    TRIAL_SRC.set(Some((v4, v6)));
    TrialSource(PhantomData)
}

/// The raw pointer keeps the guard on the thread whose lookups it redirects.
pub struct TrialSource(PhantomData<*const ()>);

impl Drop for TrialSource {
    fn drop(&mut self) {
        TRIAL_SRC.set(None);
    }
}

fn query_source() -> QuerySource {
    TRIAL_SRC.get().unwrap_or_else(|| *QUERY_SRC.load())
}

/// Dropped when the source address changes: kept sockets go on sending from the old one.
pub(crate) struct SourcedPool<K, V> {
    from: Option<QuerySource>,
    connections: HashMap<K, V>,
}

impl<K, V> Default for SourcedPool<K, V> {
    fn default() -> Self {
        SourcedPool {
            from: None,
            connections: HashMap::new(),
        }
    }
}

impl<K: Hash + Eq, V> SourcedPool<K, V> {
    /// Once per query, or the pool could empty between storing a connection and using it.
    pub(crate) fn retire_moved(&mut self) {
        let now = query_source();
        if self.from != Some(now) {
            self.connections.clear();
            self.from = Some(now);
        }
    }
}

impl<K, V> std::ops::Deref for SourcedPool<K, V> {
    type Target = HashMap<K, V>;

    fn deref(&self) -> &HashMap<K, V> {
        &self.connections
    }
}

impl<K, V> std::ops::DerefMut for SourcedPool<K, V> {
    fn deref_mut(&mut self) -> &mut HashMap<K, V> {
        &mut self.connections
    }
}

fn pick_bind(
    upstream: SocketAddr,
    v4: Option<std::net::Ipv4Addr>,
    v6: Option<std::net::Ipv6Addr>,
) -> SocketAddr {
    if upstream.is_ipv4() {
        (v4.unwrap_or(std::net::Ipv4Addr::UNSPECIFIED), 0).into()
    } else {
        (v6.unwrap_or(std::net::Ipv6Addr::UNSPECIFIED), 0).into()
    }
}

pub fn outgoing_bind(upstream: SocketAddr) -> SocketAddr {
    let (v4, v6) = query_source();
    pick_bind(upstream, v4, v6)
}

/// `DeadlineTcp::connect` picks no source address and would ignore `query_source`.
pub(crate) fn connect_upstream(
    addr: SocketAddr,
    deadline: Instant,
) -> std::io::Result<UpstreamTcp> {
    let stream = upstream::start_connect(addr, outgoing_bind(addr))?;
    // With Nagle on, a query written while another is unacknowledged waits for a delayed ACK.
    let _ = stream.set_nodelay(true);
    DeadlineTcp::connecting(stream, deadline)
}

/// The revocation check runs before anything is sent. The time is TCP's, about a round trip.
pub(crate) fn connect_tls(
    endpoint: &Endpoint,
    cfg: ClientConfig,
    deadline: Instant,
) -> Result<Connected, TlsFailure> {
    let started = Instant::now();
    let mut tcp = match endpoint {
        Endpoint::Direct(addr) => connect_upstream(*addr, deadline).map_err(ForwardError::from),
        Endpoint::Socks5 { proxy, host, port } => socks5::connect(proxy, host, *port, deadline),
    }
    .map_err(TlsFailure::Tcp)?;
    let rtt = started.elapsed();
    let server_name = cfg.server_name.clone();
    let mut tls = client_handshake(&mut tcp, cfg).map_err(TlsFailure::Handshake)?;
    if !tls.is_resumed() {
        RevocationCheck::current()
            .run(tls.verified_chain(), &server_name)
            .inspect_err(|_| tls.reject_peer_certificate(&mut tcp))
            .map_err(TlsFailure::Revoked)?;
    }
    Ok((tcp, tls, rtt))
}

#[cfg(test)]
#[path = "../tests/unit/connect.rs"]
mod tests;
