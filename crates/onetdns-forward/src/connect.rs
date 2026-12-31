use std::cell::Cell;
use std::marker::PhantomData;
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use onetdns_core::tcp::DeadlineTcp;
use onetdns_core::{upstream, MutexExt};
use onetdns_tls::{client_handshake, ClientConfig, TlsConnection, TlsError};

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

static QUERY_SRC: Mutex<QuerySource> = Mutex::new((None, None));
static CHANGES: AtomicU64 = AtomicU64::new(0);

thread_local! {
    /// As of how many changes, so a query takes no lock.
    static SEEN_SRC: Cell<(u64, QuerySource)> = const { Cell::new((0, (None, None))) };
    static TRIAL_SRC: Cell<Option<QuerySource>> = const { Cell::new(None) };
}

pub fn set_query_source(v4: Option<std::net::Ipv4Addr>, v6: Option<std::net::Ipv6Addr>) {
    let mut source = QUERY_SRC.lock_recover();
    *source = (v4, v6);
    CHANGES.fetch_add(1, Ordering::Release);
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
    if let Some(source) = TRIAL_SRC.get() {
        return source;
    }
    let changes = CHANGES.load(Ordering::Acquire);
    let (seen, source) = SEEN_SRC.get();
    if seen == changes {
        return source;
    }
    let source = *QUERY_SRC.lock_recover();
    SEEN_SRC.set((changes, source));
    source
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
    addr: SocketAddr,
    cfg: ClientConfig,
    deadline: Instant,
) -> Result<Connected, TlsFailure> {
    let started = Instant::now();
    let mut tcp =
        connect_upstream(addr, deadline).map_err(|error| TlsFailure::Tcp(error.into()))?;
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
