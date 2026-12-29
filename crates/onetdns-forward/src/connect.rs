//! Outgoing connections: the source address a query leaves from, TCP to an upstream directly or
//! through SOCKS5, and TLS over that TCP.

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
use crate::{io_err, ForwardError};

/// What kept TLS connections and sessions are found by: where a connection goes and the policy it
/// is made under.
pub(crate) type TlsKey = (Endpoint, String, TlsCacheScope);

/// TCP to an upstream, read and written within a deadline.
pub(crate) type UpstreamTcp = DeadlineTcp<upstream::Socket<TcpStream>>;

/// A connection [`connect_tls`] made: TCP to the upstream, TLS over it, and how long TCP took to
/// connect.
pub(crate) type Connected = (UpstreamTcp, TlsConnection, Duration);

/// Where making a TLS connection to an upstream failed.
pub(crate) enum TlsFailure {
    Tcp(ForwardError),
    Handshake(TlsError),
    /// The revocation check refused the certificate.
    Revoked(ForwardError),
}

type QuerySource = (Option<std::net::Ipv4Addr>, Option<std::net::Ipv6Addr>);

/// Source addresses for upstream sockets, from config.
static QUERY_SRC: std::sync::LazyLock<onetdns_core::SnapshotCell<QuerySource>> =
    std::sync::LazyLock::new(|| onetdns_core::SnapshotCell::from_pointee((None, None)));

thread_local! {
    /// The source of a config this thread prepares, which its lookups leave from.
    static TRIAL_SRC: Cell<Option<QuerySource>> = const { Cell::new(None) };
}

/// Pins the route on multihomed hosts.
pub fn set_query_source(v4: Option<std::net::Ipv4Addr>, v6: Option<std::net::Ipv6Addr>) {
    QUERY_SRC.store(Arc::new((v4, v6)));
}

/// Sends this thread's lookups from `v4` and `v6` until the guard drops, while every other thread
/// keeps the running source: a config being prepared may still be refused.
pub fn trial_query_source(
    v4: Option<std::net::Ipv4Addr>,
    v6: Option<std::net::Ipv6Addr>,
) -> TrialSource {
    TRIAL_SRC.set(Some((v4, v6)));
    TrialSource(PhantomData)
}

/// Bound to the thread whose lookups it redirects.
pub struct TrialSource(PhantomData<*const ()>);

impl Drop for TrialSource {
    fn drop(&mut self) {
        TRIAL_SRC.set(None);
    }
}

fn query_source() -> QuerySource {
    TRIAL_SRC.get().unwrap_or_else(|| *QUERY_SRC.load())
}

/// A thread's kept connections, one per configured upstream; their sockets hold places that
/// [`upstream::limit`] counts. They are dropped together once a new connection would leave from
/// another source address, after the source changed or around preparing a config: a kept one
/// would go on sending from the old address.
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
    /// Checked once per query: checking on each access could empty the pool between storing a
    /// connection and using it.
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

/// Matches the destination's family; port 0.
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

/// All TCP connections in this crate go through here: DeadlineTcp::connect picks no source address
/// and would ignore query_source.
pub(crate) fn connect_upstream(
    addr: SocketAddr,
    deadline: Instant,
) -> std::io::Result<UpstreamTcp> {
    let left = onetdns_core::tcp::time_left(deadline)?;
    let stream = upstream::connect(addr, outgoing_bind(addr), left)?;
    // With Nagle on, a query written while the previous one is unacknowledged waits for the
    // server's delayed ACK.
    let _ = stream.set_nodelay(true);
    Ok(DeadlineTcp::new(stream, deadline))
}

/// TCP to `endpoint`, then the TLS handshake under `cfg`, then `revocation` on the chain it
/// verified, before anything is sent: the other order would send a query to a server whose
/// certificate is revoked. A certificate the check rejects is reported to the server with a fatal
/// alert, as when TLS rejects it. A resumed session carries no certificate; the one it came from
/// was checked.
///
/// Also how long TCP took to connect: about one round trip. Through a proxy this spans the tunnel
/// setup, which the proxy completes only after reaching the server, so it still approximates the
/// round trip to the server.
pub(crate) fn connect_tls(
    endpoint: &Endpoint,
    cfg: &ClientConfig,
    revocation: &RevocationCheck,
    deadline: Instant,
) -> Result<Connected, TlsFailure> {
    let started = Instant::now();
    let mut tcp = match endpoint {
        Endpoint::Direct(addr) => connect_upstream(*addr, deadline).map_err(io_err),
        Endpoint::Socks5 { proxy, host, port } => socks5::connect(proxy, host, *port, deadline),
    }
    .map_err(TlsFailure::Tcp)?;
    let rtt = started.elapsed();
    let mut tls = client_handshake(&mut tcp, cfg).map_err(TlsFailure::Handshake)?;
    if !tls.is_resumed() {
        revocation
            .run(tls.verified_chain(), &cfg.server_name)
            .inspect_err(|_| tls.reject_peer_certificate(&mut tcp))
            .map_err(TlsFailure::Revoked)?;
    }
    Ok((tcp, tls, rtt))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};

    #[test]
    fn upstream_connections_send_without_waiting_for_acks() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let stream = connect_upstream(
            listener.local_addr().unwrap(),
            Instant::now() + Duration::from_secs(3),
        )
        .unwrap();
        assert!(stream.get_ref().nodelay().unwrap());
    }

    #[test]
    /// A config on trial may still be refused, so only the preparing thread's lookups leave from
    /// its address.
    fn a_trial_source_stays_on_its_thread() {
        let upstream: SocketAddr = "192.0.2.1:853".parse().unwrap();
        let running = outgoing_bind(upstream);
        let trial = trial_query_source(Some(Ipv4Addr::new(127, 0, 0, 2)), None);
        assert_eq!(outgoing_bind(upstream), "127.0.0.2:0".parse().unwrap());
        let elsewhere = std::thread::spawn(move || outgoing_bind(upstream))
            .join()
            .unwrap();
        assert_eq!(
            elsewhere, running,
            "준비 중인 주소로 다른 스레드의 질의가 나갑니다"
        );
        drop(trial);
        assert_eq!(outgoing_bind(upstream), running);
    }

    #[test]
    fn kept_connections_go_when_the_source_moves() {
        let mut pool: SourcedPool<u8, u8> = SourcedPool::default();
        pool.retire_moved();
        pool.insert(1, 1);
        pool.retire_moved();
        assert!(pool.contains_key(&1));
        let trial = trial_query_source(Some(Ipv4Addr::new(127, 0, 0, 2)), None);
        pool.retire_moved();
        assert!(pool.is_empty(), "옛 주소에서 연 연결을 다시 씁니다");
        pool.insert(2, 2);
        drop(trial);
        pool.retire_moved();
        assert!(pool.is_empty(), "준비 중이던 주소에서 연 연결이 남았습니다");
    }

    #[test]
    fn query_source_bind_selection() {
        let v4srv: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let v6srv: SocketAddr = "[2001:4860:4860::8888]:53".parse().unwrap();

        assert_eq!(pick_bind(v4srv, None, None).ip(), Ipv4Addr::UNSPECIFIED);
        assert_eq!(pick_bind(v6srv, None, None).ip(), Ipv6Addr::UNSPECIFIED);

        let s4 = Ipv4Addr::new(10, 1, 2, 3);
        assert_eq!(pick_bind(v4srv, Some(s4), None).ip(), s4);

        assert_eq!(pick_bind(v6srv, Some(s4), None).ip(), Ipv6Addr::UNSPECIFIED);

        assert_eq!(pick_bind(v4srv, Some(s4), None).port(), 0);
    }
}
