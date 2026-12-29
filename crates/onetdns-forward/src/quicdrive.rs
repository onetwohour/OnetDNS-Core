use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use onetdns_core::udp::RecvWait;
use onetdns_proto::Message;
use onetdns_quic::params::TransportParams;
use onetdns_quic::{Connection, DoqClient, H3Client, QuicError};
use onetdns_tls::{ClientConfig, TlsSession, TrustStore};

use crate::connect::outgoing_bind;
use crate::trust::TlsCacheScope;
use crate::{age_answer, io_err, validate_response, ForwardError};

const POLL: Duration = Duration::from_millis(200);

/// Datagrams read from a non-blocking socket per call, so a flood cannot hold the caller; poll
/// reports the socket again while more wait.
pub(crate) const READS_PER_PUMP: usize = 64;

/// Keyed by address, server name, ALPN, and security policy; shared across workers.
static SESSIONS: Mutex<Option<HashMap<(SocketAddr, String, Vec<u8>, TlsCacheScope), TlsSession>>> =
    Mutex::new(None);

pub(crate) fn cached_session(
    addr: SocketAddr,
    server_name: &str,
    alpn: &[u8],
    scope: TlsCacheScope,
) -> Option<TlsSession> {
    let mut guard = SESSIONS.lock().ok()?;
    let map = guard.as_mut()?;
    let key = (addr, server_name.to_string(), alpn.to_vec(), scope);
    let now_ms = onetdns_core::unix_now_ms();
    if map.get(&key).is_some_and(|s| !s.is_fresh(now_ms)) {
        map.remove(&key);
        return None;
    }
    map.get(&key).cloned()
}

/// Drops expired tickets, so those of upstreams a reload removed do not stay.
fn cache_session(
    map: &mut HashMap<(SocketAddr, String, Vec<u8>, TlsCacheScope), TlsSession>,
    key: (SocketAddr, String, Vec<u8>, TlsCacheScope),
    session: TlsSession,
    now_ms: u64,
) {
    map.retain(|_, cached| cached.is_fresh(now_ms));
    map.insert(key, session);
}

/// Filed under `scope`, the policy the connection was made under: a resumed connection presents no
/// certificate, so a ticket from one made under another policy would skip that policy's checks.
pub(crate) fn harvest_sessions(
    conn: &mut Connection,
    addr: SocketAddr,
    server_name: &str,
    alpn: &[u8],
    scope: TlsCacheScope,
) {
    let Some(session) = conn.take_new_session() else {
        return;
    };
    if let Ok(mut guard) = SESSIONS.lock() {
        cache_session(
            guard.get_or_insert_with(HashMap::new),
            (addr, server_name.to_string(), alpn.to_vec(), scope),
            session,
            onetdns_core::unix_now_ms(),
        );
    }
}

/// Drives a QUIC state machine built without sockets. onetdns-quic is sans-IO and cannot send or
/// receive datagrams itself; this trait connects its DoQ and DoH3 clients to a real socket.
pub(crate) trait QuicDriven {
    /// Takes a datagram in, with what the protocol above QUIC does with it.
    fn recv_datagram(&mut self, dg: &mut [u8]) -> Result<(), QuicError>;
    fn conn(&self) -> &Connection;
    fn conn_mut(&mut self) -> &mut Connection;
}

impl QuicDriven for DoqClient {
    fn recv_datagram(&mut self, dg: &mut [u8]) -> Result<(), QuicError> {
        self.conn_mut().recv_datagram(dg)
    }
    fn conn(&self) -> &Connection {
        DoqClient::conn(self)
    }
    fn conn_mut(&mut self) -> &mut Connection {
        DoqClient::conn_mut(self)
    }
}

impl QuicDriven for H3Client {
    fn recv_datagram(&mut self, dg: &mut [u8]) -> Result<(), QuicError> {
        H3Client::recv_datagram(self, dg)
    }
    fn conn(&self) -> &Connection {
        H3Client::conn(self)
    }
    fn conn_mut(&mut self) -> &mut Connection {
        H3Client::conn_mut(self)
    }
}

/// A DoQ or DoH3 answer: a DNS message that answers `request`, with the ID 0 the query went out
/// with, and TTLs short of the `age` an HTTP cache gave it.
pub(crate) fn read_answer(
    body: &[u8],
    request: &Message,
    age: u32,
) -> Result<Message, ForwardError> {
    let mut answer = Message::parse(body).map_err(|_| ForwardError::BadResponse)?;
    validate_response(request, &answer, Some(0))?;
    age_answer(&mut answer, age);
    Ok(answer)
}

/// Three PTOs: RFC 9000 lets an idle connection end after that, and RFC 9002 calls losses that long
/// persistent congestion.
pub(crate) fn silence_limit_ms(base_pto_ms: u64) -> u64 {
    base_pto_ms.saturating_mul(3)
}

/// While a query waits on `conn`, tells a server slow to answer from one that is gone; false once
/// it is gone. Silence counts from the connection's last activity. A server that has acknowledged
/// everything is alive, and once quiet for a third of the silence limit it gets a PING to
/// acknowledge. One silent for the whole limit while a packet of ours waits for acknowledgment is
/// gone. A live server is waited for until the query's deadline.
pub(crate) fn check_liveness(conn: &mut Connection, now_ms: u64) -> bool {
    if liveness_due_ms(conn).is_none_or(|due| now_ms < due) {
        return true;
    }
    if conn.bytes_in_flight() > 0 {
        return false;
    }
    conn.ping();
    true
}

/// When `check_liveness` next has work, on the connection's clock. None while everything is
/// acknowledged and the connection cannot carry a PING yet.
pub(crate) fn liveness_due_ms(conn: &Connection) -> Option<u64> {
    let limit = silence_limit_ms(conn.base_pto_ms());
    let quiet = if conn.bytes_in_flight() > 0 {
        limit
    } else if conn.can_send_app() {
        limit / 3
    } else {
        return None;
    };
    Some(conn.last_activity_ms().saturating_add(quiet))
}

/// A predictable connection ID lets an off-path attacker impersonate the connection.
pub(crate) fn random_cid() -> Vec<u8> {
    let mut cid = [0u8; 8];
    onetdns_tls::sys::fill_random(&mut cid);
    cid.to_vec()
}

/// Resumes when a session ticket exists, only with PSK-DHE, so forward secrecy holds.
///
/// 0-RTT stays off. With it on, DoQ and DoH3 queries would go out as early data without forward
/// secrecy: an on-path attacker could record and replay them, and a ticket key leaked later would
/// reveal which names were asked. DoH3 uses POST, the form RFC 8470 warns about. Opportunistic
/// encryption sends early data over DoQ under its own config; for configured upstreams this value
/// is what keeps it off.
pub(crate) fn client_tls_config(
    addr: SocketAddr,
    server_name: &str,
    alpn: &[u8],
    trust: &TrustStore,
    scope: TlsCacheScope,
) -> ClientConfig {
    ClientConfig {
        server_name: server_name.to_string(),
        verify_name: true,
        roots: Some(trust.clone()),
        alpn: vec![alpn.to_vec()],
        session: cached_session(addr, server_name, alpn, scope),
        enable_early_data: false,
        key_exchange: scope.key_exchange(),
        ..Default::default()
    }
}

/// A connected QUIC socket and the receive limit set on it. Receives must wait with this limit;
/// relying on the socket's own receive timeout drops datagrams arriving at the moment it fires on
/// Windows.
pub(crate) struct QuicSocket {
    sock: onetdns_core::upstream::Socket<UdpSocket>,
    /// None for a non-blocking socket, which its owner waits on with poll and reads with
    /// `try_recv`.
    wait: Option<RecvWait>,
    /// Each datagram sent is built here.
    out: Vec<u8>,
}

impl QuicSocket {
    pub(crate) fn socket(&self) -> &UdpSocket {
        &self.sock
    }

    /// A datagram without waiting, from a non-blocking socket; None when there is none.
    pub(crate) fn try_recv(&self, buf: &mut [u8]) -> std::io::Result<Option<usize>> {
        loop {
            match self.sock.recv(buf) {
                Ok(n) => return Ok(Some(n)),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(None),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }

    fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.wait {
            Some(wait) => wait.recv(&self.sock, buf),
            None => {
                if !onetdns_core::poll::readable(&self.sock, POLL)? {
                    return Err(std::io::ErrorKind::TimedOut.into());
                }
                self.sock.recv(buf)
            }
        }
    }
}

/// Made under the policy `scope` names, and resumed when that policy has a session ticket for the
/// server.
pub(crate) fn new_client_connection(
    addr: SocketAddr,
    server_name: &str,
    alpn: &[u8],
    peer_uni_streams: u64,
    read_timeout: Option<Duration>,
    trust: &TrustStore,
    scope: TlsCacheScope,
) -> Result<(QuicSocket, Connection), ForwardError> {
    let cfg = client_tls_config(addr, server_name, alpn, trust, scope);
    open_client_connection(
        addr,
        outgoing_bind(addr),
        cfg,
        peer_uni_streams,
        read_timeout,
    )
}

/// `peer_uni_streams` is what the protocol lets the server open. `read_timeout` None leaves the
/// socket non-blocking.
pub(crate) fn open_client_connection(
    addr: SocketAddr,
    bind: SocketAddr,
    cfg: ClientConfig,
    peer_uni_streams: u64,
    read_timeout: Option<Duration>,
) -> Result<(QuicSocket, Connection), ForwardError> {
    let sock = onetdns_core::upstream::udp(bind).map_err(io_err)?;
    sock.connect(addr).map_err(io_err)?;
    let wait = match read_timeout {
        Some(timeout) => {
            let wait = RecvWait::new(timeout.min(POLL));
            wait.install(&sock).map_err(io_err)?;
            Some(wait)
        }
        None => {
            sock.set_nonblocking(true).map_err(io_err)?;
            None
        }
    };

    let transport = TransportParams {
        initial_max_streams_uni: peer_uni_streams,
        ..TransportParams::client_defaults()
    };
    let conn = Connection::new_client(cfg, random_cid(), random_cid(), transport)
        .map_err(|_| ForwardError::Io("Could not create QUIC client".into()))?;
    let sock = QuicSocket {
        sock,
        wait,
        out: Vec::new(),
    };
    Ok((sock, conn))
}

/// Once per connection, right after the handshake, shared by DoQ and DoH3. A rejection closes with
/// CRYPTO_ERROR, as when TLS rejects a certificate.
pub(crate) fn check_peer_revocation(
    conn: &mut Connection,
    server_name: &str,
    checked: &mut bool,
) -> Result<(), ForwardError> {
    if *checked || !conn.is_handshake_complete() {
        return Ok(());
    }
    let chain = conn.verified_chain();
    if !chain.is_empty() {
        if let Err(error) = crate::trust::check_revocation(chain, server_name) {
            conn.reject_peer_certificate("Certificate revocation check failed");
            return Err(error);
        }
    }
    *checked = true;
    Ok(())
}

/// A non-blocking socket with a full send buffer drops the datagram, as the network might; loss
/// recovery sends it again.
pub(crate) fn flush_out<D: QuicDriven>(
    sock: &mut QuicSocket,
    d: &mut D,
) -> Result<(), ForwardError> {
    while d.conn_mut().next_datagram(&mut sock.out) {
        match sock.sock.send(&sock.out) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(io_err(e)),
        }
    }
    Ok(())
}

/// Receives one datagram into the state, at the time it arrived on the connection's clock, which
/// starts at `created`. A connection error there queues a close frame and closes the state; the
/// frame goes out when the owning DoqConn or Doh3Conn is dropped. True when a datagram arrived,
/// false when nothing came within the receive limit.
pub(crate) fn recv_once<D: QuicDriven>(
    sock: &QuicSocket,
    d: &mut D,
    created: Instant,
    buf: &mut [u8],
) -> Result<bool, ForwardError> {
    use std::io::ErrorKind;
    match sock.recv(buf) {
        Ok(n) => {
            d.conn_mut().set_now(created.elapsed().as_millis() as u64);
            feed(d, &mut buf[..n])?;
            Ok(true)
        }
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Ok(false),
        Err(e) => Err(io_err(e)),
    }
}

/// A connection error queues a close frame and closes the state, as in `recv_once`. Packets are
/// opened in place, so `datagram` is left changed.
pub(crate) fn feed<D: QuicDriven>(d: &mut D, datagram: &mut [u8]) -> Result<(), ForwardError> {
    d.recv_datagram(datagram)
        .map_err(|error| ForwardError::Io(format!("Could not process QUIC datagram: {error}")))
}

pub(crate) fn handshake_failed(conn: &Connection) -> ForwardError {
    let detail = conn
        .close_detail()
        .unwrap_or_else(|| "Closed without a reason".into());
    ForwardError::Io(format!("QUIC handshake failed: {detail}"))
}

/// Ends at the deadline or when the connection closes. A peer that answers without progress is cut
/// off by the deadline too.
pub(crate) fn pump_handshake<D: QuicDriven>(
    sock: &mut QuicSocket,
    d: &mut D,
    created: Instant,
    deadline: Instant,
) -> Result<(), ForwardError> {
    let mut buf = [0u8; onetdns_quic::MAX_RECV_UDP_PAYLOAD as usize];
    let clock = || created.elapsed().as_millis() as u64;
    d.conn_mut().set_now(clock());
    flush_out(sock, d)?;
    while Instant::now() < deadline {
        let conn = d.conn();
        if conn.is_closed() {
            return Err(handshake_failed(conn));
        }
        if conn.is_handshake_complete() && conn.can_send_app() {
            d.conn_mut().set_now(clock());
            flush_out(sock, d)?;
            return Ok(());
        }
        if !recv_once(sock, d, created, &mut buf)? {
            d.conn_mut().on_timeout(clock());
        }
        flush_out(sock, d)?;
    }
    Err(ForwardError::Timeout)
}

#[cfg(test)]
/// Cancels stream 0, which a new connection's first query takes, so that query cannot go on it.
/// Ending it empty would be a malformed DoQ query, which RFC 9250 has the server close over.
pub(crate) fn cancel_first_query_stream(conn: &mut Connection, error_code: u64) {
    conn.reset_stream(0, error_code).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(obtained_at_ms: u64, lifetime_secs: u32) -> TlsSession {
        TlsSession {
            server_name: "dns.example".to_string(),
            suite: 0x1301,
            psk: vec![1; 32],
            ticket: vec![2; 32],
            lifetime_secs,
            age_add: 0,
            max_early_data: 0,
            alpn: Some(b"h3".to_vec()),
            server_transport_params: Vec::new(),
            obtained_at_ms,
        }
    }

    #[test]
    /// Early data would carry queries without forward secrecy, open to replay. The value is pinned
    /// here instead of relying on the default, since this one value keeps configured upstreams from
    /// sending it.
    fn forward_quic_client_never_offers_early_data() {
        let trust = TrustStore::empty();
        for alpn in [b"doq".as_slice(), b"h3".as_slice()] {
            let cfg = client_tls_config(
                "127.0.0.1:853".parse().expect("고정 주소"),
                "dns.example",
                alpn,
                &trust,
                crate::trust::tls_cache_scope(&trust),
            );
            assert!(
                !cfg.enable_early_data,
                "업스트림 {} 클라이언트가 0-RTT를 켰습니다",
                String::from_utf8_lossy(alpn)
            );
        }
    }

    #[test]
    fn session_cache_drops_expired_tickets_and_keeps_every_upstream() {
        let mut map = HashMap::new();
        let scope = crate::trust::tls_cache_scope(&TrustStore::empty());
        map.insert(
            (
                SocketAddr::from(([127, 0, 0, 1], 1)),
                "expired".into(),
                b"h3".to_vec(),
                scope,
            ),
            session(0, 1),
        );

        let upstreams = 1_000u16;
        for port in 2..upstreams + 2 {
            cache_session(
                &mut map,
                (
                    SocketAddr::from(([127, 0, 0, 1], port)),
                    port.to_string(),
                    b"h3".to_vec(),
                    scope,
                ),
                session(u64::from(port), 3600),
                2_000,
            );
        }

        assert_eq!(
            map.len(),
            usize::from(upstreams),
            "업스트림마다 받은 티켓이 남아야 합니다"
        );
        assert!(
            !map.keys().any(|(_, name, _, _)| name == "expired"),
            "만료된 티켓이 남았습니다"
        );
    }

    #[test]
    fn silence_lasts_three_ptos_however_short_or_long_the_path() {
        for pto_ms in [1, 26, 1_100, 10_000] {
            assert_eq!(
                silence_limit_ms(pto_ms),
                3 * pto_ms,
                "PTO {pto_ms}ms 인 경로의 침묵 한도가 PTO 의 세 배가 아닙니다"
            );
        }
    }
}
