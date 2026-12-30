//! A DoQ or DoH3 upstream on loopback, for the tests of the QUIC clients and of the reactor.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_proto::Message;
use onetdns_quic::params::TransportParams;
use onetdns_quic::{Connection, H3Connection, PeerClose, QuicError};
use onetdns_tls::{signer_from_pkcs8_der, ServerConfig, ServerResumption, TrustStore};

use crate::quicdrive::random_cid;

/// A server config offering `alpn` with a self-signed certificate for `name`, and a trust store
/// that trusts only that certificate. Sessions resume, as on a real server.
pub(crate) fn quic_server_config(alpn: &[u8], name: &str) -> (Arc<ServerConfig>, Arc<TrustStore>) {
    let generated = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    let cert_der = generated.cert.der().to_vec();
    let key_der = generated.key_pair.serialize_der();
    let trust = Arc::new(TrustStore::from_ders([cert_der.as_slice()]));
    let (sign_scheme, sign) = signer_from_pkcs8_der(&key_der).unwrap();
    let config = Arc::new(ServerConfig {
        cert_chain: vec![cert_der],
        sign_scheme,
        sign,
        alpn: vec![alpn.to_vec()],
        client_ca: None,
        resumption: Some(ServerResumption::secure_default()),
        key_exchange: Default::default(),
    });
    (config, trust)
}

/// The first unidirectional stream this server implementation opens: the HTTP/3 control stream.
const SERVER_CONTROL_STREAM: u64 = 3;
const GOAWAY_FRAME: u64 = 0x07;

/// Sends GOAWAY saying requests from stream `first_unprocessed` on will not be processed. The
/// server implementation names only streams it has not seen yet, so the frame is written to the
/// control stream directly.
pub(crate) fn send_goaway(h3c: &mut H3Connection, first_unprocessed: u64) {
    let mut payload = Vec::new();
    onetdns_quic::varint::write(&mut payload, first_unprocessed);
    let mut frame = Vec::new();
    onetdns_quic::h3::encode_frame(&mut frame, GOAWAY_FRAME, &payload);
    h3c.conn_mut()
        .send_stream(SERVER_CONTROL_STREAM, &frame, false)
        .unwrap();
}

/// What the upstream does with a query.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) enum Act {
    Answer(Message),
    /// Answers, then ignores whatever the client sends, as a server that went away would.
    AnswerAndVanish(Message),
    /// Ignores whatever the client sends from now on. The datagram that brought the query is still
    /// acknowledged.
    Vanish,
    /// Sends nothing for now. The query is offered again with each datagram that arrives.
    Hold,
    /// DoH3 only: GOAWAY saying the query's stream will not be processed.
    Refuse,
    /// DoH3 only: a response with this status and no DNS message.
    Status(&'static [u8]),
}

/// Where the upstream stands when it is offered a query.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) struct Arrival {
    /// The connection the query came on, counted from 1.
    pub(crate) connection: usize,
    /// The queries that have arrived on any connection so far.
    pub(crate) queries: usize,
}

pub(crate) struct QuicUpstream {
    pub(crate) addr: SocketAddr,
    /// Trusts the upstream's certificate and no other.
    pub(crate) trust: Arc<TrustStore>,
    /// Connections the upstream has accepted.
    pub(crate) connections: Arc<AtomicUsize>,
    /// How the client closed each connection.
    pub(crate) closes: Receiver<PeerClose>,
}

enum Server {
    Doq(Box<Connection>),
    Doh3(Box<H3Connection>),
}

impl Server {
    fn recv_datagram(&mut self, datagram: &mut [u8]) -> Result<(), QuicError> {
        match self {
            Server::Doq(conn) => conn.recv_datagram(datagram),
            Server::Doh3(h3c) => h3c.recv_datagram(datagram, usize::MAX),
        }
    }

    fn conn_mut(&mut self) -> &mut Connection {
        match self {
            Server::Doq(conn) => conn,
            Server::Doh3(h3c) => h3c.conn_mut(),
        }
    }

    fn take_queries(&mut self) -> Vec<(u64, Vec<u8>)> {
        match self {
            Server::Doq(conn) => std::iter::from_fn(|| conn.next_stream_request()).collect(),
            Server::Doh3(h3c) => std::iter::from_fn(|| h3c.next_request())
                .map(|request| (request.stream_id, request.into_wire()))
                .collect(),
        }
    }

    fn answer(&mut self, stream: u64, answer: &Message) {
        let wire = answer.try_encode().unwrap();
        let _ = match self {
            Server::Doq(conn) => conn.send_dns_message(stream, &wire),
            Server::Doh3(h3c) => h3c.send_response(stream, &wire, 0),
        };
    }

    fn refuse(&mut self, stream: u64) {
        match self {
            Server::Doq(_) => panic!("DoQ has no GOAWAY"),
            Server::Doh3(h3c) => send_goaway(h3c, stream),
        }
    }

    fn send_status(&mut self, stream: u64, status: &[u8]) {
        match self {
            Server::Doq(_) => panic!("DoQ has no HTTP status"),
            Server::Doh3(h3c) => {
                let _ = h3c.send_status(stream, status);
            }
        }
    }
}

/// A DoQ upstream for `alpn` b"doq", a DoH3 one for b"h3", with a certificate for `name`. `act`
/// decides what happens to each query. The upstream runs no timers, so it never retransmits.
pub(crate) fn quic_upstream(
    alpn: &'static [u8],
    name: &str,
    mut act: impl FnMut(&Message, &Arrival) -> Act + Send + 'static,
) -> QuicUpstream {
    let (config, trust) = quic_server_config(alpn, name);
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = sock.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let accepted = connections.clone();
    let (report, closes) = channel();
    std::thread::spawn(move || {
        let mut servers: HashMap<SocketAddr, (usize, Server)> = HashMap::new();
        let mut vanished = HashSet::new();
        let mut held: Vec<(SocketAddr, u64, Message)> = Vec::new();
        let mut queries = 0;
        let mut buf = [0u8; onetdns_quic::MAX_RECV_UDP_PAYLOAD as usize];
        // Like a server with room to spare: a peer may always have as many streams open and as
        // much data not yet taken as it was first allowed.
        let first = TransportParams::server_defaults();
        loop {
            // An ICMP error from a client gone away fails one receive; the next one works.
            let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                continue;
            };
            if vanished.contains(&peer) {
                continue;
            }
            let (_, server) = servers.entry(peer).or_insert_with(|| {
                let number = accepted.fetch_add(1, Ordering::Relaxed) + 1;
                let h3 = alpn == b"h3";
                let params = TransportParams {
                    initial_max_streams_uni: if h3 {
                        onetdns_quic::h3::PEER_UNI_STREAMS
                    } else {
                        onetdns_quic::doq::PEER_UNI_STREAMS
                    },
                    ..TransportParams::server_defaults()
                };
                let conn = Connection::new_server(config.clone(), random_cid(), params);
                let server = if h3 {
                    Server::Doh3(Box::new(H3Connection::new(conn)))
                } else {
                    Server::Doq(Box::new(conn))
                };
                (number, server)
            });
            let received = server.recv_datagram(&mut buf[..n]);
            if let Some(close) = server.conn_mut().peer_close().cloned() {
                servers.remove(&peer);
                let _ = report.send(close);
                continue;
            }
            if received.is_err() {
                servers.remove(&peer);
                continue;
            }
            for (stream, wire) in server.take_queries() {
                if let Ok(query) = Message::parse(&wire) {
                    queries += 1;
                    held.push((peer, stream, query));
                }
            }
            let mut vanishing = Vec::new();
            held.retain(|(peer, stream, query)| {
                let Some((connection, server)) = servers.get_mut(peer) else {
                    return false;
                };
                let arrival = Arrival {
                    connection: *connection,
                    queries,
                };
                match act(query, &arrival) {
                    Act::Answer(answer) => server.answer(*stream, &answer),
                    Act::AnswerAndVanish(answer) => {
                        server.answer(*stream, &answer);
                        vanishing.push(*peer);
                    }
                    Act::Vanish => vanishing.push(*peer),
                    Act::Hold => return true,
                    Act::Refuse => server.refuse(*stream),
                    Act::Status(status) => server.send_status(*stream, status),
                }
                false
            });
            for (peer, (_, server)) in &mut servers {
                server
                    .conn_mut()
                    .allow_peer_streams(first.initial_max_streams_bidi);
                server.conn_mut().allow_peer_data(first.initial_max_data);
                let mut datagram = Vec::new();
                while server.conn_mut().next_datagram(&mut datagram) {
                    let _ = sock.send_to(&datagram, peer);
                }
            }
            for peer in vanishing {
                servers.remove(&peer);
                vanished.insert(peer);
            }
        }
    });
    QuicUpstream {
        addr,
        trust,
        connections,
        closes,
    }
}

/// An upstream for `alpn` that acknowledges each query at once, and answers with `address` the
/// first time the client sends anything after longer than any silence limit has passed.
pub(crate) fn slow_upstream(alpn: &'static [u8], address: Ipv4Addr) -> QuicUpstream {
    const SLOW: Duration = Duration::from_millis(1600);
    let mut first = None;
    quic_upstream(alpn, "dns.test", move |query, _| {
        if first.get_or_insert_with(Instant::now).elapsed() < SLOW {
            Act::Hold
        } else {
            Act::Answer(super::answer_for(query, address))
        }
    })
}

/// Cancels stream 0, which a new connection's first query takes, so that query cannot go on it.
/// Ending it empty would be a malformed DoQ query, which RFC 9250 has the server close over.
pub(crate) fn cancel_first_query_stream(conn: &mut Connection, error_code: u64) {
    conn.reset_stream(0, error_code).unwrap();
}
