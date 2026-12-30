//! A DoQ or DoH3 upstream on loopback, for the tests of whatever asks over QUIC.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_proto::Message;
use onetdns_quic::h3::{encode_frame, FRAME_DATA, FRAME_HEADERS};
use onetdns_quic::params::TransportParams;
use onetdns_quic::{
    doq, h3, qpack, varint, Connection, H3Connection, H3Error, PeerClose, QuicError,
};
use onetdns_tls::{signer_from_pkcs8_der, ServerConfig, ServerResumption, TrustStore};

use crate::quic::random_cid;

/// The first four bits of a QUIC v1 Initial packet, which starts a connection.
const INITIAL: u8 = 0b1100;
/// The first unidirectional stream this server implementation opens: the HTTP/3 control stream.
const SERVER_CONTROL_STREAM: u64 = 3;
const GOAWAY_FRAME: u64 = 0x07;

/// What the upstream does with a query.
pub(crate) enum Act {
    Answer(Message),
    /// Answers, then ignores whatever the client sends, as a server that went away would.
    AnswerAndVanish(Message),
    /// DoH3 only: answers after a GOAWAY saying no later stream will be processed.
    AnswerAndGoAway(Message),
    /// Ignores whatever the client sends from now on. The datagram that brought the query is still
    /// acknowledged.
    Vanish,
    /// Sends nothing for now. The query is offered again with each datagram that arrives.
    Hold,
    /// Resets the query's stream.
    Reset,
    /// DoH3 only: a GOAWAY saying the query's stream will not be processed.
    Refuse,
    /// DoH3 only: a response with this status and a body that is no DNS message.
    Page(&'static [u8], Vec<u8>),
}

/// Where the upstream stands when it is offered a query.
pub(crate) struct Arrival {
    /// The connection the query came on, counted from 1.
    pub(crate) connection: usize,
    /// Whether that connection took early data.
    pub(crate) early: bool,
    /// The queries that have arrived on any connection so far.
    pub(crate) queries: usize,
}

pub(crate) struct QuicUpstream {
    pub(crate) addr: SocketAddr,
    /// Whatever it sends comes from the upstream.
    pub(crate) sock: UdpSocket,
    /// Trusts the upstream's certificate and no other.
    pub(crate) trust: Arc<TrustStore>,
    /// Connections the upstream has accepted.
    pub(crate) connections: Arc<AtomicUsize>,
    /// Answers the client had stopped waiting for.
    pub(crate) unwanted: Arc<AtomicUsize>,
    /// How the client closed each connection.
    pub(crate) closes: Receiver<PeerClose>,
}

enum Server {
    Doq(Box<Connection>),
    Doh3(Box<H3Connection>),
}

impl Server {
    fn new(alpn: &[u8], config: Arc<ServerConfig>) -> Self {
        let h3 = alpn == b"h3";
        let params = TransportParams {
            initial_max_streams_uni: if h3 {
                h3::PEER_UNI_STREAMS
            } else {
                doq::PEER_UNI_STREAMS
            },
            ..TransportParams::server_defaults()
        };
        let conn = Connection::new_server(config, &random_cid(), params);
        if h3 {
            Server::Doh3(Box::new(H3Connection::new(conn)))
        } else {
            Server::Doq(Box::new(conn))
        }
    }

    fn recv_datagram(&mut self, datagram: &mut [u8]) -> Result<(), QuicError> {
        match self {
            Server::Doq(conn) => conn.recv_datagram(datagram),
            Server::Doh3(h3c) => h3c.conn_mut().recv_datagram(datagram),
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
            Server::Doh3(h3c) => std::iter::from_fn(|| h3c.next_request(usize::MAX).unwrap())
                .map(|request| (request.stream_id, request.into_wire()))
                .collect(),
        }
    }

    /// False when the client stopped waiting for the answer.
    fn answer(&mut self, stream: u64, answer: &Message) -> bool {
        let wire = answer.try_encode().unwrap();
        match self {
            Server::Doq(conn) => conn.send_dns_message(stream, &wire).is_ok(),
            Server::Doh3(h3c) => h3c.send_response(stream, &wire, 0).is_ok(),
        }
    }

    fn reset(&mut self, stream: u64) {
        let code = match self {
            Server::Doq(_) => doq::INTERNAL_ERROR,
            Server::Doh3(_) => H3Error::Internal.code(),
        };
        self.conn_mut().reset_stream(stream, code).unwrap();
    }

    /// The server implementation names only streams it has not seen yet, so the frame is written
    /// to the control stream directly.
    fn go_away(&mut self, first_unprocessed: u64) {
        let mut payload = Vec::new();
        varint::write(&mut payload, first_unprocessed);
        let mut frame = Vec::new();
        encode_frame(&mut frame, GOAWAY_FRAME, &payload);
        self.conn_mut()
            .send_stream(SERVER_CONTROL_STREAM, &frame, false)
            .unwrap();
    }

    fn send_page(&mut self, stream: u64, status: &[u8], body: &[u8]) {
        let headers: [(&[u8], &[u8]); 2] = [(b":status", status), (b"content-type", b"text/html")];
        let mut section = Vec::new();
        qpack::encode_field_section(&mut section, &headers);
        let mut response = Vec::new();
        encode_frame(&mut response, FRAME_HEADERS, &section);
        encode_frame(&mut response, FRAME_DATA, body);
        self.conn_mut()
            .send_stream(stream, &response, true)
            .unwrap();
    }

    fn flush(&mut self, sock: &UdpSocket, peer: SocketAddr) {
        // Like a server with room to spare: a peer may always have as many streams open and as
        // much data not yet taken as it was first allowed.
        let first = TransportParams::server_defaults();
        let conn = self.conn_mut();
        conn.allow_peer_streams(first.initial_max_streams_bidi);
        conn.allow_peer_data(first.initial_max_data);
        let mut datagram = Vec::new();
        while conn.next_datagram(&mut datagram) {
            let _ = sock.send_to(&datagram, peer);
        }
    }
}

/// A server config offering `alpn` with a self-signed certificate for `name`, and a trust store
/// that trusts only that certificate. Sessions resume and take early data.
fn server_config(alpn: &[u8], name: &str) -> (Arc<ServerConfig>, Arc<TrustStore>) {
    let generated = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    let cert_der = generated.cert.der().to_vec();
    let trust = Arc::new(TrustStore::from_ders([cert_der.as_slice()]));
    let (sign_scheme, sign) = signer_from_pkcs8_der(&generated.key_pair.serialize_der()).unwrap();
    let resumption = ServerResumption {
        max_early_data: 0xffff_ffff,
        ..ServerResumption::secure_default()
    };
    let config = Arc::new(ServerConfig {
        cert_chain: vec![cert_der],
        sign_scheme,
        sign,
        alpn: vec![alpn.to_vec()],
        client_ca: None,
        resumption: Some(resumption),
        key_exchange: Default::default(),
    });
    (config, trust)
}

/// A DoQ upstream for `alpn` b"doq", a DoH3 one for b"h3", with a certificate for `name`. `act`
/// decides what happens to each query. The upstream runs no timers, so it never retransmits.
pub(crate) fn quic_upstream(
    alpn: &'static [u8],
    name: &str,
    mut act: impl FnMut(&Message, &Arrival) -> Act + Send + 'static,
) -> QuicUpstream {
    let (config, trust) = server_config(alpn, name);
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let (report, closes) = channel();
    let upstream = QuicUpstream {
        addr: sock.local_addr().unwrap(),
        sock: sock.try_clone().unwrap(),
        trust,
        connections: Arc::default(),
        unwanted: Arc::default(),
        closes,
    };
    let (accepted, unwanted) = (upstream.connections.clone(), upstream.unwanted.clone());
    std::thread::spawn(move || {
        let mut servers: HashMap<SocketAddr, (usize, Server)> = HashMap::new();
        let mut held: Vec<(SocketAddr, u64, Message)> = Vec::new();
        let mut queries = 0;
        let mut buf = [0u8; onetdns_quic::MAX_RECV_UDP_PAYLOAD as usize];
        loop {
            // An ICMP error from a client gone away fails one receive; the next one works.
            let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                continue;
            };
            // Nothing else starts a connection, so a client the upstream vanished from hears no
            // more, and a new one on that port does.
            if buf[0] >> 4 == INITIAL {
                servers.entry(peer).or_insert_with(|| {
                    let number = accepted.fetch_add(1, Ordering::Relaxed) + 1;
                    (number, Server::new(alpn, config.clone()))
                });
            }
            let Some((_, server)) = servers.get_mut(&peer) else {
                continue;
            };
            let received = server.recv_datagram(&mut buf[..n]);
            let closed = server.conn_mut().peer_close().cloned();
            if received.is_err() || closed.is_some() {
                servers.remove(&peer);
                if let Some(close) = closed {
                    let _ = report.send(close);
                }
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
                    early: server.conn_mut().early_data_accepted(),
                    queries,
                };
                match act(query, &arrival) {
                    Act::Answer(answer) => {
                        if !server.answer(*stream, &answer) {
                            unwanted.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Act::AnswerAndVanish(answer) => {
                        server.answer(*stream, &answer);
                        vanishing.push(*peer);
                    }
                    Act::AnswerAndGoAway(answer) => {
                        server.go_away(*stream + 4);
                        server.answer(*stream, &answer);
                    }
                    Act::Vanish => vanishing.push(*peer),
                    Act::Hold => return true,
                    Act::Reset => server.reset(*stream),
                    Act::Refuse => server.go_away(*stream),
                    Act::Page(status, body) => server.send_page(*stream, status, &body),
                }
                false
            });
            for (peer, (_, server)) in &mut servers {
                server.flush(&sock, *peer);
            }
            for peer in vanishing {
                servers.remove(&peer);
            }
        }
    });
    upstream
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
