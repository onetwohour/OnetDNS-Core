//! DoQ and DoH3: each query on a stream of its own.

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::time::Instant;

use onetdns_quic::params::TransportParams;
use onetdns_quic::{
    doq, h3, Connection, DoqClient, DoqResponse, H3Client, H3Error, H3Response, QuicError,
    MAX_RECV_UDP_PAYLOAD,
};
use onetdns_tls::{ClientConfig, InsecureVerifier, KeyExchangePolicy};

use super::{connect, Arrival, Flow};

const PATH: &str = "/dns-query";

pub(crate) trait Protocol {
    const ALPN: &'static [u8];
    /// The unidirectional streams the server may open.
    const SERVER_STREAMS: u64;

    fn new(conn: Connection) -> Self;

    /// Sends `query` on a new stream and returns the stream.
    fn ask(&mut self, server: SocketAddr, query: &[u8]) -> Result<u64, QuicError>;

    /// The next stream that ended, with its DNS message if it had one.
    fn answer(&mut self) -> Option<(u64, Option<Vec<u8>>)>;

    fn arrive(&mut self, datagram: &mut [u8]) -> Result<(), QuicError>;

    fn conn(&mut self) -> &mut Connection;

    fn close(&mut self);
}

impl Protocol for DoqClient {
    const ALPN: &'static [u8] = b"doq";
    const SERVER_STREAMS: u64 = doq::PEER_UNI_STREAMS;

    fn new(conn: Connection) -> Self {
        DoqClient::new(conn)
    }

    fn ask(&mut self, _: SocketAddr, query: &[u8]) -> Result<u64, QuicError> {
        self.send_query(query)
    }

    fn answer(&mut self) -> Option<(u64, Option<Vec<u8>>)> {
        self.next_response()
            .map(|(stream, response)| match response {
                DoqResponse::Dns(message) => (stream, Some(message)),
                DoqResponse::Unanswered => (stream, None),
            })
    }

    fn arrive(&mut self, datagram: &mut [u8]) -> Result<(), QuicError> {
        self.conn_mut().recv_datagram(datagram)
    }

    fn conn(&mut self) -> &mut Connection {
        self.conn_mut()
    }

    fn close(&mut self) {
        self.conn_mut().close(doq::NO_ERROR, "");
    }
}

impl Protocol for H3Client {
    const ALPN: &'static [u8] = b"h3";
    const SERVER_STREAMS: u64 = h3::PEER_UNI_STREAMS;

    fn new(conn: Connection) -> Self {
        H3Client::new(conn)
    }

    fn ask(&mut self, server: SocketAddr, query: &[u8]) -> Result<u64, QuicError> {
        self.send_request(&server.to_string(), PATH, query)
    }

    fn answer(&mut self) -> Option<(u64, Option<Vec<u8>>)> {
        self.next_response()
            .map(|(stream, response)| match response {
                H3Response::Dns { body, .. } => (stream, Some(body)),
                _ => (stream, None),
            })
    }

    fn arrive(&mut self, datagram: &mut [u8]) -> Result<(), QuicError> {
        self.recv_datagram(datagram)
    }

    fn conn(&mut self) -> &mut Connection {
        self.conn_mut()
    }

    fn close(&mut self) {
        H3Client::close(self, H3Error::NoError);
    }
}

const DATAGRAM: usize = MAX_RECV_UDP_PAYLOAD as usize;

/// Its connection opens with the first query, and another takes the place of one that closed or
/// has carried its share.
pub(crate) struct Quic<P: Protocol> {
    server: SocketAddr,
    /// The queries a connection carries, or none without a limit.
    share: Option<u64>,
    link: Option<Link<P>>,
    /// Holds one datagram, on its way in or out.
    buffer: Vec<u8>,
}

struct Link<P: Protocol> {
    socket: UdpSocket,
    client: P,
    opened: Instant,
    carried: u64,
    /// The IDs of the queries that wait for an answer, by stream.
    waiting: HashMap<u64, u16>,
}

impl<P: Protocol> Quic<P> {
    pub(crate) fn new(server: SocketAddr, share: Option<u64>) -> Self {
        Self {
            server,
            share,
            link: None,
            buffer: Vec::with_capacity(DATAGRAM),
        }
    }
}

impl<P: Protocol> Flow for Quic<P> {
    const LISTENS: bool = true;

    fn send(&mut self, id: u16, query: &[u8]) -> bool {
        let share = self.share;
        if let Some(link) = &mut self.link {
            let closed = link.client.conn().is_closed();
            if closed || share.is_some_and(|share| link.carried >= share) {
                if !closed && !link.waiting.is_empty() {
                    return false;
                }
                self.link = None;
            }
        }
        let Some(link) = &mut self.link else {
            // Its key exchange takes long enough that the thread sees to its other clients before
            // it opens another. Otherwise they would all send at once.
            self.link = Link::open(self.server).ok();
            return false;
        };
        let Ok(stream) = link.client.ask(self.server, query) else {
            return false;
        };
        link.waiting.insert(stream, id);
        link.carried += 1;
        true
    }

    fn settle(&mut self) {
        if let Some(link) = &mut self.link {
            link.settle(&mut self.buffer);
        }
    }

    fn receive(&mut self) -> Arrival {
        let Some(link) = &mut self.link else {
            return Arrival::Nothing;
        };
        loop {
            if let Some((stream, message)) = link.client.answer() {
                let id = link.waiting.remove(&stream);
                let rcode = message.and_then(|message| message.get(3).map(|flags| flags & 0xF));
                return match (id, rcode) {
                    (Some(id), Some(rcode)) => Arrival::Answer { id, rcode },
                    _ => Arrival::Stray,
                };
            }
            self.buffer.resize(DATAGRAM, 0);
            let Ok(len) = link.socket.recv(&mut self.buffer) else {
                return Arrival::Nothing;
            };
            let now = link.clock();
            link.client.conn().set_now(now);
            // An error closes the connection, which the next query sees.
            let _ = link.client.arrive(&mut self.buffer[..len]);
        }
    }
}

impl<P: Protocol> Link<P> {
    fn open(server: SocketAddr) -> Result<Self, String> {
        let config = ClientConfig {
            server_name: server.ip().to_string(),
            verify_name: false,
            roots: None,
            insecure_verifier: Some(
                InsecureVerifier::dangerously_disable_certificate_verification(),
            ),
            alpn: vec![P::ALPN.to_vec()],
            client_cert: None,
            session: None,
            enable_early_data: false,
            send_key_share: true,
            key_exchange: KeyExchangePolicy::PreferHybrid,
        };
        let params = TransportParams {
            initial_max_streams_uni: P::SERVER_STREAMS,
            ..TransportParams::client_defaults()
        };
        let conn = Connection::new_client(config, random_cid(), random_cid(), params)
            .map_err(|e| format!("QUIC 연결을 만들지 못했습니다: {e}"))?;
        Ok(Self {
            socket: connect(server)?,
            client: P::new(conn),
            opened: Instant::now(),
            carried: 0,
            waiting: HashMap::new(),
        })
    }

    fn clock(&self) -> u64 {
        self.opened.elapsed().as_millis() as u64
    }

    fn settle(&mut self, buffer: &mut Vec<u8>) {
        let now = self.clock();
        let conn = self.client.conn();
        conn.set_now(now);
        if conn.next_timeout_ms().is_some_and(|due| due <= now) {
            conn.on_timeout(now);
        }
        loop {
            buffer.clear();
            if !conn.next_datagram(buffer) || self.socket.send(buffer).is_err() {
                return;
            }
        }
    }
}

impl<P: Protocol> Drop for Link<P> {
    /// Tells the server, which would otherwise keep the connection until its idle timeout.
    fn drop(&mut self) {
        self.client.close();
        self.settle(&mut Vec::new());
    }
}

fn random_cid() -> Vec<u8> {
    let mut cid = [0; 8];
    onetdns_tls::sys::fill_random(&mut cid);
    cid.to_vec()
}

#[cfg(test)]
#[path = "../../tests/unit/flow/quic.rs"]
mod tests;
