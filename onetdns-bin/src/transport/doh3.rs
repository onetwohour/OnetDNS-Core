use std::net::SocketAddr;

use onetdns_core::memory::CountedMap;
use onetdns_http2::server::{self, Reply, MAX_DNS_MESSAGE};
use onetdns_quic::h3::{self, encode_response, H3Error};
use onetdns_quic::{Connection, H3Connection, H3Request};
use onetdns_runtime::stream::{Ending, Next};
use onetdns_runtime::Transport;

use super::http::{Client, Envelope, HttpService, Kept, Visit};
use super::oblivious::AnswerKey;
use super::quic::{low_bits, record, Largest, Protocol, ServerConn, Turn};

pub(super) struct Doh3(pub HttpService);

pub(super) struct Http3 {
    h3: H3Connection,
    waiting: Option<H3Request>,
    kept: Kept,
    sealed: CountedMap<u32, Envelope>,
}

impl ServerConn for Http3 {
    const STREAM_BYTES: usize = H3Connection::PEER_STREAM_BYTES;
    const REQUEST_BYTES: usize = MAX_DNS_MESSAGE;
    const UNI_STREAMS: u64 = h3::PEER_UNI_STREAMS;

    fn from_quic(quic: Connection) -> Self {
        Self {
            h3: H3Connection::new(quic),
            waiting: None,
            kept: Kept::default(),
            sealed: CountedMap::default(),
        }
    }

    fn quic(&self) -> &Connection {
        self.h3.conn()
    }

    fn quic_mut(&mut self) -> &mut Connection {
        self.h3.conn_mut()
    }

    fn is_waiting(&self) -> bool {
        self.waiting.is_some()
    }

    fn retained_payload_bytes(&self) -> usize {
        self.h3.retained_payload_bytes()
            + self.waiting.as_ref().map_or(0, H3Request::held)
            + self.kept.held()
            + self.sealed.held()
            + self.sealed.len() * size_of::<AnswerKey>()
    }

    fn untaken_stream_bytes(&self) -> u64 {
        self.h3.untaken_stream_bytes()
    }

    fn allow_peer_data(&mut self, window: u64) {
        self.h3.allow_peer_data(window);
    }
}

impl Http3 {
    fn respond(&mut self, stream: u64, response: Option<Vec<u8>>, largest: &mut Largest) {
        largest.answered(response.as_ref().map_or(0, Vec::capacity));
        self.h3.respond(stream, response);
    }
}

impl Protocol for Doh3 {
    type Conn = Http3;

    const TRANSPORT: Transport = Transport::DoH3;

    fn ask(&self, conn: &mut Http3, turn: Turn<'_, '_>) -> Next {
        let Turn {
            queries,
            client: peer,
            ceiling,
            largest,
        } = turn;
        loop {
            let request = match conn.waiting.take() {
                Some(request) => Ok(Some(request)),
                None => conn.h3.next_request(&self.0.path, ceiling),
            };
            let request = match request {
                Ok(Some(request)) => request,
                Ok(None) => return Next::Input,
                Err(error) => {
                    record::<Self>("quic_connection", peer, error);
                    return Next::Input;
                }
            };
            largest.asked(request.held());
            let client = Client {
                service: &self.0,
                transport: Self::TRANSPORT,
                peer,
                certificate: conn.h3.conn().client_auth_identity(),
                dashboard: None,
            };
            let mut visit = Visit {
                client,
                queries,
                kept: &mut conn.kept,
                shakes: false,
            };
            let stream = low_bits(request.stream);
            let (target, media) = (&request.target, request.media);
            let response = match server::ask(&mut visit, stream, target, media, &request.body) {
                Reply::Now(response) => encode_response(response),
                Reply::Silent => None,
                Reply::Later(Envelope::Dns) => continue,
                Reply::Later(envelope) => {
                    conn.sealed.insert(stream, envelope);
                    continue;
                }
                Reply::Full => {
                    let shakes = visit.shakes;
                    conn.waiting = Some(request);
                    return if shakes { Next::Handshake } else { Next::Room };
                }
            };
            conn.respond(request.stream, response, largest);
        }
    }

    fn answer(
        &self,
        conn: &mut Http3,
        stream: u32,
        wire: &[u8],
        client: SocketAddr,
        largest: &mut Largest,
    ) {
        let envelope = conn.sealed.remove(&stream).unwrap_or(Envelope::Dns);
        let response = encode_response(envelope.seal(wire, client));
        conn.respond(conn.quic().recent_stream(stream), response, largest);
    }

    fn close(why: Ending) -> (u64, &'static str) {
        let error = match why {
            Ending::Stopped => H3Error::NoError,
            Ending::Overload => H3Error::ExcessiveLoad,
        };
        (error.code(), error.reason())
    }

    fn go_away(conn: &mut Http3) -> bool {
        conn.h3.go_away().is_ok()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/transport/doh3.rs"]
mod tests;
