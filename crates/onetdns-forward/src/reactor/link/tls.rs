//! The TLS side of a link: a DoT or DoH connection. DoT queries go out back to back and each answer
//! is matched to its query by DNS ID, as RFC 7766 allows; each DoH query takes an HTTP/2 stream.

use std::net::TcpStream;
use std::sync::Arc;
use std::time::Instant;

use onetdns_core::poll::{AsSocket, Interest, Pipe};
use onetdns_http2::{H2Connection, H2Error, H2Response};
use onetdns_tls::{ClientConfig, TlsConnection, TrustStore};

use super::{LinkServer, Protocol};
use crate::connect::{outgoing_bind, TlsKey};
use crate::deadline::kept_try_until;
use crate::framing::{carry, messages};
use crate::reply::Reply;
use crate::stream::Stream;
use crate::trust::{Clearance, TlsCacheScope};
use crate::upstream::Endpoint;
use crate::{doh, dot, ForwardError};

pub(super) struct TlsConn {
    /// Where the connection goes, and the policy it was made under.
    key: TlsKey,
    app: App,
    stream: Stream,
    clearance: Clearance,
    /// Plaintext not taken yet: the start of a DNS message or of an HTTP/2 frame.
    plain: Vec<u8>,
    /// When bytes last arrived.
    heard: Instant,
}

/// What runs over the connection.
enum App {
    /// DNS messages, each after its length.
    Dot {
        /// Where the search for the next query's ID starts. An ID only tells apart the queries on
        /// one connection, which no one off the path can answer, so it need not be random;
        /// counting keeps the ID of a query that left from going to another before the late
        /// answer comes.
        next_id: u16,
        /// Queries framed for the wire and not sent yet.
        queued: Vec<u8>,
    },
    Doh(Box<H2Connection>),
}

impl TlsConn {
    /// Starts a connection to `server`, a DoT or DoH upstream.
    pub(super) fn open(
        server: LinkServer<'_>,
        scope: TlsCacheScope,
        trust: &Arc<TrustStore>,
        now: Instant,
    ) -> Result<Self, ForwardError> {
        let key: TlsKey = (Endpoint::Direct(server.addr), server.name.into(), scope);
        let app = App::of(server.protocol);
        let cfg = app.client_config(&key, trust);
        Ok(TlsConn {
            app,
            stream: Stream::connect(server.addr, outgoing_bind(server.addr), Some(cfg))?,
            clearance: scope.clearance(),
            key,
            plain: Vec::new(),
            heard: now,
        })
    }

    pub(super) fn handshaking(&self) -> bool {
        !self.stream.is_up()
    }

    /// The end of the running revocation check. Until then the connection stands still, its socket
    /// unread.
    pub(super) fn checking(&self) -> Option<&Pipe> {
        self.clearance.checking()
    }

    /// Whether the server is verified and queries go out.
    pub(super) fn is_up(&self) -> bool {
        self.stream.is_up() && self.clearance.is_given()
    }

    /// False once its HTTP/2 server is going away.
    pub(super) fn takes_queries(&self) -> bool {
        !matches!(&self.app, App::Doh(h2) if h2.is_going_away())
    }

    /// Whether a query of `len` bytes can go out now. HTTP/2 caps the requests in flight and the
    /// bytes sent ahead of the server's window.
    pub(super) fn has_room(&self, len: usize) -> bool {
        match &self.app {
            App::Dot { .. } => true,
            App::Doh(h2) => h2.can_send(len),
        }
    }

    /// Whether the server has sent anything since `since`, or was not up to answer.
    pub(super) fn heard_since(&self, since: Instant) -> bool {
        !self.is_up() || self.heard > since
    }

    /// Readies the check of a connection up from before: returns when the query sent next gives
    /// the connection up unless the server has sent something since, as on the blocking path. A DoH
    /// server is sent a PING ahead of the query, which it acknowledges before it works on the
    /// query; a DoT server can only answer.
    pub(super) fn probe(&mut self, deadline: Instant) -> Instant {
        if let App::Doh(h2) = &mut self.app {
            // The acknowledgement of a PING still unanswered comes after the query too.
            if !h2.awaits_ping() {
                h2.ping();
            }
        }
        kept_try_until(self.stream.rtt(), deadline)
    }

    pub(super) fn socket(&self) -> &TcpStream {
        self.stream.socket()
    }

    pub(super) fn polled(&self) -> (&dyn AsSocket, Interest) {
        self.stream.polled()
    }

    /// Queues `query` for `server` and returns the stream its answer will come on: over DoT the
    /// first DNS ID from the last one on that `in_flight` does not hold, over DoH the HTTP/2
    /// stream. [`TlsConn::flush`] sends it once the connection is up.
    pub(super) fn send(
        &mut self,
        query: &[u8],
        server: LinkServer<'_>,
        in_flight: impl Fn(u16) -> bool,
    ) -> Result<u64, ForwardError> {
        match &mut self.app {
            App::Dot { next_id, queued } => {
                let len = u16::try_from(query.len()).map_err(|_| ForwardError::BadResponse)?;
                let rest = query.get(2..).ok_or(ForwardError::BadResponse)?;
                let id = free_id(*next_id, in_flight).ok_or_else(|| {
                    ForwardError::Io("Every DNS ID is in use on the DoT connection".into())
                })?;
                *next_id = id.wrapping_add(1);
                queued.extend_from_slice(&len.to_be_bytes());
                queued.extend_from_slice(&id.to_be_bytes());
                queued.extend_from_slice(rest);
                Ok(u64::from(id))
            }
            App::Doh(h2) => {
                let stream = h2.query(server.name, server.path, query).map_err(|error| {
                    ForwardError::Io(match error {
                        H2Error::Protocol => "The DoH request headers do not fit one frame".into(),
                        _ => "The DoH connection takes no more requests".into(),
                    })
                })?;
                Ok(u64::from(stream))
            }
        }
    }

    /// Stops waiting on `stream`. A query not yet sent never goes out. Over DoH a sent stream is
    /// reset, so the server stops on it; a sent DoT query cannot be called back, and its answer is
    /// dropped when it comes.
    pub(super) fn cancel(&mut self, stream: u64) {
        match &mut self.app {
            App::Dot { queued, .. } => {
                if let Ok(id) = u16::try_from(stream) {
                    unqueue(queued, id);
                }
            }
            App::Doh(h2) => {
                if let Ok(stream) = u32::try_from(stream) {
                    h2.cancel(stream);
                }
            }
        }
    }

    /// Sends what is queued, the queries only once the connection is up.
    pub(super) fn flush(&mut self) -> Result<(), ForwardError> {
        if !self.is_up() {
            return self.stream.flush();
        }
        let queued = self.app.output();
        self.stream.send(queued)?;
        queued.clear();
        Ok(())
    }

    /// Takes the connection as far as its socket, and the revocation check, let it. Hands each
    /// answer to `arrived` under the stream it came on.
    pub(super) fn drive(
        &mut self,
        now: Instant,
        mut arrived: impl FnMut(u64, Reply),
    ) -> Result<(), ForwardError> {
        if self.checking().is_some() {
            if !self.cleared()? {
                return Ok(());
            }
            // No one listened to the server meanwhile.
            self.heard = now;
        }
        let (app, plain) = (&mut self.app, &mut self.plain);
        let read = self
            .stream
            .drive(&mut |data| app.take(plain, data, &mut arrived));
        if matches!(read, Ok(true)) {
            self.heard = now;
        }
        // A connection that failed needs no check.
        let up = self.is_up() || read.is_ok() && self.cleared()?;
        // The handshake, what the server's frames ask for, and the queries that waited for both.
        let flushed = self.flush();
        if let Some(tls) = self.stream.tls_mut().filter(|_| up) {
            self.app.keep_session(&self.key, tls);
        }
        read.and(flushed)
    }

    /// Whether the server's handshake is over and it passed the revocation check, if there is one.
    fn cleared(&mut self) -> Result<bool, ForwardError> {
        let Some(tls) = self.stream.tls() else {
            return Ok(false);
        };
        self.clearance
            .settle(tls.is_resumed(), tls.verified_chain(), &self.key.1)
            .inspect_err(|_| self.stream.reject_peer_certificate())
    }
}

impl App {
    /// `protocol` is DoT or DoH.
    fn of(protocol: Protocol) -> Self {
        if protocol == Protocol::Doh {
            App::Doh(Box::default())
        } else {
            App::Dot {
                next_id: 0,
                queued: Vec::new(),
            }
        }
    }

    fn client_config(&self, key: &TlsKey, trust: &Arc<TrustStore>) -> ClientConfig {
        match self {
            App::Dot { .. } => dot::client_config(key, trust),
            App::Doh(_) => doh::client_config(key, trust),
        }
    }

    fn keep_session(&self, key: &TlsKey, tls: &mut TlsConnection) {
        match self {
            App::Dot { .. } => dot::keep_session(key, tls),
            App::Doh(_) => doh::keep_session(key, tls),
        }
    }

    /// The plaintext waiting to be sent.
    fn output(&mut self) -> &mut Vec<u8> {
        match self {
            App::Dot { queued, .. } => queued,
            App::Doh(h2) => h2.output(),
        }
    }

    /// Hands each answer that `data` completes, behind what `plain` holds, to `arrived` under the
    /// stream it came on. `plain` keeps the start of one still arriving.
    fn take(
        &mut self,
        plain: &mut Vec<u8>,
        data: &[u8],
        arrived: &mut impl FnMut(u64, Reply),
    ) -> Result<(), ForwardError> {
        carry(plain, data, |bytes| match self {
            App::Dot { .. } => messages(bytes, |message| {
                // Too short to carry an ID, so no query can take it.
                let id = *message.first_chunk().ok_or(ForwardError::BadResponse)?;
                let message = message.to_vec();
                arrived(
                    u64::from(u16::from_be_bytes(id)),
                    Reply::Dns { message, age: 0 },
                );
                Ok(())
            }),
            App::Doh(h2) => h2
                .receive_bytes(bytes, |stream, response| {
                    arrived(u64::from(stream), reply(response));
                })
                .map_err(|_| ForwardError::BadResponse),
        })
    }
}

fn reply(response: H2Response) -> Reply {
    match response {
        H2Response::Body { body, age } => Reply::Dns { message: body, age },
        H2Response::Status(status) => Reply::Status(status),
        H2Response::NoRoom => Reply::NoRoom,
        H2Response::Reset => Reply::Reset,
        H2Response::Refused => Reply::Refused,
    }
}

/// The first ID from `from` on, counting up and wrapping, that `in_flight` does not hold.
fn free_id(from: u16, in_flight: impl Fn(u16) -> bool) -> Option<u16> {
    (0..=u16::MAX)
        .map(|step| from.wrapping_add(step))
        .find(|&id| !in_flight(id))
}

/// Drops the DoT query with DNS ID `id` from `queued`, the queries framed and not yet sent.
fn unqueue(queued: &mut Vec<u8>, id: u16) {
    let mut at = 0;
    while let Some(&[len_hi, len_lo, id_hi, id_lo]) = queued.get(at..at + 4) {
        let end = at + 2 + usize::from(u16::from_be_bytes([len_hi, len_lo]));
        if u16::from_be_bytes([id_hi, id_lo]) == id {
            queued.drain(at..end);
            return;
        }
        at = end;
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/reactor/link/tls.rs"]
mod tests;
