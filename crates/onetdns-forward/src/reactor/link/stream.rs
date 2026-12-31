use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use onetdns_core::poll::{AsSocket, Interest, Pipe};
use onetdns_http2::{H2Connection, H2Error, H2Response};
use onetdns_tls::{TlsConnection, TrustStore};

use super::{LinkServer, Protocol};
use crate::connect::{outgoing_bind, TlsKey};
use crate::deadline::silence_limit;
use crate::framing::{carry, messages};
use crate::reply::Reply;
use crate::stream::Stream;
use crate::trust::{Clearance, TlsCacheScope};
use crate::upstream::Endpoint;
use crate::{doh, dot, next_id, ForwardError};

pub(super) struct StreamConn {
    key: TlsKey,
    app: App,
    stream: Stream,
    clearance: Clearance,
    plain: Vec<u8>,
}

enum App {
    Framed {
        /// Counts up, so the ID of a query that left is not reused before the late answer comes.
        next_id: u16,
        queued: Vec<u8>,
    },
    Doh(Box<H2Connection>),
}

impl StreamConn {
    pub(super) fn open(
        server: LinkServer<'_>,
        scope: TlsCacheScope,
        trust: &Arc<TrustStore>,
    ) -> Result<Self, ForwardError> {
        let key: TlsKey = (Endpoint::Direct(server.addr), server.name.into(), scope);
        let (cfg, clearance) = match server.protocol {
            Protocol::Dot => (Some(dot::client_config(&key, trust)), scope.clearance()),
            Protocol::Doh => (Some(doh::client_config(&key, trust)), scope.clearance()),
            _ => (None, Clearance::Given),
        };
        Ok(StreamConn {
            app: App::of(server.protocol),
            stream: Stream::connect(server.addr, outgoing_bind(server.addr), cfg)?,
            clearance,
            key,
            plain: Vec::new(),
        })
    }

    pub(super) fn handshaking(&self) -> bool {
        !self.stream.is_up()
    }

    pub(super) fn checking(&self) -> Option<&Pipe> {
        self.clearance.checking()
    }

    pub(super) fn is_up(&self) -> bool {
        self.stream.is_up() && self.clearance.is_given()
    }

    pub(super) fn takes_queries(&self) -> bool {
        !matches!(&self.app, App::Doh(h2) if h2.is_going_away())
    }

    pub(super) fn has_room(&self, len: usize, in_flight: usize) -> bool {
        match &self.app {
            App::Framed { .. } => in_flight <= usize::from(u16::MAX),
            App::Doh(h2) => h2.can_send(len),
        }
    }

    /// An HTTP/2 server acknowledges a PING before it works on the query.
    pub(super) fn probe(&mut self) -> Duration {
        if let App::Doh(h2) = &mut self.app {
            h2.ping();
        }
        silence_limit(self.stream.rtt())
    }

    pub(super) fn socket(&self) -> &TcpStream {
        self.stream.socket()
    }

    pub(super) fn polled(&self) -> (&dyn AsSocket, Interest) {
        self.stream.polled()
    }

    pub(super) fn send(
        &mut self,
        query: &[u8],
        server: LinkServer<'_>,
        in_flight: impl Fn(u16) -> bool,
    ) -> Result<u64, ForwardError> {
        match &mut self.app {
            App::Framed { next_id, queued } => {
                let len = u16::try_from(query.len()).map_err(|_| ForwardError::BadResponse)?;
                let rest = query.get(2..).ok_or(ForwardError::BadResponse)?;
                let id = free_id(*next_id, in_flight).ok_or_else(|| {
                    ForwardError::Io("Every DNS ID is in use on the connection".into())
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

    pub(super) fn cancel(&mut self, stream: u64) {
        match &mut self.app {
            App::Framed { queued, .. } => {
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

    pub(super) fn flush(&mut self) -> Result<(), ForwardError> {
        if !self.is_up() {
            return self.stream.flush();
        }
        let queued = self.app.output();
        self.stream.send(queued)?;
        queued.clear();
        Ok(())
    }

    /// No one listens during the check, so its end counts as hearing the server.
    pub(super) fn drive(
        &mut self,
        mut arrived: impl FnMut(u64, Reply),
    ) -> Result<bool, ForwardError> {
        let checked = self.checking().is_some();
        if checked && !self.cleared()? {
            return Ok(false);
        }
        let (app, plain) = (&mut self.app, &mut self.plain);
        let read = self
            .stream
            .drive(&mut |data| app.take(plain, data, &mut arrived));
        let up = self.is_up() || read.is_ok() && self.cleared()?;
        let flushed = self.flush();
        if let Some(tls) = self.stream.tls_mut().filter(|_| up) {
            self.app.keep_session(&self.key, tls);
        }
        let heard = read?;
        flushed.map(|()| heard || checked)
    }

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
    fn of(protocol: Protocol) -> Self {
        if protocol == Protocol::Doh {
            App::Doh(Box::default())
        } else {
            App::Framed {
                next_id: next_id(),
                queued: Vec::new(),
            }
        }
    }

    fn keep_session(&self, key: &TlsKey, tls: &mut TlsConnection) {
        match self {
            App::Framed { .. } => dot::keep_session(key, tls),
            App::Doh(_) => doh::keep_session(key, tls),
        }
    }

    fn output(&mut self) -> &mut Vec<u8> {
        match self {
            App::Framed { queued, .. } => queued,
            App::Doh(h2) => h2.output(),
        }
    }

    fn take(
        &mut self,
        plain: &mut Vec<u8>,
        data: &[u8],
        arrived: &mut impl FnMut(u64, Reply),
    ) -> Result<(), ForwardError> {
        carry(plain, data, |bytes| match self {
            App::Framed { .. } => messages(bytes, |message| {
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

fn free_id(from: u16, in_flight: impl Fn(u16) -> bool) -> Option<u16> {
    (0..=u16::MAX)
        .map(|step| from.wrapping_add(step))
        .find(|&id| !in_flight(id))
}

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
#[path = "../../../tests/unit/reactor/link/stream.rs"]
mod tests;
