//! TLS around the sessions of an encrypted stream listener.

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::SnapshotCell;
use onetdns_runtime::stream::{Left, Next, Queries, Received, Service, Session, MESSAGE_DEADLINE};
use onetdns_runtime::{observe, Transport};
use onetdns_tls::record::TlsRecord;
use onetdns_tls::{ServerConfig, TlsConnection, TlsError, TlsHandshake};

use crate::native::NativeServer;

/// What a listener serves over TLS.
pub(super) trait Protocol: Send + Sync + 'static {
    type Session: Session + 'static;

    const TRANSPORT: Transport;

    fn start(self: &Arc<Self>, client: SocketAddr, tls: &TlsConnection) -> Self::Session;

    /// Takes the connection after `Next::Leave`, with the data `session` left unused.
    fn leave(_session: Self::Session, _tls: TlsConnection, _data: Vec<u8>, _left: Left) {}
}

pub(super) struct TlsService<P> {
    pub tls: Arc<SnapshotCell<ServerConfig>>,
    pub handler: Arc<NativeServer>,
    pub protocol: Arc<P>,
}

impl<P: Protocol> Service for TlsService<P> {
    fn transport(&self) -> Transport {
        P::TRANSPORT
    }

    fn idle_timeout(&self) -> Duration {
        Duration::from_secs(30)
    }

    fn open(&self, client: SocketAddr) -> Option<Box<dyn Session>> {
        if self.handler.drops_source(client.ip()) {
            return None;
        }
        let handshake = TlsHandshake::server(self.tls.load().as_arc().clone())
            .inspect_err(|error| record::<P>("tls_handshake", client, error))
            .ok()?;
        Some(Box::new(Tls {
            client,
            protocol: self.protocol.clone(),
            stage: Stage::Handshake(Box::new(handshake)),
            by: None,
            stopped: false,
        }))
    }
}

fn record<P: Protocol>(stage: &'static str, client: SocketAddr, error: &TlsError) {
    observe::record_error(P::TRANSPORT.name(), stage, Some(client), error);
}

struct Tls<P: Protocol> {
    client: SocketAddr,
    protocol: Arc<P>,
    stage: Stage<P::Session>,
    /// Set by the first byte of a record, or of a flight of the handshake.
    by: Option<Instant>,
    /// The listener has stopped.
    stopped: bool,
}

enum Stage<S> {
    Handshake(Box<TlsHandshake>),
    Open(Box<Open<S>>),
    /// The handshake failed.
    Over,
}

struct Open<S> {
    tls: TlsConnection,
    session: S,
    /// Data the session has left unused.
    plain: Vec<u8>,
    next: Next,
}

impl<P: Protocol> Session for Tls<P> {
    fn receive(
        &mut self,
        input: &mut [u8],
        queries: &mut Queries<'_>,
        out: &mut Vec<u8>,
    ) -> Received {
        let shaken = match self.shake(input, queries, out) {
            Ok(used) => used,
            Err(received) => return received,
        };
        let Stage::Open(open) = &mut self.stage else {
            let used = input.len();
            return Received {
                used,
                next: Next::End,
            };
        };
        let input = &mut input[shaken..];
        let waited = open.next != Next::Input;
        let used = match open.take(input, queries, out) {
            Ok(used) => used,
            Err(error) => {
                open.tls.fail(&error, out);
                if error != TlsError::CloseNotify || open.session.deadline().is_some() {
                    record::<P>("connection", self.client, &error);
                }
                open.next = Next::End;
                input.len()
            }
        };
        if used > 0 || waited {
            self.by = None;
        }
        if used < input.len() {
            self.by
                .get_or_insert_with(|| queries.now() + MESSAGE_DEADLINE);
        }
        Received {
            used: shaken + used,
            next: open.next,
        }
    }

    fn answer(&mut self, stream: u32, wire: &[u8], out: &mut Vec<u8>) -> bool {
        let Stage::Open(open) = &mut self.stage else {
            return false;
        };
        let start = open.tls.begin(2 + wire.len(), out);
        let went = open.session.answer(stream, wire, out);
        open.tls.finish(start, out).is_ok() && went
    }

    fn deadline(&self) -> Option<Instant> {
        let message = match &self.stage {
            Stage::Handshake(_) => None,
            Stage::Open(open) if open.next != Next::End => open.session.deadline(),
            Stage::Open(_) | Stage::Over => return None,
        };
        self.by.into_iter().chain(message).min()
    }

    fn held(&self) -> usize {
        match &self.stage {
            Stage::Open(open) => open.plain.capacity() + open.session.held(),
            Stage::Handshake(_) | Stage::Over => 0,
        }
    }

    fn stop(&mut self, out: &mut Vec<u8>) {
        self.stopped = true;
        if let Stage::Open(open) = &mut self.stage {
            open.stop(out);
        }
    }

    fn leave(self: Box<Self>, left: Left) {
        if let Stage::Open(open) = self.stage {
            P::leave(open.session, open.tls, open.plain, left);
        }
    }

    /// RFC 8446 has a side that closes say so, or the client could not tell this from a truncated
    /// answer.
    fn close(&mut self, cut: Option<ErrorKind>, out: &mut Vec<u8>) {
        let handshaking = matches!(self.stage, Stage::Handshake(_));
        if let Some(kind) = cut.filter(|_| self.deadline().is_some()) {
            let stage = if handshaking {
                "tls_handshake"
            } else {
                "connection"
            };
            record::<P>(stage, self.client, &TlsError::Io(kind));
        }
        if let Stage::Open(open) = &mut self.stage {
            let start = open.tls.begin(0, out);
            open.session.close(cut, out);
            let _ = open.tls.finish(start, out);
            let _ = open.tls.send_close_notify(out);
        }
    }
}

impl<P: Protocol> Tls<P> {
    /// Goes on with the handshake while there is one, and returns how much of `input` it used once
    /// there is none.
    fn shake(
        &mut self,
        input: &mut [u8],
        queries: &mut Queries<'_>,
        out: &mut Vec<u8>,
    ) -> Result<usize, Received> {
        let Stage::Handshake(handshake) = &mut self.stage else {
            return Ok(0);
        };
        let mut used = 0;
        let shaken = loop {
            let (record, len) = match TlsRecord::parse(&mut input[used..]) {
                Ok(Some(_)) if !queries.handshake() => break Ok(Next::Handshake),
                Ok(Some(record)) => record,
                Ok(None) => break Ok(Next::Input),
                Err(error) => {
                    handshake.fail(&error, out);
                    break Err(error);
                }
            };
            used += len;
            match handshake.read(record, out) {
                Ok(None) => {}
                Ok(Some(tls)) => {
                    let session = self.protocol.start(self.client, &tls);
                    let mut open = Box::new(Open {
                        tls,
                        session,
                        plain: Vec::new(),
                        next: Next::Input,
                    });
                    if self.stopped {
                        open.stop(out);
                    }
                    self.stage = Stage::Open(open);
                    self.by = None;
                    queries.begin();
                    return Ok(used);
                }
                Err(error) => break Err(error),
            }
        };
        let next = shaken.unwrap_or_else(|error| {
            record::<P>("tls_handshake", self.client, &error);
            self.stage = Stage::Over;
            Next::End
        });
        // The client's next flight has its own time.
        if !out.is_empty() {
            self.by = None;
        }
        self.by
            .get_or_insert_with(|| queries.now() + MESSAGE_DEADLINE);
        Err(Received { used, next })
    }
}

impl<S: Session> Open<S> {
    fn stop(&mut self, out: &mut Vec<u8>) {
        let start = self.tls.begin(0, out);
        self.session.stop(out);
        let _ = self.tls.finish(start, out);
    }

    /// Returns how much of `input` the session came to.
    fn take(
        &mut self,
        input: &mut [u8],
        queries: &mut Queries<'_>,
        out: &mut Vec<u8>,
    ) -> Result<usize, TlsError> {
        if self.next != Next::Input {
            self.feed(&mut [], queries, out)?;
        }
        let mut used = 0;
        while self.next == Next::Input {
            let Some((record, len)) = TlsRecord::parse(&mut input[used..])? else {
                break;
            };
            used += len;
            if let Some(data) = self.tls.open(record)? {
                self.feed(data, queries, out)?;
            }
        }
        Ok(used)
    }

    /// Answers the data of one record in one record: dnsperf reads only one DoH answer from each.
    fn feed(
        &mut self,
        data: &mut [u8],
        queries: &mut Queries<'_>,
        out: &mut Vec<u8>,
    ) -> Result<(), TlsError> {
        let start = self.tls.begin(0, out);
        self.pass_on(data, queries, out);
        self.tls.finish(start, out)
    }

    /// Most data is used where it was decrypted, so an idle connection holds none.
    fn pass_on(&mut self, data: &mut [u8], queries: &mut Queries<'_>, out: &mut Vec<u8>) {
        if self.plain.is_empty() {
            let Received { used, next } = self.session.receive(data, queries, out);
            self.next = next;
            if next != Next::End {
                self.plain.extend_from_slice(&data[used..]);
            }
            return;
        }
        self.plain.extend_from_slice(data);
        let Received { used, next } = self.session.receive(&mut self.plain, queries, out);
        self.next = next;
        if next == Next::End || used == self.plain.len() {
            self.plain = Vec::new();
        } else {
            self.plain.drain(..used);
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/transport/tls.rs"]
mod tests;
