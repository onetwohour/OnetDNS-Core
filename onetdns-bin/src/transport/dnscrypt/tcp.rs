//! DNSCrypt over TCP: one query and its answer per connection, as the protocol requires.

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_dnscrypt::relay::{self, Relay};
use onetdns_dnscrypt::server::{open, Envelope, Packet};
use onetdns_dnscrypt::Provider;
use onetdns_runtime::stream::{Asked, Next, Queries, Received, Service, Session, MESSAGE_DEADLINE};
use onetdns_runtime::{observe, RequestCtx, Transport};

use super::is_query;
use crate::native::NativeServer;

const TRANSPORT: Transport = Transport::DnsCryptTcp;

/// What the length ahead of a packet can tell.
const LARGEST_PACKET: usize = u16::MAX as usize;

#[derive(Clone)]
pub(super) struct Server {
    pub provider: Provider,
    pub handler: Arc<NativeServer>,
    pub relay: Option<Arc<Relay>>,
}

pub(super) struct DnscryptTcp(pub Arc<Server>);

impl Service for DnscryptTcp {
    fn name(&self) -> &'static str {
        TRANSPORT.name()
    }

    /// No second message comes, so a client has no more time to begin than to finish.
    fn idle_timeout(&self) -> Duration {
        MESSAGE_DEADLINE
    }

    fn open(&self, client: SocketAddr) -> Option<Box<dyn Session>> {
        if self.0.handler.drops_source(client.ip()) {
            return None;
        }
        Some(Box::new(Exchange {
            client,
            server: self.0.clone(),
            stage: Stage::Packet(None),
        }))
    }
}

struct Exchange {
    client: SocketAddr,
    server: Arc<Server>,
    stage: Stage,
}

enum Stage {
    /// The packet is still to come, whole by then once it has begun.
    Packet(Option<Instant>),
    /// The query waits for room in the lane.
    Waiting(Box<[u8]>, Envelope),
    Asked(Envelope),
    /// The answer comes sealed.
    Relayed,
    Over,
}

impl Session for Exchange {
    fn receive(
        &mut self,
        input: &mut [u8],
        queries: &mut Queries<'_>,
        out: &mut Vec<u8>,
    ) -> Received {
        let next = match std::mem::replace(&mut self.stage, Stage::Over) {
            Stage::Packet(by) => {
                let next = self.read(input, queries, out);
                if matches!(next, Next::Input | Next::Handshake) {
                    let by = by.unwrap_or_else(|| queries.now() + MESSAGE_DEADLINE);
                    self.stage = Stage::Packet(Some(by));
                    return Received { used: 0, next };
                }
                next
            }
            Stage::Waiting(query, envelope) => self.ask(&query, envelope, queries, out),
            _ => Next::End,
        };
        let used = input.len();
        Received { used, next }
    }

    fn answer(&mut self, _: u32, wire: &[u8], out: &mut Vec<u8>) -> Option<Next> {
        match &self.stage {
            _ if wire.is_empty() => {}
            Stage::Asked(envelope) => {
                let _ = seal(envelope, wire, out);
            }
            Stage::Relayed => push(wire, out),
            _ => {}
        }
        None
    }

    fn deadline(&self) -> Option<Instant> {
        match self.stage {
            Stage::Packet(by) => by,
            _ => None,
        }
    }

    fn held(&self) -> usize {
        match &self.stage {
            Stage::Waiting(query, _) => query.len(),
            _ => 0,
        }
    }

    fn close(&mut self, cut: Option<ErrorKind>, _: &mut Vec<u8>) {
        if let Some(kind) = cut.filter(|_| self.deadline().is_some()) {
            self.record(kind);
        }
    }
}

impl Exchange {
    /// Uses `input` only once it holds the whole packet and it is the connection's turn for the key
    /// exchange that opens it.
    fn read(&mut self, input: &mut [u8], queries: &mut Queries<'_>, out: &mut Vec<u8>) -> Next {
        let Some((len, rest)) = input.split_first_chunk_mut() else {
            return Next::Input;
        };
        let len = usize::from(u16::from_be_bytes(*len));
        if len == 0 {
            self.record("empty DNSCrypt packet");
            return Next::End;
        }
        let Some(packet) = rest.get_mut(..len) else {
            return Next::Input;
        };
        let server = self.server.clone();
        if let Some(relay) = &server.relay {
            if relay::is_anonymized(packet) {
                self.pass_on(relay, packet, queries);
                return Next::End;
            }
        }
        if !queries.handshake() {
            return Next::Handshake;
        }
        match open(&server.provider, packet, LARGEST_PACKET, || self.allowed()) {
            Some(Packet::Query(query, envelope)) if is_query(query) => {
                self.ask(query, envelope, queries, out)
            }
            Some(Packet::Certificate(answer)) => {
                push(&answer, out);
                Next::End
            }
            _ => Next::End,
        }
    }

    fn ask(
        &mut self,
        query: &[u8],
        envelope: Envelope,
        queries: &mut Queries<'_>,
        out: &mut Vec<u8>,
    ) -> Next {
        let mut ctx = RequestCtx::new(self.client, TRANSPORT);
        ctx.raw = Some(query);
        match queries.ask(0, query, &ctx) {
            Asked::Answer(wire) => {
                let _ = seal(&envelope, wire, out);
            }
            Asked::Later => self.stage = Stage::Asked(envelope),
            Asked::Full => {
                self.stage = Stage::Waiting(query.into(), envelope);
                return Next::Room;
            }
            Asked::Silent => {}
        }
        Next::End
    }

    /// Over UDP, as relays always do.
    fn pass_on(&mut self, relay: &Relay, packet: &[u8], queries: &mut Queries<'_>) {
        let Some(forward) = relay.accept(packet).filter(|_| self.allowed()) else {
            return;
        };
        if let Some(promise) = queries.promise(0, packet.len()) {
            self.stage = Stage::Relayed;
            relay.send(forward, move |answer| promise.keep(answer.to_vec()));
        }
    }

    fn allowed(&self) -> bool {
        let ctx = RequestCtx::new(self.client, TRANSPORT);
        self.server.handler.client_allowed(&ctx)
    }

    fn record(&self, detail: impl std::fmt::Display) {
        observe::record_error(TRANSPORT.name(), "connection", Some(self.client), detail);
    }
}

/// False, and nothing in `out`, when no packet carries an answer as long as `wire`.
fn seal(envelope: &Envelope, wire: &[u8], out: &mut Vec<u8>) -> bool {
    let start = out.len();
    out.extend_from_slice(&[0; 2]);
    let sealed = envelope.seal(wire, out);
    if sealed {
        let len = out.len() - start - 2;
        out[start..start + 2].copy_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.truncate(start);
    }
    sealed
}

/// `packet` is no longer than the one it answers, or a certificate.
fn push(packet: &[u8], out: &mut Vec<u8>) {
    debug_assert!(packet.len() <= LARGEST_PACKET);
    out.reserve(2 + packet.len());
    out.extend_from_slice(&(packet.len() as u16).to_be_bytes());
    out.extend_from_slice(packet);
}

#[cfg(test)]
#[path = "../../../tests/unit/transport/dnscrypt/tcp.rs"]
mod tests;
