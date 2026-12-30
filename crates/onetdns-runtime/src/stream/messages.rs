//! DNS messages behind their length, over TCP and over TLS.

use std::net::SocketAddr;
use std::time::Instant;

use onetdns_proto::wire::MAX_DNS_WIRE_LEN;

use super::{Asked, Next, Queries, Received, Session, MESSAGE_DEADLINE};
use crate::{observe, RequestCtx, Transport};

/// Why `packet` is no query: the stage to count it under, and what to say of it.
pub fn refusal(packet: &[u8]) -> Option<(&'static str, &'static str)> {
    if packet.len() < 12 {
        return Some(("dns_short_message", "DNS message shorter than its header"));
    }
    // Answering an answer could go on forever.
    let answer = packet[2] & 0x80 != 0;
    answer.then_some(("dns_response_as_query", "unsolicited DNS response"))
}

pub struct Messages {
    pub(super) client: SocketAddr,
    transport: Transport,
    identity: Option<Box<str>>,
    /// Set by the first byte of a message.
    by: Option<Instant>,
}

impl Messages {
    /// `identity` is what the transport verified of the client.
    pub fn new(client: SocketAddr, transport: Transport, identity: Option<Box<str>>) -> Self {
        Self {
            client,
            transport,
            identity,
            by: None,
        }
    }

    /// What comes ahead of the first message shares its deadline.
    pub(super) fn begin(&mut self, now: Instant) {
        self.by.get_or_insert_with(|| now + MESSAGE_DEADLINE);
    }

    pub(super) fn record(&self, stage: &'static str, detail: &str) {
        observe::record_error(self.transport.name(), stage, Some(self.client), detail);
    }

    /// Returns how much of `input` it used, or what it needs first.
    fn ask(
        &mut self,
        input: &[u8],
        queries: &mut Queries<'_>,
        out: &mut Vec<u8>,
    ) -> Result<usize, Next> {
        let (len, rest) = input.split_first_chunk().ok_or(Next::Input)?;
        let len = usize::from(u16::from_be_bytes(*len));
        let packet = rest.get(..len).ok_or(Next::Input)?;
        if let Some((stage, detail)) = refusal(packet) {
            self.record(stage, detail);
            return Err(Next::End);
        }
        if out.len() >= MAX_DNS_WIRE_LEN {
            return Err(Next::Output);
        }
        let ctx = RequestCtx {
            src: self.client,
            transport: self.transport,
            raw: Some(packet),
            auth_identity: self.identity.as_deref(),
        };
        match queries.ask(0, packet, &ctx) {
            Asked::Answer(wire) => push_message(out, wire),
            Asked::Later => {}
            Asked::Full => return Err(Next::Room),
            Asked::Silent => return Err(Next::End),
        }
        self.by = None;
        Ok(2 + len)
    }
}

impl Session for Messages {
    fn receive(
        &mut self,
        input: &mut [u8],
        queries: &mut Queries<'_>,
        out: &mut Vec<u8>,
    ) -> Received {
        let mut used = 0;
        let next = loop {
            match self.ask(&input[used..], queries, out) {
                Ok(count) => used += count,
                Err(next) => break next,
            }
        };
        if used == input.len() {
            self.by = None;
        } else {
            self.begin(queries.now());
        }
        Received { used, next }
    }

    fn answer(&mut self, _: u32, wire: &[u8], out: &mut Vec<u8>) -> Option<Next> {
        push_message(out, wire);
        None
    }

    fn deadline(&self) -> Option<Instant> {
        self.by
    }
}

/// `wire` comes from a `Writer`, whose limit is the longest message a length can tell.
fn push_message(out: &mut Vec<u8>, wire: &[u8]) {
    debug_assert!(wire.len() <= MAX_DNS_WIRE_LEN);
    out.reserve(2 + wire.len());
    out.extend_from_slice(&(wire.len() as u16).to_be_bytes());
    out.extend_from_slice(wire);
}

#[cfg(test)]
#[path = "../../tests/unit/stream/messages.rs"]
mod tests;
