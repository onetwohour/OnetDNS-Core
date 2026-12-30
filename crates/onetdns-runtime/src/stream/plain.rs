//! Plain DNS over TCP: messages behind their length, after the PROXY header of a front proxy.

use std::net::SocketAddr;
use std::time::Instant;

use onetdns_core::IpNet;
use onetdns_proto::wire::MAX_DNS_WIRE_LEN;

use super::{Asked, Next, Queries, Received, Service, Session, TcpDrop, MESSAGE_DEADLINE};
use crate::proxy::{parse, ProxyParse};
use crate::{RequestCtx, Transport};

pub struct PlainDns {
    trusted_proxies: Option<Vec<IpNet>>,
}

impl PlainDns {
    /// With `trusted_proxies`, every connection must come from one of them and start with a PROXY
    /// header.
    pub fn new(trusted_proxies: Option<Vec<IpNet>>) -> Self {
        Self { trusted_proxies }
    }
}

impl Service for PlainDns {
    fn open(&self, peer: SocketAddr) -> Option<Box<dyn Session>> {
        let header = match &self.trusted_proxies {
            None => Header::Left(0),
            Some(trusted) if trusted.iter().any(|net| net.contains(&peer.ip())) => Header::Expected,
            Some(_) => {
                let detail = "Connection from an address not in trusted_proxies";
                TcpDrop::UntrustedProxy.note(peer, detail);
                return None;
            }
        };
        Some(Box::new(Plain {
            client: peer,
            header,
            by: None,
        }))
    }
}

struct Plain {
    /// The proxy's own address until its header names another.
    client: SocketAddr,
    header: Header,
    /// Set by the first byte of a message, and by that of the header for the first one too.
    by: Option<Instant>,
}

#[derive(Clone, Copy)]
enum Header {
    Expected,
    /// Bytes of it yet to come.
    Left(usize),
}

impl Session for Plain {
    fn receive(&mut self, input: &[u8], queries: &mut Queries<'_>, out: &mut Vec<u8>) -> Received {
        let mut used = 0;
        let next = loop {
            let input = &input[used..];
            let step = match self.header {
                Header::Expected => self.parse_header(input),
                Header::Left(0) => self.ask(input, queries, out),
                Header::Left(_) if input.is_empty() => Err(Next::Input),
                Header::Left(len) => {
                    let skipped = len.min(input.len());
                    self.header = Header::Left(len - skipped);
                    Ok(skipped)
                }
            };
            match step {
                Ok(count) => used += count,
                Err(next) => break next,
            }
        };
        if used == input.len() && matches!(self.header, Header::Left(0)) {
            self.by = None;
        } else {
            self.by
                .get_or_insert_with(|| queries.now() + MESSAGE_DEADLINE);
        }
        Received { used, next }
    }

    fn answer(&mut self, _: u32, wire: &[u8], out: &mut Vec<u8>) {
        push_message(out, wire);
    }

    fn deadline(&self) -> Option<Instant> {
        self.by
    }
}

/// Each step returns how much of `input` it used, or what it needs first.
impl Plain {
    fn parse_header(&mut self, input: &[u8]) -> Result<usize, Next> {
        let len = match parse(input) {
            ProxyParse::Addr(client, len) => {
                self.client = client;
                len
            }
            ProxyParse::Local(len) => len,
            ProxyParse::Incomplete => return Err(Next::Input),
            ProxyParse::NotProxy => {
                TcpDrop::ProxyHeader.note(self.client, "PROXY header is missing or malformed");
                return Err(Next::End);
            }
        };
        self.header = Header::Left(len);
        Ok(0)
    }

    fn ask(
        &mut self,
        input: &[u8],
        queries: &mut Queries<'_>,
        out: &mut Vec<u8>,
    ) -> Result<usize, Next> {
        let (len, rest) = input.split_first_chunk().ok_or(Next::Input)?;
        let len = usize::from(u16::from_be_bytes(*len));
        if len < 12 {
            return Err(Next::End);
        }
        let packet = rest.get(..len).ok_or(Next::Input)?;
        // Answering an answer could go on forever.
        if packet[2] & 0x80 != 0 {
            return Err(Next::End);
        }
        if out.len() >= MAX_DNS_WIRE_LEN {
            return Err(Next::Output);
        }
        let ctx = RequestCtx {
            src: self.client,
            transport: Transport::Do53Tcp,
            raw: Some(packet),
            auth_identity: None,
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

/// `wire` comes from a `Writer`, whose limit is the longest message a length can tell.
fn push_message(out: &mut Vec<u8>, wire: &[u8]) {
    debug_assert!(wire.len() <= MAX_DNS_WIRE_LEN);
    out.reserve(2 + wire.len());
    out.extend_from_slice(&(wire.len() as u16).to_be_bytes());
    out.extend_from_slice(wire);
}
