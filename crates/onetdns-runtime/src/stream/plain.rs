//! Plain DNS over TCP, after the PROXY header of a front proxy.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use onetdns_core::IpNet;

use super::{Messages, Next, Queries, Received, Service, Session};
use crate::proxy::{parse, ProxyParse};
use crate::Transport;

const TRANSPORT: Transport = Transport::Do53Tcp;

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
    fn name(&self) -> &'static str {
        TRANSPORT.name()
    }

    fn idle_timeout(&self) -> Duration {
        Duration::from_secs(10)
    }

    fn open(&self, peer: SocketAddr) -> Option<Box<dyn Session>> {
        let messages = Messages::new(peer, TRANSPORT, None);
        let Some(trusted) = &self.trusted_proxies else {
            return Some(Box::new(messages));
        };
        if !trusted.iter().any(|net| net.contains(&peer.ip())) {
            let detail = "Connection from an address not in trusted_proxies";
            messages.record("untrusted_proxy", detail);
            return None;
        }
        let left = None;
        Some(Box::new(Proxied { left, messages }))
    }
}

/// The client is the proxy itself until its header names another.
struct Proxied {
    /// How much of the header is yet to come, once its start says how long it is.
    left: Option<usize>,
    messages: Messages,
}

impl Session for Proxied {
    fn receive(
        &mut self,
        input: &mut [u8],
        queries: &mut Queries<'_>,
        out: &mut Vec<u8>,
    ) -> Received {
        let left = self.left.map_or_else(|| self.parse_header(input), Ok);
        let (used, next) = match left {
            Ok(left) => {
                let used = left.min(input.len());
                self.left = Some(left - used);
                if used == left {
                    queries.begin();
                    let after = self.messages.receive(&mut input[used..], queries, out);
                    return Received {
                        used: used + after.used,
                        next: after.next,
                    };
                }
                (used, Next::Input)
            }
            Err(next) => (0, next),
        };
        self.messages.begin(queries.now());
        Received { used, next }
    }

    fn answer(&mut self, stream: u32, wire: &[u8], out: &mut Vec<u8>) -> Option<Next> {
        self.messages.answer(stream, wire, out)
    }

    fn deadline(&self) -> Option<Instant> {
        self.messages.deadline()
    }
}

impl Proxied {
    /// Returns how long the header is, or what it needs first.
    fn parse_header(&mut self, input: &[u8]) -> Result<usize, Next> {
        match parse(input) {
            ProxyParse::Addr(client, len) => {
                self.messages.client = client;
                Ok(len)
            }
            ProxyParse::Local(len) => Ok(len),
            ProxyParse::Incomplete => Err(Next::Input),
            ProxyParse::NotProxy => {
                let detail = "PROXY header is missing or malformed";
                self.messages.record("proxy_header", detail);
                Err(Next::End)
            }
        }
    }
}
