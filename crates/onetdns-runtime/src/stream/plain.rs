use std::net::SocketAddr;
use std::time::{Duration, Instant};

use onetdns_core::IpNet;

use super::{refusal, Messages, Next, Opened, Queries, QueryService, Received, Service, Session};
use crate::proxy::{parse, ProxyParse};
use crate::{Transport, SERVER_UDP_MAX};

const TRANSPORT: Transport = Transport::Do53Tcp;

pub struct PlainDns {
    trusted_proxies: Option<Vec<IpNet>>,
}

impl PlainDns {
    pub fn new(trusted_proxies: Option<Vec<IpNet>>) -> Self {
        Self { trusted_proxies }
    }
}

impl Service for PlainDns {
    fn name(&self) -> &'static str {
        TRANSPORT.name()
    }

    fn idle_timeout(&self) -> Duration {
        // RFC 7766 recommends a few seconds.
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

/// RFC 6891's suggested EDNS size.
pub const MAX_UDP_REQUEST: usize = 4096;

pub struct PlainUdp;

impl QueryService for PlainUdp {
    type Envelope = ();

    fn transport(&self) -> Transport {
        Transport::Do53Udp
    }

    fn datagram_bytes(&self) -> usize {
        MAX_UDP_REQUEST
    }

    fn open<'d>(&self, datagram: &'d mut [u8], _: SocketAddr, _: &mut Vec<u8>) -> Opened<'d, ()> {
        if refusal(datagram).is_some() {
            return Opened::Ignore;
        }
        Opened::Query {
            packet: datagram,
            limit: SERVER_UDP_MAX,
            envelope: (),
        }
    }

    fn seal(&self, (): (), answer: &mut Vec<u8>, out: &mut Vec<u8>) -> bool {
        std::mem::swap(answer, out);
        true
    }
}

struct Proxied {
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
