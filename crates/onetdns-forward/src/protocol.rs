use std::collections::hash_map::RandomState;
use std::sync::LazyLock;

use onetdns_core::Hashed;
use onetdns_http2::ObliviousMedia;

use crate::quic;
use crate::upstream::{Endpoint, HttpServer, HttpVersion, Transport, Upstream};

#[derive(Clone, Copy)]
pub struct LinkServer<'a> {
    pub endpoint: &'a Endpoint,
    pub name: &'a str,
    pub path: &'a str,
    pub protocol: Protocol,
}

impl LinkServer<'_> {
    pub(crate) fn key(&self) -> Hashed<()> {
        static HASHER: LazyLock<RandomState> = LazyLock::new(RandomState::new);
        let server = (self.endpoint, self.protocol, self.name);
        Hashed::by(&HASHER, server).map(|_| ())
    }
}

impl<'a> From<&'a Upstream> for LinkServer<'a> {
    fn from(upstream: &'a Upstream) -> Self {
        let http = |server: &'a HttpServer, sealed| {
            let protocol = match server.version {
                HttpVersion::Two => Protocol::Http2(sealed),
                HttpVersion::Three => Protocol::Quic(quic::Protocol::Http3(sealed)),
            };
            (server.name.as_str(), server.path.as_str(), protocol)
        };
        let (name, path, protocol) = match &upstream.transport {
            Transport::Udp | Transport::Tcp => ("", "", Protocol::Tcp),
            Transport::Dot { server_name } => (server_name.as_str(), "", Protocol::Dot),
            Transport::Doh(server) => http(server, None),
            Transport::Doq { server_name } => (
                server_name.as_str(),
                "",
                Protocol::Quic(quic::Protocol::Doq),
            ),
            Transport::Dnscrypt { provider_name, .. } => {
                (provider_name.as_str(), "", Protocol::Dnscrypt)
            }
            Transport::Odoh { proxy, .. } => http(proxy, Some(ObliviousMedia::Odoh)),
            Transport::Ohttp { relay, .. } => http(relay, Some(ObliviousMedia::Ohttp)),
        };
        LinkServer {
            endpoint: &upstream.endpoint,
            name,
            path,
            protocol,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    Tcp,
    Dot,
    Http2(Option<ObliviousMedia>),
    Quic(quic::Protocol),
    Dnscrypt,
}

impl Protocol {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Dot => "dot",
            Protocol::Http2(sealed) => HttpVersion::Two.label(sealed),
            Protocol::Quic(quic) => quic.label(),
            Protocol::Dnscrypt => "dnscrypt",
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Protocol::Tcp => "TCP",
            Protocol::Dot => "DoT",
            Protocol::Http2(sealed) => HttpVersion::Two.name(sealed),
            Protocol::Quic(quic) => quic.name(),
            Protocol::Dnscrypt => "DNSCrypt",
        }
    }

    pub(crate) fn alpn(self) -> Option<&'static [u8]> {
        match self {
            Protocol::Dot => Some(b"dot"),
            Protocol::Http2(_) => Some(b"h2"),
            Protocol::Quic(quic) => Some(quic.alpn()),
            Protocol::Tcp | Protocol::Dnscrypt => None,
        }
    }

    /// DoH and QUIC tell queries apart by stream and send them with ID 0.
    pub(crate) fn answer_id(self) -> Option<u16> {
        use quic::Protocol::{Doq, Http3};
        matches!(
            self,
            Protocol::Http2(None) | Protocol::Quic(Doq | Http3(None))
        )
        .then_some(0)
    }

    pub(crate) fn pads_queries(self) -> bool {
        self == Protocol::Dot || self.answer_id().is_some()
    }
}
