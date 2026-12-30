//! Upstreams: where each one is, the transport that reaches it, and one exchange with it.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use onetdns_proto::Message;
use onetdns_tls::TrustStore;

use crate::dnscrypt::DnscryptState;
use crate::socks5::Socks5Proxy;
use crate::tcp_query::tcp_exchange;
use crate::udp::udp_exchange;
use crate::{dnscrypt, doh, dot, odoh, ohttp, quic, socks5, ForwardError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    Udp,

    Tcp,

    Dot {
        server_name: String,
    },

    Doh {
        server_name: String,
        path: String,
    },

    Doq {
        server_name: String,
    },

    Doh3 {
        server_name: String,
        path: String,
    },

    /// Certificates are fetched as TXT records of `provider_name` and must be signed by
    /// `public_key`. With a `relay`, everything goes through that Anonymized DNSCrypt relay.
    Dnscrypt {
        provider_name: String,
        public_key: [u8; 32],
        relay: Option<SocketAddr>,
        state: DnscryptState,
    },

    /// Oblivious DoH through the proxy at the upstream's address. `path` already names the target
    /// in `targethost` and `targetpath`; the target's key config comes from `target_addr`, checked
    /// against `target_name`.
    Odoh {
        server_name: String,
        path: String,
        target_name: String,
        target_addr: SocketAddr,
    },

    /// Oblivious HTTP through the relay resource at the upstream's address and `path`, to the
    /// gateway at `target_host` that answers DoH at `target_path`. The gateway's key config comes
    /// from `target_addr`, checked against `target_name`.
    Ohttp {
        server_name: String,
        path: String,
        target_host: String,
        target_path: String,
        target_name: String,
        target_addr: SocketAddr,
    },
}

/// Where an upstream's connections go.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Endpoint {
    Direct(SocketAddr),
    /// Through a SOCKS5 proxy, which opens the connection and resolves `host` when it is a name.
    /// Only DoT and DoH run over it; the proxy carries TCP only.
    Socks5 {
        proxy: Arc<Socks5Proxy>,
        host: String,
        port: u16,
    },
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Endpoint::Direct(addr) => write!(f, "{addr}"),
            Endpoint::Socks5 { proxy, host, port } => {
                write!(f, "{} via {proxy}", socks5::host_port(host, *port))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    pub endpoint: Endpoint,
    pub transport: Transport,
}

impl Upstream {
    pub fn udp(addr: SocketAddr) -> Self {
        Upstream {
            endpoint: Endpoint::Direct(addr),
            transport: Transport::Udp,
        }
    }

    pub fn tcp(addr: SocketAddr) -> Self {
        Upstream {
            endpoint: Endpoint::Direct(addr),
            transport: Transport::Tcp,
        }
    }

    /// `server_name` is the name the certificate is checked against.
    pub fn dot(addr: SocketAddr, server_name: impl Into<String>) -> Self {
        Upstream {
            endpoint: Endpoint::Direct(addr),
            transport: Transport::Dot {
                server_name: server_name.into(),
            },
        }
    }

    /// DoT through `proxy`, which is given `host` as written.
    pub fn dot_via(
        proxy: Arc<Socks5Proxy>,
        host: impl Into<String>,
        port: u16,
        server_name: impl Into<String>,
    ) -> Self {
        Upstream {
            endpoint: Endpoint::Socks5 {
                proxy,
                host: host.into(),
                port,
            },
            transport: Transport::Dot {
                server_name: server_name.into(),
            },
        }
    }

    pub fn doh(addr: SocketAddr, server_name: impl Into<String>, path: impl Into<String>) -> Self {
        Upstream {
            endpoint: Endpoint::Direct(addr),
            transport: Transport::Doh {
                server_name: server_name.into(),
                path: path.into(),
            },
        }
    }

    /// DoH through `proxy`, which is given `host` as written.
    pub fn doh_via(
        proxy: Arc<Socks5Proxy>,
        host: impl Into<String>,
        port: u16,
        server_name: impl Into<String>,
        path: impl Into<String>,
    ) -> Self {
        Upstream {
            endpoint: Endpoint::Socks5 {
                proxy,
                host: host.into(),
                port,
            },
            transport: Transport::Doh {
                server_name: server_name.into(),
                path: path.into(),
            },
        }
    }

    pub fn doq(addr: SocketAddr, server_name: impl Into<String>) -> Self {
        Upstream {
            endpoint: Endpoint::Direct(addr),
            transport: Transport::Doq {
                server_name: server_name.into(),
            },
        }
    }

    /// Tells apart upstreams with the same label, which names a TLS or DNSCrypt server and leaves
    /// out the address it is reached at.
    pub fn key(&self) -> String {
        match self.transport {
            Transport::Udp | Transport::Tcp => self.label(),
            _ => format!("{} {}", self.label(), self.endpoint),
        }
    }

    /// Transport and address, for logs and stats.
    pub fn label(&self) -> String {
        match &self.transport {
            Transport::Udp => self.endpoint.to_string(),
            Transport::Tcp => format!("tcp://{}", self.endpoint),
            Transport::Dot { server_name } => format!("tls://{server_name}"),
            Transport::Doh { server_name, path } => format!("https://{server_name}{path}"),
            Transport::Doq { server_name } => format!("quic://{server_name}"),
            Transport::Doh3 { server_name, path } => format!("h3://{server_name}{path}"),
            Transport::Dnscrypt {
                provider_name,
                relay,
                ..
            } => match relay {
                Some(relay) => format!("dnscrypt://{provider_name} via {relay}"),
                None => format!("dnscrypt://{provider_name}"),
            },
            Transport::Odoh {
                server_name, path, ..
            } => format!("odoh://{server_name}{path}"),
            Transport::Ohttp {
                server_name,
                path,
                target_host,
                target_path,
                ..
            } => format!(
                "ohttp://{server_name}{path}?targethost={target_host}&targetpath={target_path}"
            ),
        }
    }

    pub fn dnscrypt(
        addr: SocketAddr,
        provider_name: impl Into<String>,
        public_key: [u8; 32],
        relay: Option<SocketAddr>,
    ) -> Self {
        Upstream {
            endpoint: Endpoint::Direct(addr),
            transport: Transport::Dnscrypt {
                provider_name: provider_name.into(),
                public_key,
                relay,
                state: DnscryptState::default(),
            },
        }
    }

    /// `path` is from `odoh::proxy_request_path`.
    pub fn odoh(
        proxy: SocketAddr,
        server_name: impl Into<String>,
        path: impl Into<String>,
        target_name: impl Into<String>,
        target_addr: SocketAddr,
    ) -> Self {
        Upstream {
            endpoint: Endpoint::Direct(proxy),
            transport: Transport::Odoh {
                server_name: server_name.into(),
                path: path.into(),
                target_name: target_name.into(),
                target_addr,
            },
        }
    }

    pub fn ohttp(
        relay: SocketAddr,
        server_name: impl Into<String>,
        path: impl Into<String>,
        target_host: impl Into<String>,
        target_path: impl Into<String>,
        target_name: impl Into<String>,
        target_addr: SocketAddr,
    ) -> Self {
        Upstream {
            endpoint: Endpoint::Direct(relay),
            transport: Transport::Ohttp {
                server_name: server_name.into(),
                path: path.into(),
                target_host: target_host.into(),
                target_path: target_path.into(),
                target_name: target_name.into(),
                target_addr,
            },
        }
    }

    pub fn doh3(addr: SocketAddr, server_name: impl Into<String>, path: impl Into<String>) -> Self {
        Upstream {
            endpoint: Endpoint::Direct(addr),
            transport: Transport::Doh3 {
                server_name: server_name.into(),
                path: path.into(),
            },
        }
    }
}

pub(crate) fn exchange_one(
    up: &Upstream,
    wire: &[u8],
    wire_id: u16,
    request: &Message,
    timeout: Duration,
    trust: &Arc<TrustStore>,
) -> Result<Message, ForwardError> {
    match (&up.transport, &up.endpoint) {
        (Transport::Dot { server_name }, endpoint) => dot::exchange(
            endpoint,
            server_name,
            wire,
            wire_id,
            request,
            timeout,
            trust,
        ),
        (Transport::Doh { server_name, path }, endpoint) => {
            doh::exchange(endpoint, server_name, path, wire, request, timeout, trust)
        }
        (Transport::Udp, Endpoint::Direct(addr)) => {
            udp_exchange(*addr, wire, wire_id, request, timeout)
        }
        (Transport::Tcp, Endpoint::Direct(addr)) => {
            tcp_exchange(*addr, wire, wire_id, request, timeout)
        }
        (Transport::Doq { server_name }, Endpoint::Direct(addr)) => {
            let server = quic::Server::doq(*addr, server_name);
            quic::exchange(server, wire, request, timeout, trust)
        }
        (Transport::Doh3 { server_name, path }, Endpoint::Direct(addr)) => {
            let server = quic::Server::doh3(*addr, server_name, path);
            quic::exchange(server, wire, request, timeout, trust)
        }
        (
            Transport::Dnscrypt {
                provider_name,
                public_key,
                relay,
                state,
            },
            Endpoint::Direct(addr),
        ) => dnscrypt::exchange(
            dnscrypt::Server {
                addr: *addr,
                provider_name,
                public_key,
                relay: *relay,
            },
            state,
            wire,
            wire_id,
            request,
            timeout,
        ),
        (
            Transport::Odoh {
                server_name,
                path,
                target_name,
                target_addr,
            },
            Endpoint::Direct(addr),
        ) => odoh::exchange(
            *addr,
            server_name,
            path,
            (target_name, *target_addr),
            wire,
            request,
            timeout,
            trust,
        ),
        (
            Transport::Ohttp {
                server_name,
                path,
                target_host,
                target_path,
                target_name,
                target_addr,
            },
            Endpoint::Direct(addr),
        ) => ohttp::exchange(
            *addr,
            server_name,
            path,
            (target_host, target_path),
            (target_name, *target_addr),
            wire,
            request,
            timeout,
            trust,
        ),
        // Sending these directly would go around the proxy the operator chose.
        (_, Endpoint::Socks5 { .. }) => Err(ForwardError::Io(
            "Only DoT and DoH upstreams can go through a SOCKS5 proxy".into(),
        )),
    }
}
