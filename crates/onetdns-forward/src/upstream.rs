use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use onetdns_proto::Message;
use onetdns_tls::TrustStore;

use crate::dnscrypt::DnscryptState;
use crate::exchange::over_tcp;
use crate::socks5::Socks5Proxy;
use crate::stats::Waited;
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

    Dnscrypt {
        provider_name: String,
        public_key: [u8; 32],
        relay: Option<SocketAddr>,
        state: DnscryptState,
    },

    Odoh {
        server_name: String,
        path: String,
        target_name: String,
        target_addr: SocketAddr,
    },

    Ohttp {
        server_name: String,
        path: String,
        target_host: String,
        target_path: String,
        target_name: String,
        target_addr: SocketAddr,
    },
}

impl Transport {
    pub(crate) fn waited(&self, elapsed: Duration, patience: Duration) -> Waited {
        match self {
            Transport::Udp | Transport::Dnscrypt { .. } if elapsed < patience => Waited::Alone,
            Transport::Udp | Transport::Dnscrypt { .. } => Waited::Resent,
            _ => Waited::Behind,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Endpoint {
    Direct(SocketAddr),
    /// Only DoT and DoH: the proxy carries TCP alone.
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

    pub fn dot(addr: SocketAddr, server_name: impl Into<String>) -> Self {
        Upstream {
            endpoint: Endpoint::Direct(addr),
            transport: Transport::Dot {
                server_name: server_name.into(),
            },
        }
    }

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

    pub fn key(&self) -> String {
        match self.transport {
            Transport::Udp | Transport::Tcp => self.label(),
            _ => format!("{} {}", self.label(), self.endpoint),
        }
    }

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
    patience: Duration,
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
            udp_exchange(*addr, wire, wire_id, request, timeout, patience)
        }
        (Transport::Tcp, Endpoint::Direct(addr)) => {
            over_tcp(*addr, wire, wire_id, request, timeout)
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
            patience,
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
