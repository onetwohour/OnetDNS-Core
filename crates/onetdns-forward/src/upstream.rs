use std::net::SocketAddr;
use std::sync::Arc;

use crate::sealed::{Keeper, Sealer};
use crate::socks5::{self, Socks5Proxy};
use crate::{dnscrypt, odoh, ohttp};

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
        resolver: Option<SocketAddr>,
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

impl Endpoint {
    pub(crate) fn addr(&self) -> SocketAddr {
        match self {
            Endpoint::Direct(addr) => *addr,
            Endpoint::Socks5 { proxy, .. } => proxy.addr(),
        }
    }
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
    /// Where its packets go, a proxy or a relay included.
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
        match &self.transport {
            Transport::Udp | Transport::Tcp => self.label(),
            Transport::Dnscrypt {
                resolver: Some(resolver),
                ..
            } => format!("{} {resolver}", self.label()),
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
                resolver,
                ..
            } => match resolver {
                Some(_) => format!("dnscrypt://{provider_name} via {}", self.endpoint),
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
            endpoint: Endpoint::Direct(relay.unwrap_or(addr)),
            transport: Transport::Dnscrypt {
                provider_name: provider_name.into(),
                public_key,
                resolver: relay.map(|_| addr),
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

    pub(crate) fn udp_addr(&self) -> Option<SocketAddr> {
        match (&self.transport, &self.endpoint) {
            (Transport::Udp | Transport::Dnscrypt { .. }, Endpoint::Direct(addr)) => Some(*addr),
            _ => None,
        }
    }

    pub(crate) fn sealer(&self) -> Option<Arc<dyn Sealer>> {
        let Endpoint::Direct(to) = self.endpoint else {
            return None;
        };
        match &self.transport {
            Transport::Udp
            | Transport::Tcp
            | Transport::Dot { .. }
            | Transport::Doh { .. }
            | Transport::Doq { .. }
            | Transport::Doh3 { .. } => None,
            Transport::Dnscrypt {
                provider_name,
                public_key,
                resolver,
            } => Some(Keeper::new(dnscrypt::Server::new(
                to,
                *resolver,
                provider_name.clone(),
                *public_key,
            ))),
            Transport::Odoh {
                target_name,
                target_addr,
                ..
            } => Some(Keeper::new(odoh::Target {
                addr: *target_addr,
                name: target_name.clone(),
            })),
            Transport::Ohttp {
                target_host,
                target_path,
                target_name,
                target_addr,
                ..
            } => Some(Keeper::new(ohttp::Gateway {
                addr: *target_addr,
                name: target_name.clone(),
                host: target_host.clone(),
                path: target_path.clone(),
            })),
        }
    }
}
