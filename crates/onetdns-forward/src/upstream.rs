use std::net::SocketAddr;
use std::sync::Arc;

use onetdns_http2::ObliviousMedia;

use crate::sealed::{Keeper, Sealer};
use crate::socks5::{self, Socks5Proxy};
use crate::{dnscrypt, odoh, ohttp};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpVersion {
    Two,
    Three,
}

impl HttpVersion {
    pub(crate) fn label(self, sealed: Option<ObliviousMedia>) -> &'static str {
        match (sealed, self) {
            (None, HttpVersion::Two) => "doh",
            (None, HttpVersion::Three) => "doh3",
            (Some(ObliviousMedia::Odoh), _) => "odoh",
            (Some(ObliviousMedia::Ohttp), _) => "ohttp",
        }
    }

    pub(crate) fn name(self, sealed: Option<ObliviousMedia>) -> &'static str {
        match (sealed, self) {
            (None, HttpVersion::Two) => "DoH",
            (None, HttpVersion::Three) => "DoH3",
            (Some(ObliviousMedia::Odoh), _) => "ODoH",
            (Some(ObliviousMedia::Ohttp), _) => "OHTTP",
        }
    }

    fn suffix(self) -> &'static str {
        match self {
            HttpVersion::Two => "",
            HttpVersion::Three => "+h3",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpServer {
    pub version: HttpVersion,
    pub name: String,
    pub path: String,
}

impl HttpServer {
    pub fn new(version: HttpVersion, name: impl Into<String>, path: impl Into<String>) -> Self {
        HttpServer {
            version,
            name: name.into(),
            path: path.into(),
        }
    }
}

impl std::fmt::Display for HttpServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}{}", self.name, self.path)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    Udp,

    Tcp,

    Dot {
        server_name: String,
    },

    Doh(HttpServer),

    Doq {
        server_name: String,
    },

    Dnscrypt {
        provider_name: String,
        public_key: [u8; 32],
        resolver: Option<SocketAddr>,
    },

    Odoh {
        proxy: HttpServer,
        target_name: String,
        target_addr: SocketAddr,
    },

    Ohttp {
        relay: HttpServer,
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
            transport: Transport::Doh(HttpServer::new(HttpVersion::Two, server_name, path)),
        }
    }

    pub fn doh3(addr: SocketAddr, server_name: impl Into<String>, path: impl Into<String>) -> Self {
        Upstream {
            endpoint: Endpoint::Direct(addr),
            transport: Transport::Doh(HttpServer::new(HttpVersion::Three, server_name, path)),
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
            transport: Transport::Doh(HttpServer::new(HttpVersion::Two, server_name, path)),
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
            Transport::Odoh { target_name, .. } => {
                format!("{} {target_name} {}", self.label(), self.endpoint)
            }
            _ => format!("{} {}", self.label(), self.endpoint),
        }
    }

    pub fn label(&self) -> String {
        match &self.transport {
            Transport::Udp => self.endpoint.to_string(),
            Transport::Tcp => format!("tcp://{}", self.endpoint),
            Transport::Dot { server_name } => format!("tls://{server_name}"),
            Transport::Doh(server) => match server.version {
                HttpVersion::Two => format!("https://{server}"),
                HttpVersion::Three => format!("h3://{server}"),
            },
            Transport::Doq { server_name } => format!("quic://{server_name}"),
            Transport::Dnscrypt {
                provider_name,
                resolver,
                ..
            } => match resolver {
                Some(_) => format!("dnscrypt://{provider_name} via {}", self.endpoint),
                None => format!("dnscrypt://{provider_name}"),
            },
            Transport::Odoh { proxy, .. } => format!("odoh{}://{proxy}", proxy.version.suffix()),
            Transport::Ohttp {
                relay,
                target_host,
                target_path,
                ..
            } => format!(
                "ohttp{}://{relay}?targethost={target_host}&targetpath={target_path}",
                relay.version.suffix()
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
        addr: SocketAddr,
        proxy: HttpServer,
        target_name: impl Into<String>,
        target_addr: SocketAddr,
    ) -> Self {
        Upstream {
            endpoint: Endpoint::Direct(addr),
            transport: Transport::Odoh {
                proxy,
                target_name: target_name.into(),
                target_addr,
            },
        }
    }

    pub fn ohttp(
        addr: SocketAddr,
        relay: HttpServer,
        target_host: impl Into<String>,
        target_path: impl Into<String>,
        target_name: impl Into<String>,
        target_addr: SocketAddr,
    ) -> Self {
        Upstream {
            endpoint: Endpoint::Direct(addr),
            transport: Transport::Ohttp {
                relay,
                target_host: target_host.into(),
                target_path: target_path.into(),
                target_name: target_name.into(),
                target_addr,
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
            | Transport::Doh(_)
            | Transport::Doq { .. } => None,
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
