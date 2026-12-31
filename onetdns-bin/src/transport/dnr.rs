use std::net::{IpAddr, SocketAddr};

use onetdns_config::Config;
use onetdns_edge::dnr::Instance;
use onetdns_proto::Name;

use crate::resolver::layers::DdrEndpoint;

/// Part of the edge services' identity, so a change restarts them.
#[derive(Debug, PartialEq)]
pub(crate) struct Source {
    adn: String,
    endpoints: Vec<(DdrEndpoint, Vec<IpAddr>)>,
}

impl Source {
    pub(crate) fn new(cfg: &Config) -> Option<Self> {
        (!cfg.ddr_name.is_empty()).then(|| Source {
            adn: cfg.ddr_name.clone(),
            endpoints: encrypted_endpoints(cfg),
        })
    }

    pub(crate) fn instances<A>(&self, announced: &[A]) -> Result<Vec<Instance<A>>, String>
    where
        A: Copy + Into<IpAddr>,
    {
        self.instances_where(announced, assigned_here)
    }

    fn instances_where<A>(
        &self,
        announced: &[A],
        here: impl Fn(IpAddr) -> bool,
    ) -> Result<Vec<Instance<A>>, String>
    where
        A: Copy + Into<IpAddr>,
    {
        let adn = Name::from_str(&self.adn).map_err(|error| {
            format!(
                "Could not turn ddr_name '{}' into a DNS name: {error}",
                self.adn
            )
        })?;
        let mut out = Vec::new();
        for (endpoint, listen) in &self.endpoints {
            let addrs: Vec<A> = announced
                .iter()
                .copied()
                .filter(|addr| {
                    let addr = (*addr).into();
                    usable(addr) && listens_on(listen, addr, &here)
                })
                .collect();
            if addrs.is_empty() {
                continue;
            }
            let params = endpoint.svc_params()?;
            out.push(
                Instance::new(
                    endpoint.priority,
                    adn.as_uncompressed_wire(),
                    addrs,
                    &params,
                )
                .ok_or("A DDR service parameter exceeds 65,535 bytes")?,
            );
        }
        Ok(out)
    }
}

/// One address a client discards can void a whole DHCPv4 option.
fn usable(addr: IpAddr) -> bool {
    !(addr.is_unspecified() || addr.is_loopback() || addr.is_multicast())
}

/// The list may name another server, which need not run the same service.
fn listens_on(listen: &[IpAddr], addr: IpAddr, here: impl Fn(IpAddr) -> bool) -> bool {
    let wildcard = |bound: &IpAddr| match bound {
        IpAddr::V4(ip) => ip.is_unspecified() && addr.is_ipv4(),
        IpAddr::V6(_) => onetdns_core::listen::is_dual_stack(SocketAddr::new(*bound, 0)),
    };
    listen.contains(&addr) || (listen.iter().any(wildcard) && here(addr))
}

/// Only an address this host has takes a bind.
fn assigned_here(addr: IpAddr) -> bool {
    onetdns_core::udp::bind(SocketAddr::new(addr, 0)).is_ok()
}

/// Most widely supported first, so upgrades succeed more often.
pub(crate) fn encrypted_endpoints(cfg: &Config) -> Vec<(DdrEndpoint, Vec<IpAddr>)> {
    // RFC 9461 wants a URI template with the dns variable.
    let dohpath = format!("{}{{?dns}}", cfg.doh_path);
    let mut out: Vec<(DdrEndpoint, Vec<IpAddr>)> = Vec::new();
    for (priority, alpn, addrs, path, ohttp) in [
        (
            1u16,
            &["h2"][..],
            &cfg.listen_doh,
            Some(dohpath.clone()),
            cfg.ohttp_gateway,
        ),
        (
            2,
            &["h3"][..],
            &cfg.listen_doh3,
            Some(dohpath),
            cfg.ohttp_gateway,
        ),
        (3, &["dot"][..], &cfg.listen_dot, None, false),
        (4, &["doq"][..], &cfg.listen_doq, None, false),
    ] {
        let transport = out.len();
        for addr in addrs {
            match out[transport..]
                .iter_mut()
                .find(|(endpoint, _)| endpoint.port == addr.port())
            {
                Some((_, ips)) => ips.push(addr.ip()),
                None => out.push((
                    DdrEndpoint {
                        priority,
                        alpn,
                        port: addr.port(),
                        dohpath: path.clone(),
                        ohttp,
                    },
                    vec![addr.ip()],
                )),
            }
        }
    }
    out
}

pub(crate) fn ddr_endpoints_from(cfg: &Config) -> Vec<DdrEndpoint> {
    encrypted_endpoints(cfg)
        .into_iter()
        .map(|(endpoint, _)| endpoint)
        .collect()
}

#[cfg(test)]
#[path = "../../tests/unit/transport/dnr.rs"]
mod tests;
