//! The encrypted listeners this server advertises: in RFC 9462 DDR answers, and as RFC 9463 DNR in
//! DHCPv4, DHCPv6 and router advertisements, at the DNS server addresses each of them hands out.

use std::net::{IpAddr, SocketAddr};

use onetdns_config::Config;
use onetdns_edge::dnr::Instance;
use onetdns_proto::Name;

use crate::resolver::layers::DdrEndpoint;

/// The DDR name as the ADN and the encrypted endpoints with the addresses they listen on. Edge
/// services put it in their identity, so a change to it restarts them.
#[derive(Debug, PartialEq)]
pub(crate) struct Source {
    adn: String,
    endpoints: Vec<(DdrEndpoint, Vec<IpAddr>)>,
}

impl Source {
    /// `None` without `ddr_name`, which turns DDR off as well.
    pub(crate) fn new(cfg: &Config) -> Option<Self> {
        (!cfg.ddr_name.is_empty()).then(|| Source {
            adn: cfg.ddr_name.clone(),
            endpoints: encrypted_endpoints(cfg),
        })
    }

    /// One instance per endpoint, carrying the `announced` DNS server addresses it listens on. An
    /// endpoint that listens on none of them is left out, so the result is empty when no encrypted
    /// listener is reachable at an announced address.
    pub(crate) fn instances<A>(&self, announced: &[A]) -> Result<Vec<Instance<A>>, String>
    where
        A: Copy + Into<IpAddr>,
    {
        self.instances_where(announced, assigned_here)
    }

    /// [`Source::instances`] with `here` telling the addresses this host has.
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

/// Clients discard loopback and multicast addresses, and one discarded address can void a whole
/// DHCPv4 option.
fn usable(addr: IpAddr) -> bool {
    !(addr.is_unspecified() || addr.is_loopback() || addr.is_multicast())
}

/// A wildcard listener takes only the addresses this host has: the list may name another server,
/// which need not run the same service.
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

/// Encrypted transports DDR and DNR advertise, most widely supported first so upgrades succeed
/// more often, one per open port with the addresses it listens on. Empty without encrypted
/// listeners.
pub(crate) fn encrypted_endpoints(cfg: &Config) -> Vec<(DdrEndpoint, Vec<IpAddr>)> {
    // The dohpath must be a URI template with the dns variable (RFC 9461).
    let dohpath = format!("{}{{?dns}}", cfg.doh_path);
    let mut out: Vec<(DdrEndpoint, Vec<IpAddr>)> = Vec::new();
    // The Oblivious HTTP gateway runs on the DoH listeners only.
    for (priority, alpn, addrs, path, ohttp) in [
        (
            1u16,
            &["h2"][..],
            &cfg.listen_doh,
            Some(dohpath.clone()),
            cfg.ohttp_gateway,
        ),
        (2, &["h3"][..], &cfg.listen_doh3, Some(dohpath), false),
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
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    /// `doh1.example.com.` from the RFC 9463 example, 18 bytes.
    const ADN: &[u8] = b"\x04doh1\x07example\x03com\x00";
    /// alpn h2, port 443, dohpath `/q{?dns}`; 25 bytes.
    const DOH_PARAMS: &[u8] =
        b"\x00\x01\x00\x03\x02h2\x00\x03\x00\x02\x01\xbb\x00\x07\x00\x08/q{?dns}";
    /// alpn dot, port 853.
    const DOT_PARAMS: &[u8] = b"\x00\x01\x00\x04\x03dot\x00\x03\x00\x02\x03\x55";

    fn config(listen: &str) -> Config {
        Config::from_toml_str(&format!(
            "ddr_name = \"doh1.example.com\"\ndoh_path = \"/q\"\n{listen}\n\
             tls_self_signed_host = \"doh1.example.com\"\n"
        ))
        .expect("유효한 DDR 설정")
    }

    fn instance<A>(addrs: Vec<A>) -> Instance<A> {
        Instance {
            priority: 1,
            adn: Box::from(ADN),
            addrs,
            params: Box::from(DOH_PARAMS),
        }
    }

    #[test]
    fn instances_reuse_the_ddr_name_and_parameters() {
        let cfg =
            config("listen_doh = [\"192.168.1.10:443\"]\nlisten_dot = [\"192.168.1.10:853\"]");
        let source = Source::new(&cfg).expect("ddr_name이 있으면 DNR도 켜짐");
        let lan = Ipv4Addr::new(192, 168, 1, 10);
        let instances = source.instances(&[lan]).unwrap();
        assert_eq!(instances.len(), 2);
        assert_eq!(instances[0], instance(vec![lan]));
        assert_eq!(&*instances[1].params, DOT_PARAMS);
        assert_eq!(instances[1].priority, 3);
    }

    #[test]
    fn nothing_is_announced_without_ddr_name_or_a_reachable_listener() {
        assert!(Source::new(&Config::default()).is_none());

        let lan = Ipv4Addr::new(192, 168, 1, 10);
        for listen in [
            "listen_doh = [\"127.0.0.1:443\"]",
            "listen_doh = [\"192.168.1.20:443\"]",
        ] {
            let source = Source::new(&config(listen)).unwrap();
            assert!(
                source.instances(&[lan]).unwrap().is_empty(),
                "{listen}: 알린 주소에서 받지 않는 리스너는 알리지 않습니다"
            );
        }
        let source = Source::new(&config("listen_doh = [\"0.0.0.0:443\"]")).unwrap();
        assert!(source.instances::<Ipv4Addr>(&[]).unwrap().is_empty());
        for unusable in [
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::new(224, 0, 0, 1),
        ] {
            assert!(
                source.instances(&[unusable]).unwrap().is_empty(),
                "클라이언트가 버리는 {unusable}"
            );
        }
    }

    #[test]
    fn an_announced_address_needs_a_listener_that_takes_it() {
        let lan4 = Ipv4Addr::new(192, 168, 1, 10);
        let other4 = Ipv4Addr::new(192, 168, 1, 11);
        let lan6: Ipv6Addr = "fd00::53".parse().unwrap();

        let exact = Source::new(&config("listen_doh = [\"192.168.1.10:443\"]")).unwrap();
        assert_eq!(exact.instances(&[lan4, other4]).unwrap()[0].addrs, [lan4]);

        let here = |_| true;
        let any4 = Source::new(&config("listen_doh = [\"0.0.0.0:443\"]")).unwrap();
        assert!(any4.instances_where(&[lan6], here).unwrap().is_empty());
        // Another server in the list need not run the service.
        let only_lan4 = |addr| addr == IpAddr::V4(lan4);
        assert_eq!(
            any4.instances_where(&[lan4, other4], only_lan4).unwrap()[0].addrs,
            [lan4]
        );

        // The unspecified IPv6 address takes IPv4 as well.
        let any6 = Source::new(&config("listen_doh = [\"[::]:443\"]")).unwrap();
        assert_eq!(
            any6.instances_where(&[lan6], here).unwrap()[0].addrs,
            [lan6]
        );
        assert_eq!(
            any6.instances_where(&[lan4], here).unwrap()[0].addrs,
            [lan4]
        );
        assert!(any6.instances_where(&[lan4], |_| false).unwrap().is_empty());
    }

    #[test]
    fn only_an_address_this_host_has_counts_as_here() {
        assert!(assigned_here(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        // A documentation address, which no host has.
        assert!(!assigned_here(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
    }

    #[test]
    fn ddr_endpoints_follow_the_configured_encrypted_listeners() {
        let mut cfg = Config::default();
        assert!(
            ddr_endpoints_from(&cfg).is_empty(),
            "열린 암호화 수신 주소가 없으면 알릴 것도 없습니다"
        );

        cfg.doh_path = "/q".to_string();
        cfg.listen_doh = vec![
            "127.0.0.1:443".parse().unwrap(),
            "[::1]:443".parse().unwrap(),
            "127.0.0.1:8443".parse().unwrap(),
        ];
        cfg.listen_dot = vec!["127.0.0.1:853".parse().unwrap()];
        let endpoints = ddr_endpoints_from(&cfg);

        // A port served on several addresses is advertised once, with those addresses for DNR.
        let doh: Vec<_> = endpoints.iter().filter(|e| e.alpn == ["h2"]).collect();
        assert_eq!(doh.len(), 2);
        assert_eq!(doh[0].port, 443);
        assert_eq!(doh[1].port, 8443);
        let listening: Vec<Vec<IpAddr>> = encrypted_endpoints(&cfg)
            .into_iter()
            .filter(|(endpoint, _)| endpoint.alpn == ["h2"])
            .map(|(_, addrs)| addrs)
            .collect();
        assert_eq!(
            listening,
            [
                vec![
                    IpAddr::from(Ipv4Addr::LOCALHOST),
                    IpAddr::from(Ipv6Addr::LOCALHOST)
                ],
                vec![IpAddr::from(Ipv4Addr::LOCALHOST)],
            ]
        );
        assert!(doh.iter().all(|e| e.dohpath.as_deref() == Some("/q{?dns}")));
        assert!(
            endpoints.iter().all(|e| !e.ohttp),
            "ohttp is announced only with the gateway on"
        );

        let dot: Vec<_> = endpoints.iter().filter(|e| e.alpn == ["dot"]).collect();
        assert_eq!(dot.len(), 1);
        assert_eq!(dot[0].port, 853);
        assert!(dot[0].dohpath.is_none(), "DoT에는 dohpath가 없습니다");

        assert!(
            endpoints.iter().all(|e| e.priority != 0),
            "우선순위 0은 별칭 형식이라 승격 안내로 쓸 수 없습니다"
        );
        assert!(
            doh[0].priority < dot[0].priority,
            "지원 폭이 넓은 전송을 먼저 권합니다"
        );

        // DNSCrypt has no ALPN for SVCB, so it is not advertised.
        cfg.listen_dnscrypt = vec!["127.0.0.1:5443".parse().unwrap()];
        assert_eq!(ddr_endpoints_from(&cfg).len(), endpoints.len());

        // The gateway answers on the DoH listeners, so only their records carry ohttp.
        cfg.ohttp_gateway = true;
        cfg.listen_doh3 = vec!["127.0.0.1:443".parse().unwrap()];
        for endpoint in ddr_endpoints_from(&cfg) {
            assert_eq!(endpoint.ohttp, endpoint.alpn == ["h2"], "{endpoint:?}");
        }
    }
}
