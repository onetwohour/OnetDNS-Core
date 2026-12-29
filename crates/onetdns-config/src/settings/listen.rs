//! Listen keys: listener addresses and how they collide, DoH, Oblivious DoH, OHTTP, DNSCrypt,
//! and DDR.

use std::net::SocketAddr;

use super::formats::{advertisable_doh_path, valid_dns_name, valid_doh_path};
use super::invalid;
use super::load::ConfigError;
use super::upstream::valid_upstream_spec;
use crate::keys::Config;

impl Config {
    #[expect(clippy::too_many_lines)]
    pub(super) fn check_listen(&self, soft: &mut Vec<String>) -> Result<(), ConfigError> {
        if !valid_doh_path(&self.doh_path) || !advertisable_doh_path(&self.doh_path) {
            return invalid(format!(
                "doh_path must start with / and hold only letters, digits, -._~!$&()*+,;=:@/ and %XX escapes: {:?}",
                self.doh_path
            ));
        }
        if self.odoh_target && self.listen_doh.is_empty() {
            return invalid(
                "odoh_target needs a DoH listener in listen_doh; Oblivious DoH is served there"
                    .into(),
            );
        }
        if !self.odoh_proxy_targets.is_empty() && self.listen_doh.is_empty() {
            return invalid(
                "odoh_proxy_targets needs a DoH listener in listen_doh; the Oblivious DoH proxy runs there"
                    .into(),
            );
        }
        if self.ohttp_gateway && self.listen_doh.is_empty() {
            return invalid(
                "ohttp_gateway needs a DoH listener in listen_doh; the Oblivious HTTP gateway runs there"
                    .into(),
            );
        }
        if !self.ohttp_relays.is_empty() && self.listen_doh.is_empty() {
            return invalid(
                "ohttp_relays needs a DoH listener in listen_doh; the Oblivious HTTP relay runs there"
                    .into(),
            );
        }
        let doh_prefix = self.doh_path.trim_end_matches('/');
        for (index, relay) in self.ohttp_relays.iter().enumerate() {
            let path = relay.path.as_str();
            // Paths the DoH listener already answers: DoH with or without a client ID, and the
            // gateway and ODoH key configurations.
            let taken = path == self.doh_path
                || path
                    .strip_prefix(doh_prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
                || matches!(
                    path,
                    "/.well-known/ohttp-gateway" | "/.well-known/odohconfigs"
                );
            if !valid_doh_path(path) || taken {
                return invalid(format!(
                    "ohttp_relays[{index}].path needs a path starting with / that the DoH listener does not already serve: {path:?}"
                ));
            }
            if self.ohttp_relays[..index]
                .iter()
                .any(|earlier| earlier.path == path)
            {
                return invalid(format!("ohttp_relays lists the path {path:?} twice"));
            }
            if !valid_odoh_proxy_target(&relay.gateway) {
                return invalid(format!(
                    "ohttp_relays[{index}].gateway needs https://host[:port]/path[#sni] with the gateway's path: {:?}",
                    relay.gateway
                ));
            }
        }
        for (index, target) in self.odoh_proxy_targets.iter().enumerate() {
            if !valid_odoh_proxy_target(target) {
                return invalid(format!(
                    "odoh_proxy_targets needs https://host[:port]/path[#sni] with the target's path: {target:?}"
                ));
            }
            if self.odoh_proxy_targets[..index]
                .iter()
                .any(|earlier| earlier.eq_ignore_ascii_case(target))
            {
                return invalid(format!("odoh_proxy_targets lists {target:?} twice"));
            }
        }
        if !valid_dns_name(&self.dnscrypt_provider_name) {
            return invalid(format!(
                "dnscrypt_provider_name needs a valid DNS name such as 2.dnscrypt-cert.example.com: {:?}",
                self.dnscrypt_provider_name
            ));
        }
        if self.listen.is_empty()
            && self.listen_dot.is_empty()
            && self.listen_doh.is_empty()
            && self.listen_doq.is_empty()
            && self.listen_doh3.is_empty()
            && self.listen_dnscrypt.is_empty()
        {
            soft.push("There are no listening addresses, so no queries are received".into());
        }

        if !self.ddr_name.is_empty() {
            // Advertising without encrypted listeners sends clients to an upgrade they cannot
            // reach.
            if !self.tls_enabled() {
                return Err(ConfigError::Invalid(
                    "ddr_name is set but there is no encrypted listening address to announce; open at least one of listen_dot, listen_doh, listen_doq, or listen_doh3".into(),
                ));
            }
            if !valid_dns_name(&self.ddr_name) {
                return Err(ConfigError::Invalid(format!(
                    "ddr_name '{}' is not a valid DNS name",
                    self.ddr_name
                )));
            }
        }

        let (mut tcp_addrs, udp_addrs) = self.dns_listen_addrs();
        tcp_addrs.extend(self.dashboard_addrs());
        for (addr, label) in tcp_addrs.iter().chain(udp_addrs.iter()) {
            if addr.port() == 0 {
                return Err(ConfigError::Invalid(format!(
                    "{label} listening addresses cannot use port 0: {addr}"
                )));
            }
        }
        // Raft may take any free port, so it joins after the port check.
        tcp_addrs.extend(self.raft_addr().map(|addr| (addr, "cluster_raft_listen")));
        if let Some(msg) =
            first_bind_conflict(&tcp_addrs).or_else(|| first_bind_conflict(&udp_addrs))
        {
            return Err(ConfigError::Invalid(msg));
        }
        if let Some(addr) = self.shared_dashboard_addr() {
            check_shared_dashboard(self, addr)?;
        }

        if !self.proxy_protocol_ports.is_empty() && self.proxy_protocol_trusted.is_empty() {
            soft.push("With PROXY protocol ports set, also set the trusted proxy address ranges in `proxy_protocol_trusted`".into(),);
        }
        Ok(())
    }

    pub(super) fn reject_loop(&self, label: &str, target: SocketAddr) -> Result<(), ConfigError> {
        let mut listeners = [
            &self.listen,
            &self.listen_dot,
            &self.listen_doh,
            &self.listen_doq,
            &self.listen_doh3,
            &self.listen_dnscrypt,
        ]
        .into_iter()
        .flatten();
        if listeners.any(|listener| dns_endpoint_conflicts(*listener, target)) {
            return Err(ConfigError::Invalid(format!(
                "{label}={target} points back to this server's own DNS listening address, which would create a query loop"
            )));
        }
        Ok(())
    }

    /// The addresses DNS listeners open, TCP then UDP, each with the key that names it. DNSCrypt
    /// opens both.
    pub fn dns_listen_addrs(&self) -> ListenAddrs {
        let mut tcp: Vec<(SocketAddr, &'static str)> = Vec::new();
        let mut udp: Vec<(SocketAddr, &'static str)> = Vec::new();
        if self.do_tcp {
            tcp.extend(self.listen.iter().map(|a| (*a, "listen(TCP)")));
        }
        if self.do_udp {
            udp.extend(self.listen.iter().map(|a| (*a, "listen(UDP)")));
        }
        tcp.extend(self.listen_dot.iter().map(|a| (*a, "listen_dot")));
        tcp.extend(self.listen_doh.iter().map(|a| (*a, "listen_doh")));
        udp.extend(self.listen_doq.iter().map(|a| (*a, "listen_doq")));
        udp.extend(self.listen_doh3.iter().map(|a| (*a, "listen_doh3")));
        udp.extend(self.listen_dnscrypt.iter().map(|a| (*a, "listen_dnscrypt")));
        tcp.extend(self.listen_dnscrypt.iter().map(|a| (*a, "listen_dnscrypt")));
        (tcp, udp)
    }

    /// The TCP addresses the dashboard's own listeners open, with their keys. DoH opens a shared
    /// one.
    pub fn dashboard_addrs(&self) -> impl Iterator<Item = (SocketAddr, &'static str)> {
        let https = self
            .control_listen_https
            .filter(|_| self.shared_dashboard_addr().is_none());
        let http = self.control_listen.map(|addr| (addr, "control_listen"));
        http.into_iter()
            .chain(https.map(|addr| (addr, "control_listen_https")))
    }

    /// Whether a DNS listener or the dashboard takes the port of `addr` over TCP.
    pub fn takes_tcp_port(&self, addr: SocketAddr) -> bool {
        let (tcp, _) = self.dns_listen_addrs();
        tcp.into_iter()
            .chain(self.dashboard_addrs())
            .any(|(claim, _)| bind_overlap(claim, addr))
    }
}

/// TCP then UDP addresses with the keys that name them.
pub type ListenAddrs = (
    Vec<(SocketAddr, &'static str)>,
    Vec<(SocketAddr, &'static str)>,
);

/// Whether listeners on `a` and `b` take the same port: the same address, or a wildcard that
/// covers the other, the IPv6 one covering IPv4 as well.
pub fn bind_overlap(a: SocketAddr, b: SocketAddr) -> bool {
    if a.port() != b.port() {
        return false;
    }
    let (a_ip, b_ip) = (a.ip().to_canonical(), b.ip().to_canonical());
    let same_family = a_ip.is_ipv4() == b_ip.is_ipv4();
    let dual_stack_wildcard =
        a_ip.is_ipv6() && a_ip.is_unspecified() || b_ip.is_ipv6() && b_ip.is_unspecified();
    a_ip == b_ip
        || (a_ip.is_unspecified() || b_ip.is_unspecified()) && (same_family || dual_stack_wildcard)
}

/// An `https://` upstream URL with the path proxy requests must name exactly.
fn valid_odoh_proxy_target(raw: &str) -> bool {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return false;
    };
    let endpoint = rest.split('#').next().unwrap_or_default();
    let Some((_, path)) = endpoint.split_once('/') else {
        return false;
    };
    scheme.eq_ignore_ascii_case("https")
        && valid_upstream_spec(raw, false)
        && valid_doh_path(&format!("/{path}"))
}

/// Pointing at itself would loop queries forever. Addresses are normalized, since the answer
/// depends on the bound family.
pub fn dns_endpoint_conflicts(listener: SocketAddr, target: SocketAddr) -> bool {
    if listener.port() != target.port() {
        return false;
    }
    let listener_ip = listener.ip().to_canonical();
    let target_ip = target.ip().to_canonical();
    listener_ip == target_ip
        || listener_ip.is_unspecified()
            && (target_ip.is_loopback() || target_ip.is_unspecified())
            && (listener_ip.is_ipv6() || listener_ip.is_ipv4() == target_ip.is_ipv4())
}

fn first_bind_conflict(addrs: &[(SocketAddr, &str)]) -> Option<String> {
    for i in 0..addrs.len() {
        for j in (i + 1)..addrs.len() {
            let (a, la) = addrs[i];
            let (b, lb) = addrs[j];
            if bind_overlap(a, b) {
                let (a_ip, b_ip) = (a.ip().to_canonical(), b.ip().to_canonical());
                if a_ip == b_ip {
                    return Some(format!(
                        "Listening address conflict: {la}={a} and {lb}={b} are the same address"
                    ));
                }
                let a_covers_b =
                    a_ip.is_unspecified() && (a_ip.is_ipv6() || !b_ip.is_unspecified());
                let ((wide, wide_label), (narrow, narrow_label)) = if a_covers_b {
                    ((a, la), (b, lb))
                } else {
                    ((b, lb), (a, la))
                };
                return Some(format!(
                    "Listening address conflict: {wide_label}={wide} already covers {narrow_label}={narrow}; keep only one of them"
                ));
            }
        }
    }
    None
}

/// DoH and the dashboard split a shared address by path, so their paths must not overlap. The
/// handshake comes before the path: browsers send no client certificate, so `tls_client_ca` is
/// refused there, and one key exchange policy serves both.
fn check_shared_dashboard(cfg: &Config, addr: SocketAddr) -> Result<(), ConfigError> {
    if cfg.tls_client_ca.is_some() {
        return Err(ConfigError::Invalid(format!(
            "tls_client_ca cannot be used while control_listen_https shares {addr} with listen_doh: browsers send no client certificate. Give the dashboard its own address or remove tls_client_ca"
        )));
    }
    if cfg.control_tls_key_exchange != cfg.tls_key_exchange {
        return Err(ConfigError::Invalid(format!(
            "control_tls_key_exchange and tls_key_exchange must match while control_listen_https shares {addr} with listen_doh: one handshake serves both. Set them to the same value or give the dashboard its own address"
        )));
    }
    let taken = onetdns_core::dashboard_path_overlap(&cfg.doh_path, true)
        .map(|dashboard| ("doh_path", cfg.doh_path.as_str(), dashboard))
        .or_else(|| {
            cfg.ohttp_relays.iter().find_map(|relay| {
                onetdns_core::dashboard_path_overlap(&relay.path, false)
                    .map(|dashboard| ("ohttp_relays", relay.path.as_str(), dashboard))
            })
        });
    if let Some((key, path, dashboard)) = taken {
        return Err(ConfigError::Invalid(format!(
            "{key} path {path:?} overlaps the dashboard path {dashboard} on {addr}, which control_listen_https shares with listen_doh; choose another path"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// A source address that fails to parse would turn into none, and an unknown ACME method would
    /// run as another, so the stored value and the behavior would disagree.
    fn unusable_protocol_values_are_rejected() {
        for text in [
            "query_source = \"not-an-ip\"\n",
            "query_source = \"::1\"\n",
            "query_source_v6 = \"127.0.0.1\"\n",
            "edns_padding_block = 70000\n",
            "edns_tcp_keepalive_secs = 100000\n",
            "ecs_mode = \"send\"\n",
            "doh_path = \"\"\n",
            "doh_path = \"no-slash\"\n",
            "doh_path = \"/a b\"\n",
            "odoh_target = true\n",
            "ohttp_gateway = true\n",
            "[[ohttp_relays]]\npath = \"/relay\"\ngateway = \"https://gw.example/.well-known/ohttp-gateway\"\n",
            "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/dns-query\"\ngateway = \"https://gw.example/g\"\n",
            "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/dns-query/client\"\ngateway = \"https://gw.example/g\"\n",
            "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/.well-known/ohttp-gateway\"\ngateway = \"https://gw.example/g\"\n",
            "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"relay\"\ngateway = \"https://gw.example/g\"\n",
            "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/relay\"\ngateway = \"https://gw.example\"\n",
            "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/relay\"\ngateway = \"http://gw.example/g\"\n",
            "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/relay\"\ngateway = \"https://gw.example/g\"\n[[ohttp_relays]]\npath = \"/relay\"\ngateway = \"https://other.example/g\"\n",
            "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/relay\"\n",
            "odoh_proxy_targets = [\"https://odoh.example/dns-query\"]\n",
            "listen_doh = [\"127.0.0.1:8443\"]\nodoh_proxy_targets = [\"https://odoh.example\"]\n",
            "listen_doh = [\"127.0.0.1:8443\"]\nodoh_proxy_targets = [\"tls://odoh.example/q\"]\n",
            "listen_doh = [\"127.0.0.1:8443\"]\nodoh_proxy_targets = [\"https://odoh.example/a b\"]\n",
            "listen_doh = [\"127.0.0.1:8443\"]\nodoh_proxy_targets = [\"https://odoh.example/q?x=1\"]\n",
            "listen_doh = [\"127.0.0.1:8443\"]\nodoh_proxy_targets = [\"https://odoh.example/q\", \"https://ODOH.example/q\"]\n",
            "dnscrypt_provider_name = \"\"\n",
            "dnscrypt_provider_name = \"not a name!\"\n",
            "acme_challenge = \"tls-alpn-01\"\n",
            "update_channel = \"beta\"\n",
            "acme_directory_url = \"not a url\"\n",
            "acme_directory_url = \"http://ca.example/dir\"\n",
            "acme_contact_email = \"not-an-email\"\n",
            "acme_domains = [\"bad name!\"]\n",
            "acme_domains = [\"*.example.com\"]\n",
            "acme_cert_file = \"\"\n",
            "acme_cert_file = \"cert.pem\"\n",
        ] {
            assert!(Config::from_toml_str(text).is_err(), "{text:?}");
        }
        Config::from_toml_str("acme_directory_url = \"http://127.0.0.1:14000/dir\"\nacme_challenge = \"dns01\"\nacme_domains = [\"*.example.com\", \"dns.example.com\"]\nacme_contact_email = \"ops@example.com\"\nacme_cert_file = \"c.pem\"\nacme_key_file = \"k.pem\"\necs_mode = \"send\"\necs_custom_ip = \"203.0.113.0\"\nquery_source = \"127.0.0.1\"\nedns_tcp_keepalive_secs = 6553\n")
            .expect("쓸 수 있는 값은 받아들인다");
        Config::from_toml_str("listen_doh = [\"127.0.0.1:8443\"]\nodoh_target = true\n")
            .expect("an ODoH target with a DoH listener");
        Config::from_toml_str("listen_doh = [\"127.0.0.1:8443\"]\nohttp_gateway = true\n")
            .expect("an OHTTP gateway with a DoH listener");
        let relays = Config::from_toml_str(
            "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/relay/a\"\ngateway = \"https://gw.example/.well-known/ohttp-gateway\"\n[[ohttp_relays]]\npath = \"/dns-queryx\"\ngateway = \"https://[2001:db8::1]:8443/g#gw.example\"\n",
        )
        .expect("OHTTP relays with a DoH listener");
        assert_eq!(relays.ohttp_relays[0].path, "/relay/a");
        assert_eq!(
            relays.ohttp_relays[1].gateway,
            "https://[2001:db8::1]:8443/g#gw.example"
        );
        Config::from_toml_str("listen_doh = [\"127.0.0.1:8443\"]\nodoh_proxy_targets = [\"https://odoh.example/dns-query\", \"https://[2001:db8::1]:8443/q#odoh.example\"]\n")
            .expect("ODoH proxy targets with a DoH listener");
    }

    #[test]
    /// A URI template would change these, so DDR and DNR would advertise a path no listener has.
    fn a_doh_path_a_uri_template_would_change_is_rejected() {
        for path in ["/a{b}", "/dns'query", "/쿼리", "/a|b", "/q%4", "/q%zz"] {
            let text = format!("doh_path = \"{path}\"\n");
            assert!(Config::from_toml_str(&text).is_err(), "{path}");
        }
        for path in ["/dns-query", "/q%41", "/a/b~c_d.e-f!$&()*+,;=:@"] {
            let text = format!("doh_path = \"{path}\"\n");
            assert!(Config::from_toml_str(&text).is_ok(), "{path}");
        }
    }

    #[test]
    fn a_wildcard_listener_names_the_address_it_already_covers() {
        let reason = |listen: &[&str]| {
            let config = Config {
                listen: listen.iter().map(|a| a.parse().unwrap()).collect(),
                ..Config::default()
            };
            match config.validate() {
                Err(ConfigError::Invalid(msg)) => msg,
                other => panic!("{listen:?} was not rejected: {other:?}"),
            }
        };
        assert!(reason(&["127.0.0.1:53", "0.0.0.0:53"])
            .contains("listen(TCP)=0.0.0.0:53 already covers listen(TCP)=127.0.0.1:53"),);
        assert!(reason(&["0.0.0.0:53", "[::]:53"])
            .contains("listen(TCP)=[::]:53 already covers listen(TCP)=0.0.0.0:53"));
        assert!(reason(&["127.0.0.1:53", "127.0.0.1:53"]).contains("are the same address"));
        assert!(reason(&["127.0.0.1:53", "[::ffff:127.0.0.1]:53"]).contains("are the same address"));
        assert!(reason(&["0.0.0.0:53", "[::ffff:192.0.2.1]:53"]).contains("already covers"));
    }

    #[test]
    fn rejects_port_zero_listener() {
        assert!(Config::from_toml_str("listen = [\"127.0.0.1:0\"]\n").is_err());
        assert!(Config::from_toml_str(
            "listen = [\"127.0.0.1:53\"]\nlisten_dot = [\"0.0.0.0:0\"]\n"
        )
        .is_err());
    }

    #[test]
    fn rejects_same_transport_listener_conflict() {
        assert!(Config::from_toml_str("listen = [\"0.0.0.0:53\", \"0.0.0.0:53\"]\n").is_err());

        assert!(Config::from_toml_str("listen = [\"0.0.0.0:53\", \"127.0.0.1:53\"]\n").is_err());

        assert!(
            Config::from_toml_str("listen = [\"127.0.0.1:53\", \"192.168.1.1:5353\"]\n").is_ok()
        );

        assert!(Config::from_toml_str("listen = [\"[::]:53\", \"0.0.0.0:53\"]\n").is_err());
    }

    #[test]
    /// DNSCrypt opens each address for both UDP and TCP; listed on the UDP side only, a port shared
    /// with DoT or DoH would pass the check and then silently lose a listener at startup.
    fn dnscrypt_address_conflicts_with_tcp_listeners_too() {
        let doh = "listen_doh = [\"127.0.0.1:8443\"]\nlisten_dnscrypt = [\"127.0.0.1:8443\"]\n";
        assert!(
            Config::from_toml_str(doh).is_err(),
            "DoH 와 포트가 겹치면 거부해야 합니다"
        );

        let dot = "listen_dot = [\"127.0.0.1:853\"]\nlisten_dnscrypt = [\"127.0.0.1:853\"]\n";
        assert!(
            Config::from_toml_str(dot).is_err(),
            "DoT 와 포트가 겹치면 거부해야 합니다"
        );

        let apart = "listen_doh = [\"127.0.0.1:8443\"]\nlisten_dnscrypt = [\"127.0.0.1:8444\"]\n";
        assert!(
            Config::from_toml_str(apart).is_ok(),
            "포트가 다르면 함께 열 수 있습니다"
        );
    }

    #[test]
    fn ddr_name_requires_a_reachable_encrypted_listener() {
        // Nothing to advertise would send clients somewhere they cannot reach.
        assert!(Config::from_toml_str("ddr_name = \"dns.example.net\"\n").is_err());
        assert!(Config::from_toml_str(
            "ddr_name = \"dns.example.net\"\nlisten_dnscrypt = [\"127.0.0.1:5443\"]\n"
        )
        .is_err());

        // Encrypted listeners need a certificate source.
        const CERT: &str = "tls_self_signed_host = \"dns.example.net\"\n";
        for key in ["listen_dot", "listen_doh", "listen_doq", "listen_doh3"] {
            let toml =
                format!("ddr_name = \"dns.example.net\"\n{key} = [\"127.0.0.1:8853\"]\n{CERT}");
            assert!(
                Config::from_toml_str(&toml).is_ok(),
                "{key}만 열려 있어도 알릴 것이 있습니다"
            );
        }

        let with_dot =
            |name: &str| format!("ddr_name = \"{name}\"\nlisten_dot = [\"127.0.0.1:853\"]\n{CERT}");
        assert!(Config::from_toml_str(&with_dot("dns.example.net.")).is_ok());
        assert!(Config::from_toml_str(&with_dot("dns..example")).is_err());
        assert!(Config::from_toml_str(&with_dot("dns example")).is_err());
        assert!(Config::from_toml_str(&with_dot(&"a".repeat(64))).is_err());

        // Empty, the default, requires nothing.
        assert!(Config::from_toml_str("ddr_name = \"\"\n").is_ok());
    }
}
