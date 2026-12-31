use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use onetdns_config::Config;
use onetdns_forward::{HttpServer, HttpVersion, TrustStore, Upstream};
use onetdns_proto::{Message, RecordType};

use super::client::{
    describe, forwarder_exchange, http, plain_exchange, proxy_trusted, query, tftp_read,
};
use super::expect::{
    check_blocked, check_probe, check_unlisted, expect_probe, expect_refused,
    tls_upstream_rejected, Expect,
};
use super::fixtures::{Fixtures, Secrets};
use super::kdig::kdig_probes;
use super::net::{loopback, probe_source};
use super::rows::{control_port, RowConfig};
use super::server::{provider_public_key, UpstreamServer, UPSTREAM_PROVIDER};
use super::{READY_TIMEOUT, SERVER_NAME, UPSTREAM_NAME};

pub struct Probe<'a> {
    pub fixtures: &'a Fixtures,
    pub upstream: &'a UpstreamServer,
    pub secrets: &'a Secrets,
    pub external: bool,
}

fn trust_source(probe: &Probe, dir: &Path, cfg: &Config) -> Vec<u8> {
    let mut pem = if cfg.tls_self_signed_host.is_some() {
        std::fs::read(dir.join("tls-self-signed.pem")).unwrap_or_default()
    } else {
        probe.fixtures.server_pem.clone()
    };
    pem.extend_from_slice(&probe.fixtures.upstream_pem);
    pem
}

impl Probe<'_> {
    fn server_trust(&self, dir: &Path, cfg: &Config) -> Arc<TrustStore> {
        Arc::new(TrustStore::from_pem(&trust_source(self, dir, cfg)))
    }

    #[expect(clippy::too_many_lines)]
    pub fn run(&self, row: &RowConfig, dir: &Path) -> Vec<String> {
        let cfg = &row.cfg;
        let mut failures = Vec::new();
        let expect = expect_probe(cfg, self.external);
        let trust = self.server_trust(dir, cfg);
        let mut id = 0x4000u16;
        let mut next = |name: &str, qtype| {
            id = id.wrapping_add(1);
            query(id, name, qtype)
        };
        let mut record = |label: String, result: Result<(), String>| {
            if let Err(error) = result {
                failures.push(format!("{label}: {error}"));
            }
        };
        // Strict cookies answer a cookieless UDP query with TC, which sends it to TCP.
        let strict = cfg.cookies == onetdns_config::CookieMode::Strict;
        let turned_away = |addr: &SocketAddr, udp: bool| {
            (!udp || strict)
                && (cfg.proxy_protocol_ports.contains(&addr.port()) && !proxy_trusted(cfg, addr)
                    || !cfg.do_tcp)
        };
        let unlisted = |addr: &SocketAddr| {
            let source = probe_source(addr);
            cfg.acl_unlisted_effect()
                .filter(|_| !cfg.acl_allow.iter().any(|net| net.contains(&source)))
        };
        let judge = |addr: &SocketAddr,
                     plain: bool,
                     result: Result<Message, String>,
                     check: &dyn Fn(&Message) -> Result<(), String>| {
            match unlisted(addr) {
                Some(effect) => check_unlisted(effect, plain, result),
                None => result.and_then(|answer| check(&answer)),
            }
        };
        let rejected = tls_upstream_rejected(cfg, self.external);
        let unverified = |addr: &SocketAddr, result: Result<Message, String>| match unlisted(addr) {
            Some(effect) => check_unlisted(effect, false, result),
            None => expect_refused(result, "폐기 여부를 확인할 수 없는 상류로 중계했습니다"),
        };
        for addr in &cfg.listen {
            for udp in [true, false] {
                if (udp && !cfg.do_udp) || (!udp && !cfg.do_tcp) {
                    continue;
                }
                let request = next(expect.name(), RecordType::A);
                let result = plain_exchange(cfg, *addr, &request, udp);
                let label = format!("Do53 {} {addr}", if udp { "UDP" } else { "TCP" });
                // Over UDP the access list answers before strict cookies send the query to TCP.
                let acl_first = udp && unlisted(addr).is_some();
                record(
                    label,
                    if turned_away(addr, udp) && !acl_first {
                        expect_refused(result, "TCP 로 다시 물을 수 없는 질의에 답했습니다")
                    } else {
                        judge(addr, true, result, &|answer| check_probe(expect, answer))
                    },
                );
            }
        }

        let encrypted: Vec<(&SocketAddr, String, Upstream)> = [
            cfg.listen_dot
                .iter()
                .map(|addr| {
                    (
                        addr,
                        format!("DoT {addr}"),
                        Upstream::dot(*addr, SERVER_NAME),
                    )
                })
                .collect::<Vec<_>>(),
            cfg.listen_doh
                .iter()
                .map(|addr| {
                    (
                        addr,
                        format!("DoH {addr}"),
                        Upstream::doh(*addr, SERVER_NAME, cfg.doh_path.clone()),
                    )
                })
                .collect(),
            cfg.listen_doq
                .iter()
                .map(|addr| {
                    (
                        addr,
                        format!("DoQ {addr}"),
                        Upstream::doq(*addr, SERVER_NAME),
                    )
                })
                .collect(),
            cfg.listen_doh3
                .iter()
                .map(|addr| {
                    (
                        addr,
                        format!("DoH3 {addr}"),
                        Upstream::doh3(*addr, SERVER_NAME, cfg.doh_path.clone()),
                    )
                })
                .collect(),
        ]
        .concat();
        let mtls = cfg.tls_client_ca.is_some();
        const NO_CLIENT_CERT: &str = "tls_client_ca 가 있는데 클라이언트 인증서 없이 답했습니다";
        for (addr, label, upstream) in encrypted {
            let request = next(expect.name(), RecordType::A);
            let result = forwarder_exchange(upstream, &trust, &request);
            record(
                label,
                if mtls {
                    expect_refused(result, NO_CLIENT_CERT)
                } else {
                    judge(addr, false, result, &|answer| check_probe(expect, answer))
                },
            );
        }

        let provider_key = provider_public_key(dir);
        for addr in &cfg.listen_dnscrypt {
            let Some(key) = provider_key else {
                record(
                    format!("DNSCrypt {addr}"),
                    Err("제공자 키 파일이 없습니다".into()),
                );
                continue;
            };
            let request = next(expect.name(), RecordType::A);
            let result = forwarder_exchange(
                Upstream::dnscrypt(*addr, cfg.dnscrypt_provider_name.clone(), key, None),
                &trust,
                &request,
            );
            record(
                format!("DNSCrypt {addr}"),
                judge(addr, false, result, &|answer| check_probe(expect, answer)),
            );
            let target = loopback(self.upstream.ports["dnscrypt"]);
            let relays = cfg.dnscrypt_relay
                && cfg.dnscrypt_relay_ports.contains(&target.port())
                && cfg
                    .dnscrypt_relay_allow_targets
                    .iter()
                    .any(|net| net.contains(&target.ip()));
            let request = next("a.probe.test", RecordType::A);
            let result = forwarder_exchange(
                Upstream::dnscrypt(
                    target,
                    UPSTREAM_PROVIDER,
                    self.upstream.public_key,
                    Some(*addr),
                ),
                &trust,
                &request,
            );
            record(
                format!("DNSCrypt relay {addr}"),
                match (relays, result) {
                    (true, result) => judge(addr, false, result, &|answer| {
                        check_probe(Expect::Upstream, answer)
                    }),
                    (false, Ok(answer)) => Err(format!(
                        "릴레이가 꺼졌거나 대상이 허용되지 않았는데 답이 왔습니다: {}",
                        describe(&answer)
                    )),
                    (false, Err(_)) => Ok(()),
                },
            );
        }

        let upstream_doh = loopback(self.upstream.ports["doh"]);
        let by_h2 = cfg.listen_doh.iter().map(|addr| (addr, HttpVersion::Two));
        let by_h3 = cfg.listen_doh3.iter();
        let by_h3 = by_h3.map(|addr| (addr, HttpVersion::Three));
        for (addr, version) in by_h2.chain(by_h3) {
            let over = match version {
                HttpVersion::Two => "HTTP/2",
                HttpVersion::Three => "HTTP/3",
            };
            let target_host = format!("127.0.0.1:{}", upstream_doh.port());
            let proxies = cfg
                .odoh_proxy_targets
                .iter()
                .any(|url| url.contains(&target_host));
            let request = next("a.probe.test", RecordType::A);
            let result = forwarder_exchange(
                Upstream::odoh(
                    *addr,
                    HttpServer::new(
                        version,
                        SERVER_NAME,
                        onetdns_forward::odoh::proxy_request_path(
                            &cfg.doh_path,
                            &target_host,
                            "/dns-query",
                        ),
                    ),
                    UPSTREAM_NAME,
                    upstream_doh,
                ),
                &trust,
                &request,
            );
            record(
                format!("ODoH proxy over {over} {addr}"),
                match (proxies && !mtls, result) {
                    (true, result) if rejected => unverified(addr, result),
                    (true, result) => judge(addr, false, result, &|answer| {
                        check_probe(Expect::Upstream, answer)
                    }),
                    (false, Ok(answer)) => Err(format!(
                        "목록에 없는 대상이나 클라이언트 인증서 없이 중계했습니다: {}",
                        describe(&answer)
                    )),
                    (false, Err(_)) => Ok(()),
                },
            );
            for relay in &cfg.ohttp_relays {
                let request = next("a.probe.test", RecordType::A);
                let result = forwarder_exchange(
                    Upstream::ohttp(
                        *addr,
                        HttpServer::new(version, SERVER_NAME, relay.path.clone()),
                        UPSTREAM_NAME,
                        "/dns-query",
                        UPSTREAM_NAME,
                        upstream_doh,
                    ),
                    &trust,
                    &request,
                );
                record(
                    format!("OHTTP relay over {over} {addr}{}", relay.path),
                    if mtls {
                        expect_refused(result, NO_CLIENT_CERT)
                    } else if rejected {
                        unverified(addr, result)
                    } else {
                        judge(addr, false, result, &|answer| {
                            check_probe(Expect::Upstream, answer)
                        })
                    },
                );
            }
        }

        let plain = cfg.listen.first().filter(|_| cfg.do_udp || cfg.do_tcp);
        if let Some(addr) = plain.filter(|addr| !turned_away(addr, cfg.do_udp)) {
            let request = next("blocked.probe.test", RecordType::A);
            let result = plain_exchange(cfg, *addr, &request, cfg.do_udp);
            record(
                format!("차단 {addr}"),
                judge(addr, true, result, &|answer| check_blocked(cfg, answer)),
            );
        }

        if cfg.tftp_enable {
            record(
                format!("TFTP {}", cfg.tftp_listen),
                tftp_read(cfg.tftp_listen, "boot.txt").and_then(|data| {
                    if data == b"live boot file\n" {
                        Ok(())
                    } else {
                        Err(format!("다른 내용 {} 바이트", data.len()))
                    }
                }),
            );
        }

        if self.external {
            let answers = expect != Expect::NoRoute;
            for (label, result) in kdig_probes(cfg, dir, &trust_source(self, dir, cfg), answers) {
                record(label, result);
            }
        }

        if let Some(port) = control_port(row) {
            record(
                "관리 API".into(),
                http(
                    port,
                    "GET",
                    "/v1/listeners",
                    &self.secrets.token,
                    "",
                    READY_TIMEOUT,
                )
                .and_then(|(status, _)| {
                    if status == 200 {
                        Ok(())
                    } else {
                        Err(format!("상태 {status}"))
                    }
                }),
            );
        }
        failures
    }
}
