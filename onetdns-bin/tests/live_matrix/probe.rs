use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use onetdns_config::{AclUnlisted, Config, CookieMode};
use onetdns_forward::{HttpServer, HttpVersion, TrustStore, Upstream};
use onetdns_proto::{Message, RecordType};

use super::client::{forwarder_exchange, http, plain_exchange, proxy_trusted, query, tftp_read};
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
    pub fn run(&self, row: &RowConfig, dir: &Path) -> Vec<String> {
        let cfg = &row.cfg;
        let mut asking = Asking {
            probe: self,
            cfg,
            dir,
            trust: Arc::new(TrustStore::from_pem(&trust_source(self, dir, cfg))),
            expect: expect_probe(cfg, self.external),
            id: 0x4000,
            failures: Vec::new(),
        };
        asking.plain();
        asking.encrypted();
        asking.dnscrypt();
        asking.https_relays();
        asking.blocked();
        asking.tftp();
        if self.external {
            let answers = asking.expect != Expect::NoRoute;
            for (label, result) in kdig_probes(cfg, dir, &trust_source(self, dir, cfg), answers) {
                asking.record(label, result);
            }
        }
        if let Some(port) = control_port(row) {
            asking.control(port);
        }
        asking.failures
    }
}

const NO_CLIENT_CERT: &str = "tls_client_ca 가 있는데 클라이언트 인증서 없이 답했습니다";

struct Asking<'a> {
    probe: &'a Probe<'a>,
    cfg: &'a Config,
    dir: &'a Path,
    trust: Arc<TrustStore>,
    expect: Expect,
    id: u16,
    failures: Vec<String>,
}

impl Asking<'_> {
    fn next(&mut self, name: &str) -> Message {
        self.id = self.id.wrapping_add(1);
        query(self.id, name, RecordType::A)
    }

    fn record(&mut self, label: String, result: Result<(), String>) {
        if let Err(error) = result {
            self.failures.push(format!("{label}: {error}"));
        }
    }

    fn needs_client_cert(&self) -> bool {
        self.cfg.tls_client_ca.is_some()
    }

    /// Strict cookies answer a cookieless UDP query with TC, which sends it to TCP.
    fn turned_away(&self, addr: &SocketAddr, udp: bool) -> bool {
        let cfg = self.cfg;
        (!udp || cfg.cookies == CookieMode::Strict)
            && (cfg.proxy_protocol_ports.contains(&addr.port()) && !proxy_trusted(cfg, addr)
                || !cfg.do_tcp)
    }

    fn unlisted(&self, addr: &SocketAddr) -> Option<AclUnlisted> {
        let source = probe_source(addr);
        self.cfg
            .acl_unlisted_effect()
            .filter(|_| !self.cfg.acl_allow.iter().any(|net| net.contains(&source)))
    }

    fn judge(
        &self,
        addr: &SocketAddr,
        plain: bool,
        result: Result<Message, String>,
        expect: Expect,
    ) -> Result<(), String> {
        match self.unlisted(addr) {
            Some(effect) => check_unlisted(effect, plain, result),
            None => result.and_then(|answer| check_probe(expect, &answer)),
        }
    }

    fn relayed(&self, addr: &SocketAddr, result: Result<Message, String>) -> Result<(), String> {
        match self.unlisted(addr) {
            None if tls_upstream_rejected(self.cfg, self.probe.external) => {
                expect_refused(result, "폐기 여부를 확인할 수 없는 상류로 중계했습니다")
            }
            _ => self.judge(addr, false, result, Expect::Upstream),
        }
    }

    fn plain(&mut self) {
        let cfg = self.cfg;
        for addr in &cfg.listen {
            for udp in [true, false] {
                if (udp && !cfg.do_udp) || (!udp && !cfg.do_tcp) {
                    continue;
                }
                let request = self.next(self.expect.name());
                let result = plain_exchange(cfg, *addr, &request, udp);
                // Over UDP the access list answers before strict cookies send the query to TCP.
                let acl_first = udp && self.unlisted(addr).is_some();
                let result = if self.turned_away(addr, udp) && !acl_first {
                    expect_refused(result, "TCP 로 다시 물을 수 없는 질의에 답했습니다")
                } else {
                    self.judge(addr, true, result, self.expect)
                };
                self.record(
                    format!("Do53 {} {addr}", if udp { "UDP" } else { "TCP" }),
                    result,
                );
            }
        }
    }

    fn encrypted(&mut self) {
        type Connect = fn(SocketAddr, &Config) -> Upstream;
        let cfg = self.cfg;
        let transports: [(&str, &[SocketAddr], Connect); 4] = [
            ("DoT", &cfg.listen_dot, |addr, _| {
                Upstream::dot(addr, SERVER_NAME)
            }),
            ("DoH", &cfg.listen_doh, |addr, cfg| {
                Upstream::doh(addr, SERVER_NAME, cfg.doh_path.clone())
            }),
            ("DoQ", &cfg.listen_doq, |addr, _| {
                Upstream::doq(addr, SERVER_NAME)
            }),
            ("DoH3", &cfg.listen_doh3, |addr, cfg| {
                Upstream::doh3(addr, SERVER_NAME, cfg.doh_path.clone())
            }),
        ];
        for (transport, addrs, connect) in transports {
            for addr in addrs {
                let request = self.next(self.expect.name());
                let result = forwarder_exchange(connect(*addr, cfg), &self.trust, &request);
                let result = if self.needs_client_cert() {
                    expect_refused(result, NO_CLIENT_CERT)
                } else {
                    self.judge(addr, false, result, self.expect)
                };
                self.record(format!("{transport} {addr}"), result);
            }
        }
    }

    fn dnscrypt(&mut self) {
        let cfg = self.cfg;
        let provider_key = provider_public_key(self.dir);
        let target = loopback(self.probe.upstream.ports["dnscrypt"]);
        let relays = cfg.dnscrypt_relay
            && cfg.dnscrypt_relay_ports.contains(&target.port())
            && cfg
                .dnscrypt_relay_allow_targets
                .iter()
                .any(|net| net.contains(&target.ip()));
        for addr in &cfg.listen_dnscrypt {
            let Some(key) = provider_key else {
                self.record(
                    format!("DNSCrypt {addr}"),
                    Err("제공자 키 파일이 없습니다".into()),
                );
                continue;
            };
            let request = self.next(self.expect.name());
            let direct = Upstream::dnscrypt(*addr, cfg.dnscrypt_provider_name.clone(), key, None);
            let result = forwarder_exchange(direct, &self.trust, &request);
            let result = self.judge(addr, false, result, self.expect);
            self.record(format!("DNSCrypt {addr}"), result);

            let request = self.next("a.probe.test");
            let public_key = self.probe.upstream.public_key;
            let through = Upstream::dnscrypt(target, UPSTREAM_PROVIDER, public_key, Some(*addr));
            let result = forwarder_exchange(through, &self.trust, &request);
            let result = if relays {
                self.judge(addr, false, result, Expect::Upstream)
            } else {
                expect_refused(
                    result,
                    "릴레이가 꺼졌거나 대상이 허용되지 않았는데 답이 왔습니다",
                )
            };
            self.record(format!("DNSCrypt relay {addr}"), result);
        }
    }

    fn https_relays(&mut self) {
        let cfg = self.cfg;
        for addr in &cfg.listen_doh {
            self.odoh(addr, HttpVersion::Two, "HTTP/2");
            self.ohttp(addr, HttpVersion::Two, "HTTP/2");
        }
        for addr in &cfg.listen_doh3 {
            self.odoh(addr, HttpVersion::Three, "HTTP/3");
            self.ohttp(addr, HttpVersion::Three, "HTTP/3");
        }
    }

    fn odoh(&mut self, addr: &SocketAddr, version: HttpVersion, over: &str) {
        let cfg = self.cfg;
        let target = loopback(self.probe.upstream.ports["doh"]);
        let target_host = format!("127.0.0.1:{}", target.port());
        let proxies = cfg
            .odoh_proxy_targets
            .iter()
            .any(|url| url.contains(&target_host));
        let path =
            onetdns_forward::odoh::proxy_request_path(&cfg.doh_path, &target_host, "/dns-query");
        let proxy = HttpServer::new(version, SERVER_NAME, path);
        let request = self.next("a.probe.test");
        let upstream = Upstream::odoh(*addr, proxy, UPSTREAM_NAME, target);
        let result = forwarder_exchange(upstream, &self.trust, &request);
        let result = if proxies && !self.needs_client_cert() {
            self.relayed(addr, result)
        } else {
            expect_refused(
                result,
                "목록에 없는 대상이나 클라이언트 인증서 없이 중계했습니다",
            )
        };
        self.record(format!("ODoH proxy over {over} {addr}"), result);
    }

    fn ohttp(&mut self, addr: &SocketAddr, version: HttpVersion, over: &str) {
        let target = loopback(self.probe.upstream.ports["doh"]);
        for relay in &self.cfg.ohttp_relays {
            let request = self.next("a.probe.test");
            let server = HttpServer::new(version, SERVER_NAME, relay.path.clone());
            let upstream = Upstream::ohttp(
                *addr,
                server,
                UPSTREAM_NAME,
                "/dns-query",
                UPSTREAM_NAME,
                target,
            );
            let result = forwarder_exchange(upstream, &self.trust, &request);
            let result = if self.needs_client_cert() {
                expect_refused(result, NO_CLIENT_CERT)
            } else {
                self.relayed(addr, result)
            };
            self.record(
                format!("OHTTP relay over {over} {addr}{}", relay.path),
                result,
            );
        }
    }

    fn blocked(&mut self) {
        let cfg = self.cfg;
        let plain = cfg.listen.first().filter(|_| cfg.do_udp || cfg.do_tcp);
        let Some(addr) = plain.filter(|addr| !self.turned_away(addr, cfg.do_udp)) else {
            return;
        };
        let request = self.next("blocked.probe.test");
        let result = plain_exchange(cfg, *addr, &request, cfg.do_udp);
        let result = match self.unlisted(addr) {
            Some(effect) => check_unlisted(effect, true, result),
            None => result.and_then(|answer| check_blocked(cfg, &answer)),
        };
        self.record(format!("차단 {addr}"), result);
    }

    fn tftp(&mut self) {
        if !self.cfg.tftp_enable {
            return;
        }
        let listen = self.cfg.tftp_listen;
        let result = tftp_read(listen, "boot.txt").and_then(|data| match &data[..] {
            b"live boot file\n" => Ok(()),
            other => Err(format!("다른 내용 {} 바이트", other.len())),
        });
        self.record(format!("TFTP {listen}"), result);
    }

    fn control(&mut self, port: u16) {
        let token = &self.probe.secrets.token;
        let result = http(port, "GET", "/v1/listeners", token, "", READY_TIMEOUT);
        let result = result.and_then(|(status, _)| match status {
            200 => Ok(()),
            _ => Err(format!("상태 {status}")),
        });
        self.record("관리 API".into(), result);
    }
}
