//! The external run's second client: kdig asks each listener what the probes asked.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::{Command, Stdio};

use onetdns_config::Config;

use super::net::probe_source;
use super::{PUBLIC_NAME, SERVER_NAME};

/// What kdig must get from one listener.
#[derive(Clone, Copy)]
enum Kdig {
    Address,
    Refused,
    /// Turned away before an answer, or answered without one.
    NoAddress,
}

/// The rules `Probe::run` applies, for a client that sends no client certificate and no PROXY
/// header. `answers` is whether the public name resolves at all.
fn kdig_expect(cfg: &Config, addr: &SocketAddr, udp: bool, tls: bool, answers: bool) -> Kdig {
    use onetdns_config::AclUnlisted;
    if tls && cfg.tls_client_ca.is_some() {
        return Kdig::NoAddress;
    }
    let source = probe_source(addr);
    let unlisted = cfg
        .acl_unlisted_effect()
        .filter(|_| !cfg.acl_allow.iter().any(|net| net.contains(&source)));
    match unlisted {
        Some(AclUnlisted::Deny) if !tls => return Kdig::Refused,
        Some(_) => return Kdig::NoAddress,
        None => {}
    }
    // Strict cookies send a cookieless UDP query to TCP, which on these ports needs a PROXY header
    // or is not served.
    if udp
        && cfg.cookies == onetdns_config::CookieMode::Strict
        && (cfg.proxy_protocol_ports.contains(&addr.port()) || !cfg.do_tcp)
    {
        return Kdig::NoAddress;
    }
    if answers {
        Kdig::Address
    } else {
        Kdig::NoAddress
    }
}

/// The status of the last reply kdig printed, and the A addresses it printed.
fn kdig_reply(text: &str) -> (Option<&str>, Vec<Ipv4Addr>) {
    let status = text
        .lines()
        .rev()
        .find_map(|line| line.split("status: ").nth(1))
        .and_then(|rest| rest.split(';').next());
    let addresses = text
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            match fields[..] {
                [_, _, "IN", "A", address] => address.parse().ok(),
                _ => None,
            }
        })
        .collect();
    (status, addresses)
}

/// Asks the row's plain, DoT, DoH and DoQ listeners with kdig, a client this project did not write.
pub fn kdig_probes(
    cfg: &Config,
    dir: &Path,
    server_pem: &[u8],
    answers: bool,
) -> Vec<(String, Result<(), String>)> {
    let ca = dir.join("probe-ca.pem");
    std::fs::write(&ca, server_pem).unwrap();
    let tls = vec![
        format!("+tls-ca={}", ca.display()),
        format!("+tls-hostname={SERVER_NAME}"),
    ];
    let mut cases: Vec<(String, SocketAddr, Vec<String>, Kdig)> = Vec::new();
    for addr in &cfg.listen {
        if cfg.do_udp {
            let want = kdig_expect(cfg, addr, true, false, answers);
            cases.push((format!("kdig UDP {addr}"), *addr, vec![], want));
        }
        if cfg.do_tcp && !cfg.proxy_protocol_ports.contains(&addr.port()) {
            let want = kdig_expect(cfg, addr, false, false, answers);
            cases.push((format!("kdig TCP {addr}"), *addr, vec!["+tcp".into()], want));
        }
    }
    let encrypted = [
        ("DoT", &cfg.listen_dot, "+tls".to_string()),
        ("DoH", &cfg.listen_doh, format!("+https={}", cfg.doh_path)),
        ("DoQ", &cfg.listen_doq, "+quic".to_string()),
    ];
    for (name, listeners, flag) in encrypted {
        for addr in listeners {
            cases.push((
                format!("kdig {name} {addr}"),
                *addr,
                [vec![flag.clone()], tls.clone()].concat(),
                kdig_expect(cfg, addr, false, true, answers),
            ));
        }
    }
    cases
        .into_iter()
        .map(|(label, addr, extra, want)| {
            let output = Command::new("kdig")
                .arg(format!("@{}", addr.ip()))
                .args(["-p", &addr.port().to_string(), "+time=8", "+retry=0"])
                .args(&extra)
                .args([PUBLIC_NAME, "A"])
                .stdin(Stdio::null())
                .output();
            let result = match output {
                Err(error) => Err(format!("kdig 를 실행하지 못했습니다: {error}")),
                Ok(output) => {
                    let text = String::from_utf8_lossy(&output.stdout);
                    let (status, addresses) = kdig_reply(&text);
                    let seen = || {
                        format!(
                            "status {} 주소 {addresses:?} {}",
                            status.unwrap_or("없음"),
                            String::from_utf8_lossy(&output.stderr).trim()
                        )
                    };
                    match want {
                        Kdig::Address if !addresses.is_empty() => Ok(()),
                        Kdig::Address => Err(format!("주소가 없습니다: {}", seen())),
                        Kdig::Refused if status == Some("REFUSED") => Ok(()),
                        Kdig::Refused => Err(format!(
                            "허용 목록에 없는 클라이언트에게 REFUSED 를 기대했으나 {}",
                            seen()
                        )),
                        Kdig::NoAddress if addresses.is_empty() => Ok(()),
                        Kdig::NoAddress => {
                            Err(format!("막혀야 할 kdig 질의에 답했습니다: {}", seen()))
                        }
                    }
                }
            };
            (label, result)
        })
        .collect()
}
