//! Sets up recursion: root servers and detection of DNS interception on the path.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use onetdns_config::Config;

/// Built in, the roots of one family: IPv4 unless it is off or IPv6 is preferred, so a host whose
/// IPv6 path is broken does not wait on IPv6 roots.
pub(crate) fn recursor_roots(cfg: &Config) -> Vec<SocketAddr> {
    if cfg.root_hints.is_empty() {
        let ip6 = cfg.do_ip6 && (!cfg.do_ip4 || cfg.prefer_ip6);
        onetdns_recurse::default_roots()
            .into_iter()
            .filter(|root| root.is_ipv6() == ip6)
            .collect()
    } else {
        cfg.root_hints
            .iter()
            .map(|ip| SocketAddr::new(*ip, 53))
            .collect()
    }
}

/// One per process: UDP 53 interception is a property of the host network and does not change on
/// reload, and a per-recursor value would be lost by the recursor a reload builds.
fn authority_tcp_switch() -> Arc<std::sync::atomic::AtomicBool> {
    static SWITCH: std::sync::OnceLock<Arc<std::sync::atomic::AtomicBool>> =
        std::sync::OnceLock::new();
    SWITCH
        .get_or_init(|| Arc::new(std::sync::atomic::AtomicBool::new(false)))
        .clone()
}

pub(crate) fn new_recursor(roots: Vec<SocketAddr>, timeout: Duration) -> onetdns_recurse::Recursor {
    onetdns_recurse::Recursor::new(roots, timeout).with_authority_tcp(authority_tcp_switch())
}

/// Roots answer non-recursive queries with referrals only, so an address answer means something on
/// the path answered instead. Some networks get no UDP answer from any root. Either way the same
/// root is asked over TCP, and a referral switches authority queries to TCP. If TCP is intercepted
/// too, recursion cannot work, and only a warning is logged.
#[expect(clippy::too_many_lines)]
pub(crate) fn detect_dns53_interception(
    roots: Vec<SocketAddr>,
    timeout: Duration,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
) -> Option<std::thread::JoinHandle<()>> {
    use std::sync::atomic::{AtomicBool, Ordering};
    static PROBED: AtomicBool = AtomicBool::new(false);
    if roots.is_empty() || PROBED.swap(true, Ordering::Relaxed) {
        return None;
    }
    // RFC 1035 puts the shortest retransmission interval at 2 to 5 s; the probe waits the least.
    let probe_timeout = timeout.min(Duration::from_secs(2));
    match std::thread::Builder::new()
        .name("dns53-hijack-probe".into())
        .spawn(move || {
            use onetdns_proto::{DnsClass, Header, Message, Question, RecordType};
            let Ok(name) = onetdns_proto::Name::from_str("example.com") else {
                return;
            };
            let probe = Message {
                header: Header {
                    id: 0x5454,
                    recursion_desired: false,
                    ..Default::default()
                },
                questions: vec![Question {
                    name,
                    qtype: RecordType::A,
                    qclass: DnsClass::IN,
                }],
                ..Default::default()
            };
            let Ok(wire) = probe.try_encode() else {
                return;
            };
            let tcp_gives_referral = |root: SocketAddr| {
                onetdns_forward::query_server_over(
                    root,
                    &probe,
                    probe_timeout,
                    onetdns_forward::AuthorityTransport::Tcp,
                    false,
                )
                .is_ok_and(|tcp| !is_forged_root_answer(&tcp))
            };
            let mut silent_root = None;
            'roots: for root in roots.iter().take(3) {
                if shutdown.load(Ordering::Relaxed) {
                    return;
                }
                let Ok(sock) = onetdns_core::udp::connect(*root) else {
                    continue;
                };
                let wait = onetdns_core::udp::RecvWait::new(
                    probe_timeout.min(Duration::from_millis(250)),
                );
                if wait.install(&sock).is_err() || sock.send(&wire).is_err() {
                    continue;
                }
                let mut buf = [0u8; 1500];
                let deadline = std::time::Instant::now() + probe_timeout;
                let n = loop {
                    if shutdown.load(Ordering::Relaxed) {
                        return;
                    }
                    match wait.recv(&sock, &mut buf) {
                        Ok(n) => break n,
                        Err(error)
                            if matches!(
                                error.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) && std::time::Instant::now() < deadline => {}
                        Err(_) => {
                            silent_root.get_or_insert(*root);
                            continue 'roots;
                        }
                    }
                };
                let Ok(resp) = Message::parse(&buf[..n]) else {
                    continue;
                };

                if !is_forged_root_answer(&resp) {
                    return;
                }
                if tcp_gives_referral(*root) {
                    authority_tcp_switch().store(true, Ordering::Relaxed);
                    onetdns_core::warn!(event = "net.port53_udp_intercepted",
                        root = %root,
                        "Outgoing UDP port 53 is intercepted; sending recursive queries to authoritative servers over TCP"
                    );
                } else {
                    onetdns_core::warn!(event = "net.port53_intercepted",
                        root = %root,
                        "Outgoing port 53 is intercepted, so direct recursion is unavailable; use an encrypted upstream DNS server instead"
                    );
                }
                return;
            }
            if let Some(root) = silent_root {
                if !shutdown.load(Ordering::Relaxed) && tcp_gives_referral(root) {
                    authority_tcp_switch().store(true, Ordering::Relaxed);
                    onetdns_core::warn!(event = "net.port53_udp_blocked",
                        root = %root,
                        "Root servers do not answer on UDP port 53; sending recursive queries to authoritative servers over TCP"
                    );
                }
            }
        })
    {
        Ok(thread) => Some(thread),
        Err(error) => {
            PROBED.store(false, Ordering::Relaxed);
            onetdns_core::warn!(event = "net.intercept_probe_thread_failed", %error, "Could not start the port 53 interception check thread");
            None
        }
    }
}

fn is_forged_root_answer(resp: &onetdns_proto::Message) -> bool {
    resp.answers
        .iter()
        .any(|r| matches!(r.rdata, onetdns_proto::RData::A(_)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// With IPv4 off and no hints, IPv4 roots would leave recursion nowhere to start.
    fn the_built_in_roots_follow_the_address_family() {
        let roots = |toml: &str| {
            recursor_roots(
                &Config::from_toml_str(&format!("backend = \"recurse\"\n{toml}")).unwrap(),
            )
        };
        let ip6_only = roots("do_ip4 = false\n");
        assert_eq!(ip6_only.len(), 13);
        assert!(
            ip6_only.iter().all(SocketAddr::is_ipv6),
            "IPv6 전용 설정에 IPv4 루트가 들어 있습니다"
        );
        assert!(roots("").iter().all(SocketAddr::is_ipv4));
        assert!(roots("prefer_ip6 = true\n").iter().all(SocketAddr::is_ipv6));
    }
}
