use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use onetdns_config::Config;
use onetdns_core::poll::{Interest, Poller, Watch, WAITER};
use onetdns_core::signal::Signal;
use onetdns_core::tcp::time_left;
use onetdns_core::udp;
use onetdns_proto::{Message, Name, RData, RecordType};
use onetdns_recurse::{Network, Recursor};

pub(crate) fn recursor_roots(cfg: &Config) -> Vec<SocketAddr> {
    let hints = cfg.root_hints.iter().map(|ip| SocketAddr::new(*ip, 53));
    let mut roots: Vec<_> = hints.collect();
    if roots.is_empty() {
        roots = onetdns_recurse::default_roots();
    }
    roots.retain(|root| match root {
        SocketAddr::V4(_) => cfg.do_ip4,
        SocketAddr::V6(_) => cfg.do_ip6,
    });
    roots
}

static NETWORK: LazyLock<Arc<Network>> = LazyLock::new(Arc::default);

pub(crate) fn new_recursor(roots: Vec<SocketAddr>, timeout: Duration) -> Recursor {
    Recursor::new(roots, timeout).with_network(NETWORK.clone())
}

pub(crate) fn detect_dns53_interception(
    roots: Vec<SocketAddr>,
    timeout: Duration,
    shutdown: Arc<Signal>,
) -> Option<std::thread::JoinHandle<()>> {
    static PROBED: AtomicBool = AtomicBool::new(false);
    if roots.is_empty() || PROBED.swap(true, Ordering::Relaxed) {
        return None;
    }
    // RFC 1035 puts the shortest retransmission interval at 2 to 5 s.
    let timeout = timeout.min(Duration::from_secs(2));
    match std::thread::Builder::new()
        .name("dns53-hijack-probe".into())
        .spawn(move || check_port53(&NETWORK, roots, timeout, &shutdown))
    {
        Ok(thread) => Some(thread),
        Err(error) => {
            PROBED.store(false, Ordering::Relaxed);
            onetdns_core::warn!(event = "net.intercept_probe_thread_failed", %error, "Could not start the port 53 interception check thread");
            None
        }
    }
}

fn check_port53(
    network: &Network,
    roots: Vec<SocketAddr>,
    timeout: Duration,
    shutdown: &Arc<Signal>,
) {
    let (ip6, ip4): (Vec<_>, Vec<_>) = roots.into_iter().partition(SocketAddr::is_ipv6);
    for roots in [ip4, ip6] {
        let check = RootCheck {
            roots,
            timeout,
            shutdown: shutdown.clone(),
        };
        heed(network, check.run());
    }
}

fn heed(network: &Network, port53: Option<Port53>) {
    let of = |root: SocketAddr| network.family(root.is_ipv6());
    match port53 {
        None | Some(Port53::Open) => {}
        Some(Port53::UdpIntercepted(root)) => {
            let family = of(root);
            family.use_tcp();
            onetdns_core::warn!(event = "net.port53_udp_intercepted", %family, %root, "Outgoing UDP port 53 is intercepted; asking authoritative servers of this address family over TCP");
        }
        Some(Port53::Intercepted(root)) => {
            let family = of(root);
            family.avoid();
            onetdns_core::warn!(event = "net.port53_intercepted", %family, %root, "Outgoing port 53 is intercepted over both UDP and TCP; asking authoritative servers of this address family last. If recursion fails, use an encrypted upstream DNS server instead");
        }
        Some(Port53::UdpBlocked(root)) => {
            let family = of(root);
            family.use_tcp();
            onetdns_core::warn!(event = "net.port53_udp_blocked", %family, %root, "Root servers do not answer on UDP port 53; asking authoritative servers of this address family over TCP");
        }
    }
}

#[derive(Debug, PartialEq)]
enum Port53 {
    Open,
    UdpIntercepted(SocketAddr),
    Intercepted(SocketAddr),
    UdpBlocked(SocketAddr),
}

struct RootCheck {
    roots: Vec<SocketAddr>,
    timeout: Duration,
    shutdown: Arc<Signal>,
}

impl RootCheck {
    fn run(&self) -> Option<Port53> {
        let name = Name::from_str("example.com").ok()?;
        let mut probe = Message::query(
            u16::from_ne_bytes(onetdns_core::random_array()),
            name,
            RecordType::A,
        );
        probe.header.recursion_desired = false;
        let by_udp = self.first_udp_answer(&probe);
        if by_udp.is_some_and(|(_, forged)| !forged) {
            return Some(Port53::Open);
        }
        let mut roots = self.roots.iter().copied();
        let by_tcp =
            roots.find(|root| !self.shutdown.is_raised() && self.refers_by_tcp(*root, &probe));
        match (by_udp, by_tcp) {
            (Some((root, _)), Some(_)) => Some(Port53::UdpIntercepted(root)),
            (Some((root, _)), None) => Some(Port53::Intercepted(root)),
            (None, Some(root)) => Some(Port53::UdpBlocked(root)),
            (None, None) => None,
        }
    }

    fn first_udp_answer(&self, probe: &Message) -> Option<(SocketAddr, bool)> {
        let wire = probe.try_encode().ok()?;
        let poller = Poller::new().ok()?;
        let mut stopped = Watch::default();
        let stop = self.shutdown.waker().ok()?;
        stopped.follow(&poller, stop, Interest::Read, WAITER).ok()?;
        let ask = |(tag, &root)| {
            let mut watch = Watch::default();
            let socket = udp::connect(root).ok()?;
            socket.set_nonblocking(true).ok()?;
            watch.follow(&poller, &socket, Interest::Read, tag).ok()?;
            socket.send(&wire).ok()?;
            Some((watch, socket))
        };
        let asked: Vec<_> = (0..).zip(&self.roots).map(ask).collect();
        if asked.iter().all(Option::is_none) {
            return None;
        }
        let deadline = Instant::now() + self.timeout;
        let mut ready = Vec::new();
        while let Ok(left) = time_left(deadline) {
            poller.wait(&mut ready, Some(left)).ok()?;
            if self.shutdown.is_raised() {
                return None;
            }
            for at in ready.iter().map(|event| event.tag as usize) {
                let Some(Some((_, socket))) = asked.get(at) else {
                    continue;
                };
                let answer = udp::receive(socket, |wire, _| Message::parse(wire).ok());
                let answer = answer.ok().flatten();
                if let Some(answer) = answer.filter(|answer| answer.header.id == probe.header.id) {
                    return Some((self.roots[at], is_forged_root_answer(&answer)));
                }
            }
        }
        None
    }

    fn refers_by_tcp(&self, root: SocketAddr, probe: &Message) -> bool {
        onetdns_forward::ConnectionExchange::tcp(root, probe, self.timeout, Instant::now())
            .and_then(|exchange| exchange.run(probe))
            .is_ok_and(|answer| !is_forged_root_answer(&answer))
    }
}

/// Roots answer with referrals only, so an address means something on the path answered.
fn is_forged_root_answer(resp: &Message) -> bool {
    resp.answers
        .iter()
        .any(|record| matches!(record.rdata, RData::A(_)))
}

#[cfg(test)]
#[path = "../tests/unit/recursion.rs"]
mod tests;
