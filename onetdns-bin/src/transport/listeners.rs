use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Instant;

use onetdns_config::Config;
use onetdns_core::Transport;
use onetdns_runtime::stream::StreamListener;

use super::dnscrypt::{self, DnscryptIdentity};
use super::doh::DashboardSlot;
use super::group::{stop_together, Closed, Group, Listeners};
use super::plain::PlainListener;
use super::sockets::Sockets;
use crate::link::{SocketPool, SocketRole};

#[derive(Default)]
pub(crate) struct ListenerSet {
    pub(super) plain: Listeners<PlainListener>,
    pub(super) dot: Listeners<StreamListener>,
    pub(super) doh: Listeners<StreamListener>,
    pub(super) doq: Listeners<StreamListener<UdpSocket>>,
    pub(super) doh3: Listeners<StreamListener<UdpSocket>>,
    pub(super) dnscrypt: Listeners<dnscrypt::Listener>,
    pub(crate) sockets: Sockets,
    pub(super) dashboard: DashboardSlot,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct OpenAddress {
    pub(crate) transport: Transport,
    pub(crate) configured: SocketAddr,
    pub(crate) bound: SocketAddr,
}

impl ListenerSet {
    pub(crate) fn with_dashboard(dashboard: DashboardSlot) -> Self {
        Self {
            dashboard,
            ..Self::default()
        }
    }

    /// QUIC state lives in this process, so a successor may read only after these stop.
    fn quic(&self) -> [&dyn Group; 2] {
        [&self.doq, &self.doh3]
    }

    fn handed_over_while_reading(&self) -> [&dyn Group; 4] {
        [&self.plain, &self.dot, &self.doh, &self.dnscrypt]
    }

    pub(crate) fn open_addresses(&self) -> Vec<OpenAddress> {
        fn at<S>(listener: &StreamListener<S>) -> Option<SocketAddr> {
            Some(listener.addr())
        }
        let open = [
            (
                Transport::Do53Udp,
                self.plain.addresses(PlainListener::udp_addr),
            ),
            (
                Transport::Do53Tcp,
                self.plain.addresses(PlainListener::tcp_addr),
            ),
            (Transport::DoT, self.dot.addresses(at)),
            (Transport::DoH, self.doh.addresses(at)),
            (Transport::DoQ, self.doq.addresses(at)),
            (Transport::DoH3, self.doh3.addresses(at)),
            (
                Transport::DnsCrypt,
                self.dnscrypt.addresses(|listener| Some(listener.addr())),
            ),
        ];
        let open = open.into_iter().flat_map(|(transport, addresses)| {
            addresses
                .into_iter()
                .map(move |(configured, bound)| OpenAddress {
                    transport,
                    configured,
                    bound,
                })
        });
        open.collect()
    }

    pub(crate) fn dnscrypt_identity(&self) -> Option<DnscryptIdentity> {
        self.dnscrypt.last(dnscrypt::Listener::identity)
    }

    pub(crate) fn stop_reading(&self) -> Instant {
        stop_together(&[&self.quic()[..], &self.handed_over_while_reading()].concat())
    }

    pub(crate) fn stop_reading_quic(&self) {
        stop_together(&self.quic());
    }

    /// QUIC listeners end theirs before they stop reading.
    pub(crate) fn drained(&self) -> bool {
        let others = self.handed_over_while_reading();
        others.iter().all(|group| group.drained())
    }

    pub(crate) fn close_all(&self) {
        drop(self.take_all(self.stop_reading()));
    }

    pub(crate) fn take_all(&self, drained_by: Instant) -> Closed {
        for group in self.quic() {
            drop(group.take_all());
        }
        let others = self.handed_over_while_reading().into_iter();
        Closed {
            _listeners: others.flat_map(|group| group.take_all()).collect(),
            loops: [
                self.sockets.release_udp_streams(),
                self.sockets.release_streams(),
            ],
            drained_by,
        }
    }

    /// A new listener could not bind while an old one holds the port.
    pub(super) fn free_ports_for(&self, next: &Config) {
        let (mut tcp, udp) = next.dns_listen_addrs();
        tcp.extend(next.dashboard_addrs());
        let taken = |claims: &[(SocketAddr, &str)], own: &[SocketAddr], at: SocketAddr| {
            let mut claims = claims.iter().map(|(claim, _)| *claim);
            !own.contains(&at) && claims.any(|claim| onetdns_config::bind_overlap(claim, at))
        };
        let tcp = |own: &[SocketAddr], at| taken(&tcp, own, at);
        let udp = |own: &[SocketAddr], at| taken(&udp, own, at);
        self.plain.close(|listener| {
            let (udp_addr, tcp_addr) = (listener.udp_addr(), listener.tcp_addr());
            tcp_addr.is_some_and(|at| tcp(&next.listen, at))
                || udp_addr.is_some_and(|at| udp(&next.listen, at))
        });
        self.dot.close(|open| tcp(&next.listen_dot, open.addr()));
        self.doh.close(|open| tcp(&next.listen_doh, open.addr()));
        self.doq.close(|open| udp(&next.listen_doq, open.addr()));
        self.doh3.close(|open| udp(&next.listen_doh3, open.addr()));
        self.dnscrypt.close(|open| {
            let (own, at) = (&next.listen_dnscrypt, open.addr());
            tcp(own, at) || udp(own, at)
        });
    }

    pub(crate) fn export(&self) -> io::Result<SocketPool> {
        let mut pool = SocketPool::default();
        self.plain.try_each(|listener| listener.export(&mut pool))?;
        for (role, open) in [(SocketRole::Dot, &self.dot), (SocketRole::Doh, &self.doh)] {
            open.try_each(|listener| pool.put_tcp(role, listener))?;
        }
        for (role, open) in [(SocketRole::Doq, &self.doq), (SocketRole::Doh3, &self.doh3)] {
            open.try_each(|listener| {
                pool.put_udp(role, listener.addr(), listener.sockets()?);
                Ok(())
            })?;
        }
        self.dnscrypt
            .try_each(|listener| listener.export(&mut pool))?;
        Ok(pool)
    }

    pub(super) fn release_streams(&self) {
        if self.plain.addresses(PlainListener::udp_addr).is_empty() {
            self.sockets.release_udp_streams();
        }
        let others: [&dyn Group; 5] = [&self.dot, &self.doh, &self.doq, &self.doh3, &self.dnscrypt];
        let unused = self.plain.addresses(PlainListener::tcp_addr).is_empty()
            && others.iter().all(|group| group.is_empty());
        if unused {
            self.sockets.release_streams();
        }
    }
}

/// Weak, as the listeners hold the handler that the control API and the console outlive.
#[derive(Clone, Default)]
pub(crate) struct ListenerSlot(Arc<OnceLock<Weak<ListenerSet>>>);

impl ListenerSlot {
    pub(crate) fn set(&self, listeners: &Arc<ListenerSet>) {
        let _ = self.0.set(Arc::downgrade(listeners));
    }

    pub(crate) fn get(&self) -> Option<Arc<ListenerSet>> {
        self.0.get().and_then(Weak::upgrade)
    }

    pub(crate) fn open_addresses(&self) -> Vec<OpenAddress> {
        let set = self.get();
        set.map_or_else(Vec::new, |set| set.open_addresses())
    }
}
