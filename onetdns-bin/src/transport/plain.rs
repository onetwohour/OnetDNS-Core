//! The plain DNS listener of one address.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use onetdns_config::Config;
use onetdns_core::MutexExt;
use onetdns_runtime::stream::{PlainDns, StreamListener};
use onetdns_runtime::{bind_tcp, bind_udp, UdpConfig, UdpServer};

use super::ListenerSet;
use crate::generation::handoff::{ListeningSocket, SocketPool, SocketRole};
use crate::native::NativeServer;

/// Dropping it stops the reading; its connections go on until idle, for at most DRAIN_LIMIT.
pub(super) struct PlainListener {
    udp: Option<UdpServer>,
    tcp: Option<StreamListener>,
}

impl PlainListener {
    /// Every socket opens before any is served, so an address that cannot open answers nothing.
    pub(super) fn open(
        cfg: &Config,
        set: &ListenerSet,
        handler: &Arc<NativeServer>,
        addr: SocketAddr,
        workers: usize,
    ) -> io::Result<Self> {
        let mut inherited = set.inherited.lock_recover();
        let udp = cfg.do_udp.then(|| {
            let adopted = inherited.take_udp(SocketRole::Do53, addr);
            or_bind(adopted, || bind_udp(addr, workers))
        });
        let tcp = cfg.do_tcp.then(|| {
            let adopted = inherited.take_tcp(SocketRole::Do53, addr);
            or_bind(adopted, || bind_tcp(addr, workers))
        });
        drop(inherited);
        let (udp, tcp) = (udp.transpose()?, tcp.transpose()?);

        let config = UdpConfig {
            workers,
            reactor: true,
            ..Default::default()
        };
        let udp = udp.map(|sockets| UdpServer::serve(sockets, handler, &config));
        let proxied = cfg.proxy_protocol_ports.contains(&addr.port());
        let trusted_proxies = proxied.then(|| cfg.proxy_protocol_trusted.clone());
        let service = PlainDns::new(trusted_proxies);
        let tcp = tcp.map(|sockets| set.streams(handler, workers)?.listen(sockets, service));
        Ok(Self {
            udp: udp.transpose()?,
            tcp: tcp.transpose()?,
        })
    }

    pub(super) fn udp_addr(&self) -> Option<SocketAddr> {
        self.udp.as_ref().map(UdpServer::addr)
    }

    pub(super) fn tcp_addr(&self) -> Option<SocketAddr> {
        self.tcp.as_ref().map(StreamListener::addr)
    }

    pub(super) fn signal_stop(&mut self) {
        if let Some(udp) = &mut self.udp {
            udp.signal_stop();
        }
        if let Some(tcp) = &mut self.tcp {
            tcp.signal_stop();
        }
    }

    pub(super) fn stop_reading(&mut self) {
        self.signal_stop();
        if let Some(udp) = &mut self.udp {
            udp.stop_reading();
        }
        if let Some(tcp) = &mut self.tcp {
            tcp.stop_reading();
        }
    }

    pub(super) fn drained(&self) -> bool {
        self.tcp.as_ref().is_none_or(StreamListener::drained)
    }

    pub(super) fn drain(&mut self) {
        self.stop_reading();
        if let Some(tcp) = &mut self.tcp {
            tcp.drain();
        }
    }

    pub(super) fn export(&self, pool: &mut SocketPool) -> io::Result<()> {
        if let Some(udp) = &self.udp {
            for socket in udp.sockets()? {
                let addr = socket.local_addr()?;
                pool.put(SocketRole::Do53, addr, ListeningSocket::Udp(socket));
            }
        }
        if let Some(tcp) = &self.tcp {
            for socket in tcp.sockets()? {
                let addr = socket.local_addr()?;
                pool.put(SocketRole::Do53, addr, ListeningSocket::Tcp(socket));
            }
        }
        Ok(())
    }
}

/// `adopted`, or new sockets when there are none: one handed over keeps the queries queued on it.
fn or_bind<S>(adopted: Vec<S>, bind: impl FnOnce() -> io::Result<Vec<S>>) -> io::Result<Vec<S>> {
    if adopted.is_empty() {
        bind()
    } else {
        Ok(adopted)
    }
}
