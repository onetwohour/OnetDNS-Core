use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;

use onetdns_config::Config;
use onetdns_runtime::stream::{PlainDns, PlainUdp, StreamListener};
use onetdns_server::NativeServer;

use super::group::Listener;
use super::sockets::{open_when_free, Sockets};
use crate::link::{SocketPool, SocketRole};

pub(super) struct PlainListener {
    udp: Option<StreamListener<UdpSocket>>,
    tcp: Option<StreamListener>,
}

impl PlainListener {
    /// Every socket opens before any is served, so an address that cannot open answers nothing.
    pub(super) fn open(
        cfg: &Config,
        sockets: &Sockets,
        handler: &Arc<NativeServer>,
        addr: SocketAddr,
        workers: usize,
    ) -> io::Result<Self> {
        let udp = || sockets.udp(SocketRole::Do53, addr, workers);
        let udp = cfg.do_udp.then(|| open_when_free(udp)).transpose()?;
        let tcp = || sockets.tcp(SocketRole::Do53, addr, workers);
        let tcp = cfg.do_tcp.then(|| open_when_free(tcp)).transpose()?;

        let udp = udp.map(|bound| {
            let streams = sockets.udp_streams(handler, workers)?;
            streams.listen_queries(bound, PlainUdp)
        });
        let proxied = cfg.proxy_protocol_ports.contains(&addr.port());
        let trusted_proxies = proxied.then(|| cfg.proxy_protocol_trusted.clone());
        let service = PlainDns::new(trusted_proxies);
        let tcp = tcp.map(|bound| sockets.streams(handler, workers)?.listen(bound, service));
        Ok(Self {
            udp: udp.transpose()?,
            tcp: tcp.transpose()?,
        })
    }

    pub(super) fn udp_addr(&self) -> Option<SocketAddr> {
        self.udp.as_ref().map(StreamListener::addr)
    }

    pub(super) fn tcp_addr(&self) -> Option<SocketAddr> {
        self.tcp.as_ref().map(StreamListener::addr)
    }

    pub(super) fn export(&self, pool: &mut SocketPool) -> io::Result<()> {
        if let Some(udp) = &self.udp {
            pool.put_udp(SocketRole::Do53, udp.addr(), udp.sockets()?);
        }
        if let Some(tcp) = &self.tcp {
            pool.put_tcp(SocketRole::Do53, tcp)?;
        }
        Ok(())
    }
}

impl Listener for PlainListener {
    fn signal_stop(&mut self) {
        if let Some(udp) = &mut self.udp {
            udp.signal_stop();
        }
        if let Some(tcp) = &mut self.tcp {
            tcp.signal_stop();
        }
    }

    fn stop_reading(&mut self) {
        self.signal_stop();
        if let Some(udp) = &mut self.udp {
            udp.stop_reading();
        }
        if let Some(tcp) = &mut self.tcp {
            tcp.stop_reading();
        }
    }

    fn drained(&self) -> bool {
        self.udp.as_ref().is_none_or(StreamListener::drained)
            && self.tcp.as_ref().is_none_or(StreamListener::drained)
    }

    fn drain(&mut self) {
        self.stop_reading();
        if let Some(udp) = &mut self.udp {
            udp.drain();
        }
        if let Some(tcp) = &mut self.tcp {
            tcp.drain();
        }
    }
}

/// A socket that nobody reads would keep getting queries.
impl Drop for PlainListener {
    fn drop(&mut self) {
        self.signal_stop();
        if let Some(udp) = &mut self.udp {
            udp.drain();
        }
    }
}
