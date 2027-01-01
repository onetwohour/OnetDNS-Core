use std::io;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use onetdns_config::Config;
use onetdns_core::{MutexExt, Transport};
use onetdns_runtime::stream::{StreamConfig, StreamListener, Streams};
use onetdns_runtime::{bind_tcp, bind_udp};

use super::dnscrypt::{self, DnscryptIdentity};
use super::doh::DashboardSlot;
use super::plain::PlainListener;
use super::TicketKeys;
use crate::generation::handoff::{SocketPool, SocketRole};
use crate::native::NativeServer;

/// Everything fixed when a listener opens, so a change to any of it opens another.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Key {
    pub(super) addr: SocketAddr,
    pub(super) settings: String,
}

impl Key {
    pub(super) fn each(addrs: &[SocketAddr], settings: &str) -> Vec<Self> {
        let keys = addrs.iter().map(|addr| Self {
            addr: *addr,
            settings: settings.into(),
        });
        keys.collect()
    }
}

pub(super) trait Listener: Send + 'static {
    /// Does not wait, so the waits of listeners stopped together overlap.
    fn signal_stop(&mut self);
    fn stop_reading(&mut self);
    fn drained(&self) -> bool;
    fn drain(&mut self);
}

impl<S: Send + Sync + 'static> Listener for StreamListener<S> {
    fn signal_stop(&mut self) {
        self.signal_stop();
    }

    fn stop_reading(&mut self) {
        self.stop_reading();
    }

    fn drained(&self) -> bool {
        self.drained()
    }

    fn drain(&mut self) {
        self.drain();
    }
}

/// The open listeners of one protocol. Never locked while one opens or closes.
pub(super) struct Listeners<L>(Mutex<Vec<(Key, L)>>);

impl<L> Default for Listeners<L> {
    fn default() -> Self {
        Self(Mutex::default())
    }
}

impl<L> Listeners<L> {
    pub(super) fn hold(&self, wanted: &[Key]) -> bool {
        let open = self.0.lock_recover();
        wanted
            .iter()
            .all(|key| open.iter().any(|(held, _)| held == key))
    }

    /// Opens every new address or none, before an address left out closes.
    pub(super) fn sync(
        &self,
        wanted: &[Key],
        open: impl FnMut(SocketAddr) -> Result<L, String>,
    ) -> Result<(), String> {
        self.open(wanted, open)?;
        self.keep(wanted);
        Ok(())
    }

    pub(super) fn open(
        &self,
        wanted: &[Key],
        mut open: impl FnMut(SocketAddr) -> Result<L, String>,
    ) -> Result<(), String> {
        let mut opened = Vec::new();
        for key in wanted {
            if self.hold(std::slice::from_ref(key)) {
                continue;
            }
            drop(self.take(|held, _| held.addr == key.addr));
            opened.push((key.clone(), open(key.addr)?));
        }
        self.0.lock_recover().extend(opened);
        Ok(())
    }

    pub(super) fn keep(&self, wanted: &[Key]) {
        drop(self.take(|held, _| !wanted.contains(held)));
    }

    fn close(&self, gone: impl Fn(&L) -> bool) {
        drop(self.take(|_, listener| gone(listener)));
    }

    fn take(&self, taken: impl Fn(&Key, &L) -> bool) -> Vec<(Key, L)> {
        let mut open = self.0.lock_recover();
        open.extract_if(.., |(key, listener)| taken(key, listener))
            .collect()
    }

    fn try_each(&self, mut each: impl FnMut(&L) -> io::Result<()>) -> io::Result<()> {
        let open = self.0.lock_recover();
        open.iter().try_for_each(|(_, listener)| each(listener))
    }

    /// The configured address and the bound one, which differ for port 0.
    fn addresses(&self, bound: impl Fn(&L) -> Option<SocketAddr>) -> Vec<(SocketAddr, SocketAddr)> {
        let open = self.0.lock_recover();
        let each = open.iter();
        each.filter_map(|(key, listener)| Some((key.addr, bound(listener)?)))
            .collect()
    }
}

trait Group {
    fn is_empty(&self) -> bool;
    fn signal_stop(&self);
    fn stop_reading(&self);
    fn drained(&self) -> bool;
    fn take_all(&self) -> Vec<Box<dyn Listener>>;
}

impl<L: Listener> Group for Listeners<L> {
    fn is_empty(&self) -> bool {
        self.0.lock_recover().is_empty()
    }

    fn signal_stop(&self) {
        for (_, listener) in self.0.lock_recover().iter_mut() {
            listener.signal_stop();
        }
    }

    fn stop_reading(&self) {
        for (_, listener) in self.0.lock_recover().iter_mut() {
            listener.stop_reading();
        }
    }

    fn drained(&self) -> bool {
        let open = self.0.lock_recover();
        open.iter().all(|(_, listener)| listener.drained())
    }

    fn take_all(&self) -> Vec<Box<dyn Listener>> {
        let taken = std::mem::take(&mut *self.0.lock_recover()).into_iter();
        taken
            .map(|(_, listener)| Box::new(listener) as Box<dyn Listener>)
            .collect()
    }
}

/// All are told before any is waited for, so their waits overlap.
fn stop_together(groups: &[&dyn Group]) {
    groups.iter().for_each(|group| group.signal_stop());
    groups.iter().for_each(|group| group.stop_reading());
}

#[derive(Default)]
pub(crate) struct ListenerSet {
    pub(super) plain: Listeners<PlainListener>,
    pub(super) dot: Listeners<StreamListener>,
    pub(super) doh: Listeners<StreamListener>,
    pub(super) doq: Listeners<StreamListener<UdpSocket>>,
    pub(super) doh3: Listeners<StreamListener<UdpSocket>>,
    pub(super) dnscrypt: Listeners<dnscrypt::Listener>,
    udp_streams: Mutex<Option<(usize, Streams)>>,
    streams: Mutex<Option<(usize, Streams)>>,
    inherited: Mutex<SocketPool>,
    pub(super) dashboard: DashboardSlot,
}

/// Dropping them waits until their connections are idle, at most DRAIN_LIMIT.
pub(crate) struct Closed(Vec<Box<dyn Listener>>);

impl Drop for Closed {
    fn drop(&mut self) {
        for listener in &mut self.0 {
            listener.drain();
        }
    }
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
        let open = self.dnscrypt.0.lock_recover();
        open.last().map(|(_, listener)| listener.identity())
    }

    pub(crate) fn wake(&self) {
        for streams in [&self.udp_streams, &self.streams] {
            if let Some((_, streams)) = &*streams.lock_recover() {
                streams.wake();
            }
        }
    }

    pub(crate) fn stop_reading(&self) {
        stop_together(&[&self.quic()[..], &self.handed_over_while_reading()].concat());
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
        drop(self.take_all());
    }

    pub(crate) fn take_all(&self) -> Closed {
        self.stop_reading();
        self.udp_streams.lock_recover().take();
        self.streams.lock_recover().take();
        for group in self.quic() {
            drop(group.take_all());
        }
        let others = self.handed_over_while_reading().into_iter();
        Closed(others.flat_map(|group| group.take_all()).collect())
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

    pub(crate) fn adopt(&self, pool: SocketPool) {
        *self.inherited.lock_recover() = pool;
    }

    pub(crate) fn drop_unclaimed(&self) {
        let unclaimed = std::mem::take(&mut *self.inherited.lock_recover());
        if !unclaimed.is_empty() {
            onetdns_core::info!(
                event = "listener.handover_unclaimed",
                sockets = %unclaimed.describe(),
                "Closed handed-over listening sockets that the configuration no longer uses"
            );
        }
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

    pub(super) fn streams(&self, handler: &Arc<NativeServer>, loops: usize) -> io::Result<Streams> {
        let config = StreamConfig {
            loops,
            ..Default::default()
        };
        running(&self.streams, handler, &config)
    }

    pub(super) fn udp_streams(
        &self,
        handler: &Arc<NativeServer>,
        loops: usize,
    ) -> io::Result<Streams> {
        let config = StreamConfig {
            loops,
            ..StreamConfig::of_plain_udp()
        };
        running(&self.udp_streams, handler, &config)
    }

    pub(super) fn release_streams(&self) {
        if self.plain.addresses(PlainListener::udp_addr).is_empty() {
            self.udp_streams.lock_recover().take();
        }
        let others: [&dyn Group; 5] = [&self.dot, &self.doh, &self.doq, &self.doh3, &self.dnscrypt];
        let unused = self.plain.addresses(PlainListener::tcp_addr).is_empty()
            && others.iter().all(|group| group.is_empty());
        if unused {
            self.streams.lock_recover().take();
        }
    }

    /// Those handed over keep what is queued on them.
    pub(super) fn tcp_sockets(
        &self,
        role: SocketRole,
        addr: SocketAddr,
        loops: usize,
    ) -> io::Result<Vec<TcpListener>> {
        let adopted = self.inherited.lock_recover().take_tcp(role, addr);
        if adopted.is_empty() {
            bind_tcp(addr, loops)
        } else {
            Ok(adopted)
        }
    }

    pub(super) fn udp_sockets(
        &self,
        role: SocketRole,
        addr: SocketAddr,
        loops: usize,
    ) -> io::Result<Vec<UdpSocket>> {
        let adopted = self.inherited.lock_recover().take_udp(role, addr);
        if adopted.is_empty() {
            bind_udp(addr, loops)
        } else {
            Ok(adopted)
        }
    }

    pub(super) fn take_ticket_keys(&self) -> TicketKeys {
        self.inherited.lock_recover().take_ticket_keys()
    }
}

fn running(
    streams: &Mutex<Option<(usize, Streams)>>,
    handler: &Arc<NativeServer>,
    config: &StreamConfig,
) -> io::Result<Streams> {
    let mut streams = streams.lock_recover();
    if let Some((_, running)) = streams.as_ref().filter(|(count, _)| *count == config.loops) {
        return Ok(running.clone());
    }
    let started = Streams::start(handler.clone(), config)?;
    *streams = Some((config.loops, started.clone()));
    Ok(started)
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

#[cfg(test)]
#[path = "../../tests/unit/transport/listeners.rs"]
mod tests;
