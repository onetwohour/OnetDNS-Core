pub(crate) mod client_setup;
pub(crate) mod control;
pub(crate) mod dnr;
pub(crate) mod dnscrypt;
pub(crate) mod doh;
mod doh3;
mod doq;
mod dot;
mod http;
mod oblivious;
mod plain;
mod quic;
#[cfg(test)]
#[path = "../tests/unit/transport/testing.rs"]
mod testing;
mod tls;

use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_config::Config;
use onetdns_core::fs::read_regular_text;
use onetdns_core::signal::Signal;
use onetdns_core::MutexExt;
use onetdns_forward::odoh::TargetKey;
use onetdns_forward::ohttp::GatewayKey;
use onetdns_runtime::stream::{StreamConfig, StreamListener, Streams};
use onetdns_runtime::{bind_tcp, bind_udp, worker_count};
use onetdns_tls::{Identity, ServerConfig};
use zeroize::Zeroizing;

use crate::atomic_file::atomic_write_private;
use crate::generation::handoff::{SocketPool, SocketRole};
use crate::native;
use crate::tls_material::{control_tls_config, native_tls_config, TlsMaterial, TlsSource};
use http::HttpService;
use oblivious::ObliviousDoh;
use plain::PlainListener;
use quic::QuicService;
use tls::TlsService;

/// Clients and relays cache its public half, so it must not change on restart.
fn load_or_create_hpke_key(
    config_path: Option<&std::path::Path>,
    file_name: &str,
    role: &str,
) -> Result<onetdns_tls::hpke::PrivateKey, String> {
    let path = config_path
        .and_then(std::path::Path::parent)
        .map(|dir| dir.join(file_name))
        .ok_or_else(|| {
            format!("There is no configuration file path to store the {role} key, so the DoH listener does not start; this keeps the key from changing on restart")
        })?;
    let seed = load_or_create_key_seed(&path).map_err(|error| match error {
        KeyFileError::Corrupt => format!(
            "{role} key file is corrupted ({}); it is not replaced automatically. Delete it to make a new key",
            path.display()
        ),
        KeyFileError::Read(error) => format!(
            "Could not read the {role} key file ({}): {error}",
            path.display()
        ),
        KeyFileError::Write(error) => format!(
            "Could not save the {role} key to a file ({}): {error}. The DoH listener does not start because the key could not be kept across restarts",
            path.display()
        ),
    })?;
    Ok(onetdns_tls::hpke::PrivateKey::from_bytes(&seed))
}

fn load_or_create_odoh_target(config_path: Option<&std::path::Path>) -> Result<TargetKey, String> {
    let target = TargetKey::new(load_or_create_hpke_key(
        config_path,
        "odoh-target.key",
        "Oblivious DoH target",
    )?);
    onetdns_core::info!(event = "odoh.target_key_loaded",
        public_key = %onetdns_core::to_hex(&target.public_key()),
        "Loaded the Oblivious DoH target key"
    );
    Ok(target)
}

fn load_or_create_ohttp_gateway(
    config_path: Option<&std::path::Path>,
) -> Result<GatewayKey, String> {
    let gateway = GatewayKey::new(load_or_create_hpke_key(
        config_path,
        "ohttp-gateway.key",
        "Oblivious HTTP gateway",
    )?);
    onetdns_core::info!(event = "ohttp.gateway_key_loaded",
        public_key = %onetdns_core::to_hex(&gateway.public_key()),
        "Loaded the Oblivious HTTP gateway key"
    );
    Ok(gateway)
}

fn open_oblivious(
    cfg: &Config,
    config_path: Option<&std::path::Path>,
) -> Result<ObliviousDoh, String> {
    let target = if cfg.odoh_target {
        Some(load_or_create_odoh_target(config_path)?)
    } else {
        None
    };
    let gateway = if cfg.ohttp_gateway {
        Some(load_or_create_ohttp_gateway(config_path)?)
    } else {
        None
    };
    Ok(ObliviousDoh { target, gateway })
}

fn http_listener_variant(cfg: &Config, loops: usize) -> String {
    let mut variant = cfg.doh_path.clone();
    if cfg.odoh_target {
        variant.push_str("|odoh");
    }
    if cfg.ohttp_gateway {
        variant.push_str("|ohttp");
    }
    variant.push_str(&format!("|{loops}"));
    variant
}

fn encrypted_listener_key(kind: &str, addr: &SocketAddr, variant: &str) -> String {
    format!("{kind}|{addr}|{variant}")
}

fn all_open<L>(
    live: &Mutex<Vec<(String, L)>>,
    kind: &str,
    addrs: &[SocketAddr],
    variant: &str,
) -> bool {
    let live = live.lock_recover();
    addrs.iter().all(|addr| {
        let key = encrypted_listener_key(kind, addr, variant);
        live.iter().any(|(have, _)| *have == key)
    })
}

enum KeyFileError {
    Corrupt,
    Read(std::io::Error),
    Write(std::io::Error),
}

/// Clients trust the public key derived from it, so a corrupt file is never replaced.
fn load_or_create_key_seed(path: &std::path::Path) -> Result<Zeroizing<[u8; 32]>, KeyFileError> {
    match read_regular_text(path) {
        Ok(text) => {
            let text = Zeroizing::new(text);
            let bytes = onetdns_core::from_hex(text.trim())
                .map(Zeroizing::new)
                .filter(|bytes| bytes.len() == 32)
                .ok_or(KeyFileError::Corrupt)?;
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(&bytes);
            return Ok(seed);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(KeyFileError::Read(error)),
    }

    let mut seed = Zeroizing::new([0u8; 32]);
    onetdns_core::fill_random(&mut *seed);
    // Sized up front: growing would leave a copy of the key in freed memory.
    let mut hex = Zeroizing::new(String::with_capacity(64));
    onetdns_core::push_hex(&mut hex, &*seed);
    atomic_write_private(path, hex.as_bytes()).map_err(KeyFileError::Write)?;
    Ok(seed)
}

/// All slots always come from one certificate; only ALPN differs.
pub(crate) struct TlsSlots {
    dot: Arc<onetdns_core::SnapshotCell<ServerConfig>>,
    doh: Arc<onetdns_core::SnapshotCell<ServerConfig>>,
    doq: Arc<onetdns_core::SnapshotCell<ServerConfig>>,
    doh3: Arc<onetdns_core::SnapshotCell<ServerConfig>>,
    control: Arc<onetdns_core::SnapshotCell<ServerConfig>>,
    /// From the private key, so connections made before a restart can still be reset.
    quic_reset: onetdns_quic::reset::ResetKey,
    live: Mutex<TlsMaterial>,
}

#[derive(Default)]
pub(crate) struct TicketKeys {
    dot: Option<Zeroizing<[u8; 32]>>,
    doh: Option<Zeroizing<[u8; 32]>>,
    doq: Option<Zeroizing<[u8; 32]>>,
    doh3: Option<Zeroizing<[u8; 32]>>,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl TicketKeys {
    pub(crate) fn each(&self) -> [Option<&Zeroizing<[u8; 32]>>; 4] {
        [&self.dot, &self.doh, &self.doq, &self.doh3].map(Option::as_ref)
    }

    pub(crate) fn from_each([dot, doh, doq, doh3]: [Option<Zeroizing<[u8; 32]>>; 4]) -> Self {
        Self {
            dot,
            doh,
            doq,
            doh3,
        }
    }
}

impl TlsSlots {
    /// When first needed: building at startup would fail without a certificate.
    fn get_or_build(
        handle: &Arc<Mutex<Option<Arc<TlsSlots>>>>,
        cfg: &Config,
        self_signed_file: Option<&std::path::Path>,
        tickets: impl FnOnce() -> TicketKeys,
    ) -> Result<Arc<TlsSlots>, String> {
        if let Some(slots) = handle.lock_recover().clone() {
            return Ok(slots);
        }
        let tls = PreparedTls::load(cfg, self_signed_file, tickets())?;
        let slots = Arc::new(TlsSlots::new(tls));
        *handle.lock_recover() = Some(slots.clone());
        Ok(slots)
    }

    fn new(tls: PreparedTls) -> Self {
        let slot = |config| Arc::new(onetdns_core::SnapshotCell::new(config));
        TlsSlots {
            dot: slot(tls.dot),
            doh: slot(tls.doh),
            doq: slot(tls.doq),
            doh3: slot(tls.doh3),
            control: slot(tls.control),
            quic_reset: onetdns_quic::reset::ResetKey::derive(tls.material.identity.seed()),
            live: Mutex::new(tls.material),
        }
    }

    pub(crate) fn control_certificate(
        handle: &Arc<Mutex<Option<Arc<TlsSlots>>>>,
        cfg: &Config,
        self_signed_file: Option<&std::path::Path>,
    ) -> Result<Arc<onetdns_core::SnapshotCell<ServerConfig>>, String> {
        let slots = Self::get_or_build(handle, cfg, self_signed_file, TicketKeys::default)?;
        Ok(slots.control.clone())
    }

    /// Renewal tools overwrite the files in place, which no config key shows.
    pub(crate) fn refresh_certificate_files(
        &self,
        cfg: &Config,
    ) -> Result<Vec<&'static str>, String> {
        let Some(TlsSource::Files(cert, key)) = TlsSource::of(cfg) else {
            return Ok(Vec::new());
        };
        // Under this lock, or a reapply and the watcher could mix two certificates.
        let mut live = self.live.lock_recover();
        let (fresh, changed) = live.refreshed(cfg, cert, key)?;
        if !changed.is_empty() {
            let tls = PreparedTls::new(cfg, fresh, TicketKeys::default());
            self.replace(&mut live, tls);
        }
        Ok(changed)
    }

    pub(crate) fn install(&self, tls: PreparedTls) {
        self.replace(&mut self.live.lock_recover(), tls);
    }

    fn replace(&self, live: &mut TlsMaterial, tls: PreparedTls) {
        self.dot.store(tls.dot);
        self.doh.store(tls.doh);
        self.doq.store(tls.doq);
        self.doh3.store(tls.doh3);
        self.control.store(tls.control);
        *live = tls.material;
    }

    pub(crate) fn identity(&self) -> Arc<Identity> {
        self.live.lock_recover().identity.clone()
    }

    pub(crate) fn ticket_keys(&self) -> TicketKeys {
        let key = |slot: &onetdns_core::SnapshotCell<ServerConfig>| {
            slot.load()
                .resumption
                .as_ref()
                .map(|resumption| resumption.ticketer.key())
        };
        TicketKeys {
            dot: key(&self.dot),
            doh: key(&self.doh),
            doq: key(&self.doq),
            doh3: key(&self.doh3),
        }
    }
}

pub(crate) struct PreparedTls {
    pub(crate) dot: Arc<ServerConfig>,
    pub(crate) doh: Arc<ServerConfig>,
    pub(crate) doq: Arc<ServerConfig>,
    pub(crate) doh3: Arc<ServerConfig>,
    control: Arc<ServerConfig>,
    material: TlsMaterial,
}

impl PreparedTls {
    pub(crate) fn load(
        cfg: &Config,
        self_signed_file: Option<&std::path::Path>,
        tickets: TicketKeys,
    ) -> Result<Self, String> {
        let material = TlsMaterial::load(cfg, self_signed_file)?;
        Ok(Self::new(cfg, material, tickets))
    }

    fn new(cfg: &Config, material: TlsMaterial, tickets: TicketKeys) -> Self {
        let config = |alpn: &[&[u8]], key| native_tls_config(cfg, alpn, &material, key);
        Self {
            dot: config(&[b"dot"], tickets.dot),
            doh: config(&[b"h2", b"http/1.1"], tickets.doh),
            doq: config(&[b"doq"], tickets.doq),
            doh3: config(&[b"h3"], tickets.doh3),
            control: control_tls_config(cfg, &material),
            material,
        }
    }
}

/// New listeners open before old ones close, so nobody finds a gap.
#[derive(Default)]
pub(crate) struct ListenerSet {
    plain: Mutex<Vec<(String, PlainListener)>>,
    udp_streams: Mutex<Option<(usize, Streams)>>,
    streams: Mutex<Option<(usize, Streams)>>,
    dot: Mutex<Vec<(String, StreamListener)>>,
    doh: Mutex<Vec<(String, StreamListener)>>,
    doq: Mutex<Vec<(String, StreamListener<UdpSocket>)>>,
    doh3: Mutex<Vec<(String, StreamListener<UdpSocket>)>>,
    dnscrypt: Mutex<Vec<dnscrypt::Listener>>,
    inherited: Mutex<SocketPool>,
    dashboard: doh::DashboardSlot,
}

/// Dropping them waits until their connections are idle, at most DRAIN_LIMIT.
pub(crate) struct Closed {
    plain: Vec<(String, PlainListener)>,
    dot: Vec<(String, StreamListener)>,
    doh: Vec<(String, StreamListener)>,
    dnscrypt: Vec<dnscrypt::Listener>,
    _doq: Vec<(String, StreamListener<UdpSocket>)>,
    _doh3: Vec<(String, StreamListener<UdpSocket>)>,
}

impl Drop for Closed {
    fn drop(&mut self) {
        for (_, listener) in &mut self.plain {
            listener.drain();
        }
        for (_, listener) in self.dot.iter_mut().chain(&mut self.doh) {
            listener.drain();
        }
        for listener in &mut self.dnscrypt {
            listener.drain();
        }
    }
}

impl ListenerSet {
    pub(crate) fn with_dashboard(dashboard: doh::DashboardSlot) -> Self {
        Self {
            dashboard,
            ..Self::default()
        }
    }

    pub(crate) fn wake(&self) {
        for streams in [&self.udp_streams, &self.streams] {
            if let Some((_, streams)) = &*streams.lock_recover() {
                streams.wake();
            }
        }
    }

    /// All are told before any is waited for, so their waits overlap.
    pub(crate) fn stop_reading(&self) {
        for (_, listener) in self.plain.lock_recover().iter_mut() {
            listener.signal_stop();
        }
        for listeners in [&self.dot, &self.doh] {
            for (_, listener) in listeners.lock_recover().iter_mut() {
                listener.signal_stop();
            }
        }
        for listener in self.dnscrypt.lock_recover().iter_mut() {
            listener.signal_stop();
        }
        self.stop_reading_quic();
        for (_, listener) in self.plain.lock_recover().iter_mut() {
            listener.stop_reading();
        }
        for listeners in [&self.dot, &self.doh] {
            for (_, listener) in listeners.lock_recover().iter_mut() {
                listener.stop_reading();
            }
        }
        for listener in self.dnscrypt.lock_recover().iter_mut() {
            listener.stop_reading();
        }
    }

    /// QUIC listeners end theirs before they stop reading.
    pub(crate) fn drained(&self) -> bool {
        self.plain
            .lock_recover()
            .iter()
            .all(|(_, listener)| listener.drained())
            && [&self.dot, &self.doh].iter().all(|listeners| {
                let listeners = listeners.lock_recover();
                listeners.iter().all(|(_, listener)| listener.drained())
            })
            && self
                .dnscrypt
                .lock_recover()
                .iter()
                .all(dnscrypt::Listener::drained)
    }

    /// QUIC state lives in this process, so a successor may read only after this.
    pub(crate) fn stop_reading_quic(&self) {
        for listeners in [&self.doq, &self.doh3] {
            for (_, listener) in listeners.lock_recover().iter_mut() {
                listener.signal_stop();
            }
        }
        for listeners in [&self.doq, &self.doh3] {
            for (_, listener) in listeners.lock_recover().iter_mut() {
                listener.stop_reading();
            }
        }
    }

    pub(crate) fn close_all(&self) {
        drop(self.take_all());
    }

    pub(crate) fn take_all(&self) -> Closed {
        self.stop_reading();
        self.udp_streams.lock_recover().take();
        self.streams.lock_recover().take();
        Closed {
            plain: std::mem::take(&mut *self.plain.lock_recover()),
            dot: std::mem::take(&mut *self.dot.lock_recover()),
            doh: std::mem::take(&mut *self.doh.lock_recover()),
            _doq: std::mem::take(&mut *self.doq.lock_recover()),
            _doh3: std::mem::take(&mut *self.doh3.lock_recover()),
            dnscrypt: std::mem::take(&mut *self.dnscrypt.lock_recover()),
        }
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

    pub(crate) fn export(&self) -> std::io::Result<SocketPool> {
        let mut pool = SocketPool::default();
        for (_, listener) in self.plain.lock_recover().iter() {
            listener.export(&mut pool)?;
        }
        for (role, listeners) in [(SocketRole::Dot, &self.dot), (SocketRole::Doh, &self.doh)] {
            for (_, listener) in listeners.lock_recover().iter() {
                pool.put_tcp(role, listener)?;
            }
        }
        for (role, listeners) in [(SocketRole::Doq, &self.doq), (SocketRole::Doh3, &self.doh3)] {
            for (_, listener) in listeners.lock_recover().iter() {
                pool.put_udp(role, listener.addr(), listener.sockets()?);
            }
        }
        for listener in self.dnscrypt.lock_recover().iter() {
            listener.export(&mut pool)?;
        }
        Ok(pool)
    }

    fn streams(
        &self,
        handler: &Arc<native::NativeServer>,
        loops: usize,
    ) -> std::io::Result<Streams> {
        let config = StreamConfig {
            loops,
            ..Default::default()
        };
        running(&self.streams, handler, &config)
    }

    fn udp_streams(
        &self,
        handler: &Arc<native::NativeServer>,
        loops: usize,
    ) -> std::io::Result<Streams> {
        let config = StreamConfig {
            loops,
            ..StreamConfig::of_plain_udp()
        };
        running(&self.udp_streams, handler, &config)
    }

    fn release_streams(&self) {
        let mut plain = (false, false);
        for (_, listener) in self.plain.lock_recover().iter() {
            plain.0 |= listener.udp_addr().is_some();
            plain.1 |= listener.tcp_addr().is_some();
        }
        if !plain.0 {
            self.udp_streams.lock_recover().take();
        }
        let needed = plain.1
            || !self.dot.lock_recover().is_empty()
            || !self.doh.lock_recover().is_empty()
            || !self.doq.lock_recover().is_empty()
            || !self.doh3.lock_recover().is_empty()
            || !self.dnscrypt.lock_recover().is_empty();
        if !needed {
            self.streams.lock_recover().take();
        }
    }

    /// Those handed over keep what is queued on them.
    fn tcp_sockets(
        &self,
        role: SocketRole,
        addr: SocketAddr,
        loops: usize,
    ) -> std::io::Result<Vec<TcpListener>> {
        let adopted = self.inherited.lock_recover().take_tcp(role, addr);
        if adopted.is_empty() {
            bind_tcp(addr, loops)
        } else {
            Ok(adopted)
        }
    }

    fn udp_sockets(
        &self,
        role: SocketRole,
        addr: SocketAddr,
        loops: usize,
    ) -> std::io::Result<Vec<UdpSocket>> {
        let adopted = self.inherited.lock_recover().take_udp(role, addr);
        if adopted.is_empty() {
            bind_udp(addr, loops)
        } else {
            Ok(adopted)
        }
    }

    fn take_dnscrypt_key(&self, addr: SocketAddr) -> Option<Zeroizing<[u8; 32]>> {
        self.inherited.lock_recover().take_dnscrypt_key(addr)
    }

    fn take_ticket_keys(&self) -> TicketKeys {
        self.inherited.lock_recover().take_ticket_keys()
    }
}

fn running(
    streams: &Mutex<Option<(usize, Streams)>>,
    handler: &Arc<native::NativeServer>,
    config: &StreamConfig,
) -> std::io::Result<Streams> {
    let mut streams = streams.lock_recover();
    if let Some((_, running)) = streams.as_ref().filter(|(count, _)| *count == config.loops) {
        return Ok(running.clone());
    }
    let started = Streams::start(handler.clone(), config)?;
    *streams = Some((config.loops, started.clone()));
    Ok(started)
}

fn plain_listener_key(cfg: &Config, addr: &SocketAddr, workers: usize) -> String {
    format!(
        "{addr}|{}|{}|{}|{:?}",
        cfg.do_udp,
        cfg.do_tcp,
        workers,
        (
            cfg.proxy_protocol_ports.contains(&addr.port()),
            &cfg.proxy_protocol_trusted
        ),
    )
}

/// The OS error does not say who holds the address.
fn listener_open_error(role: &str, addr: SocketAddr, error: &std::io::Error) -> String {
    let mut text = format!("Could not open the {role} listening address: {addr}: {error}");
    if error.kind() == std::io::ErrorKind::AddrNotAvailable {
        text.push_str(". This machine has no such address. A cloud server's public IP usually belongs to the provider's NAT, not to the machine: listen on 0.0.0.0 or the private address, and give clients the public IP.");
        return text;
    }
    if error.kind() != std::io::ErrorKind::AddrInUse {
        return text;
    }
    let port = addr.port();
    text.push_str(&format!(". Another process is using port {port}."));
    if cfg!(windows) {
        text.push_str(&format!(
            " Check with: netstat -ano | findstr :{port}, tasklist /svc /FI \"PID eq <PID>\"."
        ));
    } else {
        text.push_str(&format!(" Check with: ss -lnup sport = :{port}."));
    }
    if addr.ip().is_unspecified() {
        text.push_str(" A wildcard address is blocked even when every specific address is free.");
    }
    text
}

/// The first match only: a new listener there opens before the old one closes.
fn forget_listener(
    registry: &Arc<Mutex<Vec<(&'static str, String, String)>>>,
    kind: &str,
    addr: &str,
) {
    let mut entries = registry.lock_recover();
    if let Some(index) = entries.iter().position(|(entry_kind, configured, bound)| {
        *entry_kind == kind && (configured == addr || bound == addr)
    }) {
        entries.remove(index);
    }
}

fn forget_plain(
    registry: &Arc<Mutex<Vec<(&'static str, String, String)>>>,
    listener: &PlainListener,
) {
    if let Some(bound) = listener.udp_addr() {
        forget_listener(registry, "do53-udp", &bound.to_string());
    }
    if let Some(bound) = listener.tcp_addr() {
        forget_listener(registry, "do53-tcp", &bound.to_string());
    }
}

/// A new listener could not bind while the old one holds the port.
fn free_taken_ports(
    cfg: &Config,
    set: &ListenerSet,
    registry: &Arc<Mutex<Vec<(&'static str, String, String)>>>,
) {
    let (mut tcp, udp) = cfg.dns_listen_addrs();
    tcp.extend(cfg.dashboard_addrs());
    let taken = |claims: &[(SocketAddr, &str)], own: &[SocketAddr], at: SocketAddr| {
        !own.contains(&at)
            && claims
                .iter()
                .any(|(claim, _)| onetdns_config::bind_overlap(*claim, at))
    };
    set.plain.lock_recover().retain(|(_, listener)| {
        let freed = listener
            .tcp_addr()
            .is_some_and(|at| taken(&tcp, &cfg.listen, at))
            || listener
                .udp_addr()
                .is_some_and(|at| taken(&udp, &cfg.listen, at));
        if freed {
            forget_plain(registry, listener);
        }
        !freed
    });
    for (live, own, kind) in [
        (&set.dot, &cfg.listen_dot, "dot"),
        (&set.doh, &cfg.listen_doh, "doh"),
    ] {
        live.lock_recover().retain(|(_, listener)| {
            let freed = taken(&tcp, own, listener.addr());
            if freed {
                forget_listener(registry, kind, &listener.addr().to_string());
            }
            !freed
        });
    }
    for (live, own, kind) in [
        (&set.doq, &cfg.listen_doq, "doq"),
        (&set.doh3, &cfg.listen_doh3, "doh3"),
    ] {
        live.lock_recover().retain(|(_, listener)| {
            let freed = taken(&udp, own, listener.addr());
            if freed {
                forget_listener(registry, kind, &listener.addr().to_string());
            }
            !freed
        });
    }
    set.dnscrypt.lock_recover().retain(|listener| {
        let at = listener.addr();
        let own = &cfg.listen_dnscrypt;
        let freed = taken(&tcp, own, at) || taken(&udp, own, at);
        if freed {
            forget_listener(registry, "dnscrypt", &at.to_string());
        }
        !freed
    });
}

pub(crate) fn reconcile_listeners(
    cfg: &Config,
    set: &ListenerSet,
    handler: &Arc<native::NativeServer>,
    tls: &Arc<Mutex<Option<Arc<TlsSlots>>>>,
    registry: &Arc<Mutex<Vec<(&'static str, String, String)>>>,
    config_path: Option<&std::path::Path>,
) -> Result<(), String> {
    let workers = worker_count(cfg.workers);
    free_taken_ports(cfg, set, registry);

    let mut plain = set.plain.lock_recover();
    let wanted_plain: Vec<(String, SocketAddr)> = cfg
        .listen
        .iter()
        .map(|addr| (plain_listener_key(cfg, addr, workers), *addr))
        .collect();
    let mut fresh_plain = Vec::new();
    for (key, addr) in &wanted_plain {
        if plain.iter().any(|(have, _)| have == key) {
            continue;
        }
        // Its drop waits until nothing reads its sockets.
        let same_addr = format!("{addr}|");
        plain.retain(|(have, listener)| {
            let replaced = have.starts_with(&same_addr);
            if replaced {
                forget_plain(registry, listener);
            }
            !replaced
        });
        let listener = PlainListener::open(cfg, set, handler, *addr, workers)
            .map_err(|error| listener_open_error("Plain DNS", *addr, &error))?;
        onetdns_core::info!(
            event = "do53.started",
            %addr,
            workers,
            udp = cfg.do_udp,
            tcp = cfg.do_tcp,
            backend = ?cfg.backend,
            "Listening for plain DNS"
        );
        fresh_plain.push((key.clone(), *addr, listener));
    }
    plain.retain(|(key, listener)| {
        let keep = wanted_plain.iter().any(|(want, _)| want == key);
        if !keep {
            forget_plain(registry, listener);
        }
        keep
    });
    // After every address opened, as a failure closes those opened before it.
    let mut entries = registry.lock_recover();
    for (key, addr, listener) in fresh_plain {
        if let Some(bound) = listener.udp_addr() {
            entries.push(("do53-udp", addr.to_string(), bound.to_string()));
        }
        if let Some(bound) = listener.tcp_addr() {
            entries.push(("do53-tcp", addr.to_string(), bound.to_string()));
        }
        plain.push((key, listener));
    }
    drop(entries);
    drop(plain);

    reconcile_encrypted(cfg, set, handler, tls, registry, config_path)?;
    set.release_streams();
    Ok(())
}

#[expect(clippy::too_many_lines)]
fn reconcile_encrypted(
    cfg: &Config,
    set: &ListenerSet,
    handler: &Arc<native::NativeServer>,
    tls: &Arc<Mutex<Option<Arc<TlsSlots>>>>,
    registry: &Arc<Mutex<Vec<(&'static str, String, String)>>>,
    config_path: Option<&std::path::Path>,
) -> Result<(), String> {
    const NEED_TLS: &str = "Encrypted DNS needs queries to be forwarded to upstream servers or resolved recursively, plus an ECDSA P-256 or ML-DSA certificate and private key";
    let self_signed_file = crate::tls_material::self_signed_file(config_path);
    let self_signed_file = self_signed_file.as_deref();
    let loops = worker_count(cfg.workers);

    let http_variant = http_listener_variant(cfg, loops);
    let http_open = all_open(&set.doh, "doh", &cfg.listen_doh, &http_variant)
        && all_open(&set.doh3, "doh3", &cfg.listen_doh3, &http_variant);
    let http = HttpService {
        handler: handler.clone(),
        path: cfg.doh_path.clone(),
        // Before any listener closes, so a bad key file leaves the old ones up.
        oblivious: Arc::new(if http_open {
            ObliviousDoh::default()
        } else {
            open_oblivious(cfg, config_path)?
        }),
    };

    // What is fixed when a listener opens is part of its key.
    macro_rules! sync_one {
        ($field:ident, $addrs:expr, $kind:literal, $open:expr) => {{
            let mut live = set.$field.lock_recover();
            let path_part = match $kind {
                "doh" | "doh3" => http_variant.clone(),
                _ => loops.to_string(),
            };
            let wanted: Vec<(String, SocketAddr)> = $addrs
                .iter()
                .map(|addr: &SocketAddr| (encrypted_listener_key($kind, addr, &path_part), *addr))
                .collect();
            let mut fresh = Vec::new();
            for (key, addr) in &wanted {
                if live.iter().any(|(have, _)| have == key) {
                    continue;
                }
                let same_addr = format!("{}|{}|", $kind, addr);
                live.retain(|(have, listener)| {
                    let replaced = have.starts_with(&same_addr);
                    if replaced {
                        forget_listener(registry, $kind, &listener.addr().to_string());
                    }
                    !replaced
                });
                let listener = $open(*addr)?;
                onetdns_core::info!(
                    event = "listener.started",
                    transport = $kind,
                    bound = %listener.addr(),
                    "Opened encrypted DNS listener"
                );
                fresh.push((key.clone(), *addr, listener));
            }
            live.retain(|(key, listener)| {
                let keep = wanted.iter().any(|(want, _)| want == key);
                if !keep {
                    forget_listener(registry, $kind, &listener.addr().to_string());
                }
                keep
            });
            // After every address opened, as a failure closes those opened before it.
            let mut entries = registry.lock_recover();
            for (key, addr, listener) in fresh {
                entries.push(($kind, addr.to_string(), listener.addr().to_string()));
                live.push((key, listener));
            }
        }};
    }

    let slots = || {
        TlsSlots::get_or_build(tls, cfg, self_signed_file, || set.take_ticket_keys())
            .map_err(|error| format!("{NEED_TLS}: {error}"))
    };

    if !cfg.listen_dot.is_empty() || !set.dot.lock_recover().is_empty() {
        let tls_cfg = slots()?.dot.clone();
        sync_one!(dot, cfg.listen_dot, "dot", |addr| set
            .tcp_sockets(SocketRole::Dot, addr, loops)
            .and_then(|sockets| {
                let service = TlsService::new(tls_cfg.clone(), dot::Dot(handler.clone()));
                set.streams(handler, loops)?.listen(sockets, service)
            })
            .map_err(|error| listener_open_error("DoT", addr, &error)));
    }
    if !cfg.listen_doh.is_empty() || !set.doh.lock_recover().is_empty() {
        let tls_cfg = slots()?.doh.clone();
        sync_one!(doh, cfg.listen_doh, "doh", |addr| set
            .tcp_sockets(SocketRole::Doh, addr, loops)
            .and_then(|sockets| {
                let doh = doh::Doh {
                    service: http.clone(),
                    dashboard: Some(set.dashboard.at(addr)),
                };
                let service = TlsService::new(tls_cfg.clone(), doh);
                set.streams(handler, loops)?.listen(sockets, service)
            })
            .map_err(|error| listener_open_error("DoH", addr, &error)));
    }
    if !cfg.listen_doq.is_empty() || !set.doq.lock_recover().is_empty() {
        let quic = slots()?;
        let (tls_cfg, reset) = (quic.doq.clone(), &quic.quic_reset);
        sync_one!(doq, cfg.listen_doq, "doq", |addr| set
            .udp_sockets(SocketRole::Doq, addr, loops)
            .and_then(|sockets| {
                let (tls, count) = (tls_cfg.clone(), sockets.len());
                let service = QuicService::new(doq::Doq, tls, handler.clone(), reset, count);
                set.streams(handler, loops)?.listen_udp(sockets, service)
            })
            .map_err(|error| listener_open_error("DoQ", addr, &error)));
    }
    if !cfg.listen_doh3.is_empty() || !set.doh3.lock_recover().is_empty() {
        let quic = slots()?;
        let (tls_cfg, reset) = (quic.doh3.clone(), &quic.quic_reset);
        sync_one!(doh3, cfg.listen_doh3, "doh3", |addr| set
            .udp_sockets(SocketRole::Doh3, addr, loops)
            .and_then(|sockets| {
                let protocol = doh3::Doh3(http.clone());
                let (tls, count) = (tls_cfg.clone(), sockets.len());
                let service = QuicService::new(protocol, tls, handler.clone(), reset, count);
                set.streams(handler, loops)?.listen_udp(sockets, service)
            })
            .map_err(|error| listener_open_error("DoH3", addr, &error)));
    }
    Ok(())
}

/// Renewals are rare, so a delay of minutes is fine.
pub(crate) const TLS_CERT_WATCH_SECS: u64 = 300;

pub(crate) fn spawn_tls_cert_watch(
    runtime_cfg: Arc<onetdns_core::SnapshotCell<Config>>,
    slots: Arc<Mutex<Option<Arc<TlsSlots>>>>,
    shutdown: Arc<Signal>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("tls-cert-watch".into())
        .spawn(move || {
            let mut last_error: Option<String> = None;
            loop {
                if shutdown.sleep(Duration::from_secs(TLS_CERT_WATCH_SECS)) {
                    break;
                }
                let Some(current) = slots.lock_recover().clone() else {
                    continue;
                };
                match current.refresh_certificate_files(&runtime_cfg.load()) {
                    Ok(swapped) => {
                        last_error = None;
                        if !swapped.is_empty() {
                            onetdns_core::info!(
                                event = "tls.certificate_reloaded",
                                changed = %swapped.join(","),
                                "Replaced the TLS certificate without closing listening addresses"
                            );
                        }
                    }
                    // Reads fail while a renewal tool is writing the file.
                    Err(error) => {
                        if last_error.as_deref() != Some(error.as_str()) {
                            onetdns_core::warn!(
                                event = "tls.certificate_reload_failed",
                                %error,
                                "Could not read the renewed TLS certificate; keeping the previous one"
                            );
                            last_error = Some(error);
                        }
                    }
                }
            }
        })
}

/// A closed listener frees its socket only after its loop sees the stop.
fn open_when_free<T>(mut open: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match open() {
            Ok(value) => return Ok(value),
            Err(error)
                if error.kind() == std::io::ErrorKind::AddrInUse
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/transport.rs"]
mod tests;
