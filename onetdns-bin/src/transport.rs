pub(crate) mod client_setup;
pub(crate) mod control;
pub(crate) mod dnr;
pub(crate) mod dnscrypt;
pub(crate) mod doh;
mod doh3;
mod doq;
mod dot;
mod http;
pub(crate) mod listeners;
mod oblivious;
mod plain;
mod quic;
#[cfg(test)]
#[path = "../tests/unit/transport/testing.rs"]
mod testing;
mod tls;

use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use onetdns_config::Config;
use onetdns_core::fs::read_regular_text;
use onetdns_core::signal::Signal;
use onetdns_core::MutexExt;
use onetdns_forward::odoh::TargetKey;
use onetdns_forward::ohttp::GatewayKey;
use onetdns_runtime::stream::{DatagramService, Service, StreamListener};
use onetdns_runtime::worker_count;
use onetdns_tls::{Identity, ServerConfig};
use zeroize::Zeroizing;

use crate::atomic_file::atomic_write_private;
use crate::generation::handoff::SocketRole;
use crate::native;
use crate::tls_material::{control_tls_config, native_tls_config, TlsMaterial, TlsSource};
use http::HttpService;
use listeners::{Key, ListenerSet};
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

fn http_listener_settings(cfg: &Config, loops: usize) -> String {
    let mut settings = cfg.doh_path.clone();
    if cfg.odoh_target {
        settings.push_str("|odoh");
    }
    if cfg.ohttp_gateway {
        settings.push_str("|ohttp");
    }
    settings.push_str(&format!("|{loops}"));
    settings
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

fn plain_listener_key(cfg: &Config, addr: SocketAddr, workers: usize) -> Key {
    let proxied = cfg.proxy_protocol_ports.contains(&addr.port());
    let proxies = proxied.then_some(&cfg.proxy_protocol_trusted);
    Key {
        addr,
        settings: format!("{}|{}|{workers}|{proxies:?}", cfg.do_udp, cfg.do_tcp),
    }
}

/// The OS error does not say who holds the address.
fn listener_open_error(role: SocketRole, addr: SocketAddr, error: &std::io::Error) -> String {
    let label = role.label();
    let mut text = format!("Could not open the {label} listening address: {addr}: {error}");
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

pub(crate) fn reconcile_listeners(
    cfg: &Config,
    set: &ListenerSet,
    handler: &Arc<native::NativeServer>,
    tls: &Arc<Mutex<Option<Arc<TlsSlots>>>>,
    config_path: Option<&std::path::Path>,
    tasks: &Arc<Mutex<Vec<JoinHandle<()>>>>,
) -> Result<(), String> {
    set.free_ports_for(cfg);
    reconcile_plain(cfg, set, handler)?;
    let opener = Opener {
        set,
        handler,
        loops: worker_count(cfg.workers),
    };
    opener.reconcile(cfg, tls, config_path)?;
    dnscrypt::reconcile_dnscrypt(cfg, set, handler, config_path, tasks)?;
    set.release_streams();
    Ok(())
}

fn reconcile_plain(
    cfg: &Config,
    set: &ListenerSet,
    handler: &Arc<native::NativeServer>,
) -> Result<(), String> {
    let workers = worker_count(cfg.workers);
    let wanted = cfg.listen.iter();
    let wanted: Vec<Key> = wanted
        .map(|addr| plain_listener_key(cfg, *addr, workers))
        .collect();
    set.plain.sync(&wanted, |addr| {
        let listener = PlainListener::open(cfg, set, handler, addr, workers)
            .map_err(|error| listener_open_error(SocketRole::Do53, addr, &error))?;
        onetdns_core::info!(
            event = "do53.started",
            %addr,
            workers,
            udp = cfg.do_udp,
            tcp = cfg.do_tcp,
            backend = ?cfg.backend,
            "Listening for plain DNS"
        );
        Ok(listener)
    })
}

struct Opener<'a> {
    set: &'a ListenerSet,
    handler: &'a Arc<native::NativeServer>,
    loops: usize,
}

impl Opener<'_> {
    fn reconcile(
        &self,
        cfg: &Config,
        tls: &Arc<Mutex<Option<Arc<TlsSlots>>>>,
        config_path: Option<&std::path::Path>,
    ) -> Result<(), String> {
        let (set, loops) = (self.set, self.loops);
        let slots = || {
            let kept = crate::tls_material::self_signed_file(config_path);
            TlsSlots::get_or_build(tls, cfg, kept.as_deref(), || set.take_ticket_keys()).map_err(
                |error| {
                    format!("Encrypted DNS needs queries to be forwarded to upstream servers or resolved recursively, plus an ECDSA P-256 or ML-DSA certificate and private key: {error}")
                },
            )
        };
        let [dot, doq] = [&cfg.listen_dot, &cfg.listen_doq]
            .map(|addresses| Key::each(addresses, &loops.to_string()));
        let http_settings = http_listener_settings(cfg, loops);
        let [doh, doh3] = [&cfg.listen_doh, &cfg.listen_doh3]
            .map(|addresses| Key::each(addresses, &http_settings));
        // Before any listener closes, so a bad key file leaves the old ones up.
        let oblivious = if set.doh.hold(&doh) && set.doh3.hold(&doh3) {
            ObliviousDoh::default()
        } else {
            open_oblivious(cfg, config_path)?
        };
        let http = HttpService {
            handler: self.handler.clone(),
            path: cfg.doh_path.clone(),
            oblivious: Arc::new(oblivious),
        };
        set.dot.sync(&dot, |addr| {
            let service = TlsService::new(slots()?.dot.clone(), dot::Dot(self.handler.clone()));
            self.tcp(SocketRole::Dot, addr, service)
        })?;
        set.doh.sync(&doh, |addr| {
            let doh = doh::Doh {
                service: http.clone(),
                dashboard: Some(set.dashboard.at(addr)),
            };
            let service = TlsService::new(slots()?.doh.clone(), doh);
            self.tcp(SocketRole::Doh, addr, service)
        })?;
        set.doq.sync(&doq, |addr| {
            let (slots, handler) = (slots()?, self.handler.clone());
            let (tls, reset) = (slots.doq.clone(), &slots.quic_reset);
            let service = |sockets| QuicService::new(doq::Doq, tls, handler, reset, sockets);
            self.quic(SocketRole::Doq, addr, service)
        })?;
        set.doh3.sync(&doh3, |addr| {
            let (slots, handler) = (slots()?, self.handler.clone());
            let (tls, reset) = (slots.doh3.clone(), &slots.quic_reset);
            let protocol = doh3::Doh3(http.clone());
            let service = |sockets| QuicService::new(protocol, tls, handler, reset, sockets);
            self.quic(SocketRole::Doh3, addr, service)
        })
    }

    fn tcp(
        &self,
        role: SocketRole,
        addr: SocketAddr,
        service: impl Service,
    ) -> Result<StreamListener, String> {
        let open = || {
            let sockets = self.set.tcp_sockets(role, addr, self.loops)?;
            let streams = self.set.streams(self.handler, self.loops)?;
            streams.listen(sockets, service)
        };
        started(role, addr, open())
    }

    fn quic<S: DatagramService>(
        &self,
        role: SocketRole,
        addr: SocketAddr,
        service: impl FnOnce(usize) -> S,
    ) -> Result<StreamListener<UdpSocket>, String> {
        let open = || {
            let sockets = self.set.udp_sockets(role, addr, self.loops)?;
            let service = service(sockets.len());
            let streams = self.set.streams(self.handler, self.loops)?;
            streams.listen_udp(sockets, service)
        };
        started(role, addr, open())
    }
}

fn started<S>(
    role: SocketRole,
    addr: SocketAddr,
    listener: std::io::Result<StreamListener<S>>,
) -> Result<StreamListener<S>, String> {
    let listener = listener.map_err(|error| listener_open_error(role, addr, &error))?;
    onetdns_core::info!(
        event = "listener.started",
        transport = %role.label().to_ascii_lowercase(),
        bound = %listener.addr(),
        "Opened encrypted DNS listener"
    );
    Ok(listener)
}

/// Renewals are rare, so a delay of minutes is fine.
pub(crate) const TLS_CERT_WATCH_SECS: u64 = 300;

pub(crate) fn spawn_tls_cert_watch(
    runtime_cfg: Arc<onetdns_core::SnapshotCell<Config>>,
    slots: Arc<Mutex<Option<Arc<TlsSlots>>>>,
    shutdown: Arc<Signal>,
) -> std::io::Result<JoinHandle<()>> {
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
