//! Opens and closes DNS sockets and encrypted listeners to match the config.

/// DNS stamps and Apple configuration profiles for clients.
pub(crate) mod client_setup;
mod connection_limit;
pub(crate) mod dnr;
pub(crate) mod dnscrypt;
pub(crate) mod doh;
mod doh3;
mod doq;
mod dot;
/// Per-transport metrics.
pub(crate) mod observe;
pub(crate) mod odoh;
mod ohttp;
/// Connection table and receive loop shared by DoQ and DoH3.
mod quic_listener;
/// Global connection memory budget for DoQ and DoH3.
mod quic_memory;
/// Query worker pool.
mod qworker;
#[cfg(test)]
#[path = "../tests/unit/transport/testing.rs"]
mod testing;

use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_config::Config;
use onetdns_core::fs::{read_regular, read_regular_text};
use onetdns_core::MutexExt;
use onetdns_forward::ohttp::GatewayKey;
use zeroize::Zeroizing;

use crate::atomic_file::atomic_write_private;
use crate::generation::handoff::{ListeningSocket, SocketPool, SocketRole};
use crate::tls_material::{control_tls_config, native_tls_config, native_tls_material};
use crate::{native, threads};
use connection_limit::EncryptedTcpListener;
use odoh::{ObliviousDoh, OdohProxy, OdohTarget};
use ohttp::OhttpRelays;

/// The HPKE key a DoH listener's oblivious `role` decrypts with, kept in `file_name` next to the
/// config. Clients and relays cache its public half, so it must not change on restart.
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

/// Loaded when a DoH listener with `odoh_target` opens. Clients fetch the public key once a day or
/// after a 401.
fn load_or_create_odoh_target(
    config_path: Option<&std::path::Path>,
) -> Result<Arc<OdohTarget>, String> {
    let target = OdohTarget::new(load_or_create_hpke_key(
        config_path,
        "odoh-target.key",
        "Oblivious DoH target",
    )?);
    onetdns_core::info!(event = "odoh.target_key_loaded",
        public_key = %onetdns_core::to_hex(&target.public_key()),
        "Loaded the Oblivious DoH target key"
    );
    Ok(Arc::new(target))
}

/// Loaded when a DoH listener with `ohttp_gateway` opens.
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

/// What the DoH listeners serve of Oblivious DoH and Oblivious HTTP; `None` when no role is on.
fn open_oblivious(
    cfg: &Config,
    config_path: Option<&std::path::Path>,
    lookup: &odoh::TargetLookup,
) -> Result<Option<Arc<ObliviousDoh>>, String> {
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
    let proxy = (!cfg.odoh_proxy_targets.is_empty()).then(|| {
        OdohProxy::new(
            &cfg.odoh_proxy_targets,
            lookup.clone(),
            onetdns_forward::odoh::Relay::default(),
        )
    });
    let ohttp_relays = (!cfg.ohttp_relays.is_empty()).then(|| {
        OhttpRelays::new(
            &cfg.ohttp_relays,
            lookup.clone(),
            onetdns_forward::odoh::Relay::default(),
        )
    });
    let serves = target.is_some() || proxy.is_some() || gateway.is_some() || ohttp_relays.is_some();
    Ok(serves.then(|| {
        Arc::new(ObliviousDoh {
            target,
            proxy,
            gateway,
            ohttp_relays,
        })
    }))
}

/// The DoH settings fixed when a DoH listener opens.
fn doh_listener_variant(cfg: &Config) -> String {
    let mut variant = cfg.doh_path.clone();
    if cfg.odoh_target {
        variant.push_str("|odoh");
    }
    if cfg.ohttp_gateway {
        variant.push_str("|ohttp");
    }
    if !cfg.odoh_proxy_targets.is_empty() {
        variant.push_str("|odoh-proxy=");
        variant.push_str(&cfg.odoh_proxy_targets.join(","));
    }
    for relay in &cfg.ohttp_relays {
        variant.push_str(&format!("|ohttp-relay={}>{}", relay.path, relay.gateway));
    }
    variant
}

fn encrypted_listener_key(kind: &str, addr: &SocketAddr, variant: &str) -> String {
    format!("{kind}|{addr}|{variant}")
}

enum KeyFileError {
    Corrupt,
    Read(std::io::Error),
    Write(std::io::Error),
}

/// A 32-byte secret kept as hex in `path`, made on first use. Clients trust the public key derived
/// from it, so a corrupt file is an error and is never replaced.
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

/// Swappable per-transport TLS configs, so a certificate change needs no listener reopen:
/// established connections keep the old certificate, and new ones get the new one.
///
/// All four slots always come from the same certificate; only ALPN differs.
pub(crate) struct TlsSlots {
    dot: Arc<onetdns_core::SnapshotCell<onetdns_tls::ServerConfig>>,
    doh: Arc<onetdns_core::SnapshotCell<onetdns_tls::ServerConfig>>,
    doq: Arc<onetdns_core::SnapshotCell<onetdns_tls::ServerConfig>>,
    doh3: Arc<onetdns_core::SnapshotCell<onetdns_tls::ServerConfig>>,
    /// The HTTPS management listener.
    control: Arc<onetdns_core::SnapshotCell<onetdns_tls::ServerConfig>>,
    /// Derived from the private key, so after a restart with the same key DoQ and DoH3 can still
    /// reset the connections made before it.
    quic_reset: onetdns_quic::reset::ResetKey,
    /// The file-based material the slots use now, which tells whether contents changed under an
    /// unchanged path. Public values only; the private key stays in the slots, with no copy here.
    live_files: Mutex<LiveTlsFiles>,
}

#[derive(PartialEq, Eq)]
struct LiveTlsFiles {
    certs: Vec<Vec<u8>>,
    /// None without mTLS.
    client_ca: Option<Vec<u8>>,
}

fn live_tls_files(cfg: &Config, certs: Vec<Vec<u8>>) -> Result<LiveTlsFiles, String> {
    let client_ca = match &cfg.tls_client_ca {
        Some(path) => Some(read_regular(path).map_err(|error| {
            format!(
                "Could not read the mTLS CA file ({}): {error}",
                path.display()
            )
        })?),
        None => None,
    };
    Ok(LiveTlsFiles { certs, client_ca })
}

/// The key each transport seals TLS session tickets with; None where resumption is off.
#[derive(Default)]
pub(crate) struct TicketKeys {
    dot: Option<Zeroizing<[u8; 32]>>,
    doh: Option<Zeroizing<[u8; 32]>>,
    doq: Option<Zeroizing<[u8; 32]>>,
    doh3: Option<Zeroizing<[u8; 32]>>,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl TicketKeys {
    /// DoT, DoH, DoQ, DoH3.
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
    /// Built from the current config if absent, so slots appear when a certificate and an encrypted
    /// address are added later. Building them up front would fail startup without a certificate.
    /// Fails when the certificate cannot be read.
    fn get_or_build(
        handle: &Arc<Mutex<Option<Arc<TlsSlots>>>>,
        cfg: &Config,
        self_signed_file: Option<&std::path::Path>,
        tickets: impl FnOnce() -> TicketKeys,
    ) -> Result<Arc<TlsSlots>, String> {
        if let Some(slots) = handle.lock_recover().clone() {
            return Ok(slots);
        }
        let slots = Arc::new(TlsSlots::from_config(cfg, self_signed_file, tickets())?);
        *handle.lock_recover() = Some(slots.clone());
        Ok(slots)
    }

    fn from_config(
        cfg: &Config,
        self_signed_file: Option<&std::path::Path>,
        tickets: TicketKeys,
    ) -> Result<Self, String> {
        let material = native_tls_material(cfg, self_signed_file)?;
        let (dot, doh, doq, doh3) = tls_configs_from(cfg, &material, tickets)?;
        let control = control_tls_config(cfg, &material)?;
        Ok(TlsSlots {
            dot: Arc::new(onetdns_core::SnapshotCell::new(dot)),
            doh: Arc::new(onetdns_core::SnapshotCell::new(doh)),
            doq: Arc::new(onetdns_core::SnapshotCell::new(doq)),
            doh3: Arc::new(onetdns_core::SnapshotCell::new(doh3)),
            control: Arc::new(onetdns_core::SnapshotCell::new(control)),
            quic_reset: onetdns_quic::reset::ResetKey::derive(&material.1),
            live_files: Mutex::new(live_tls_files(cfg, material.0)?),
        })
    }

    /// What the HTTPS management listener presents. Builds the slots when no encrypted DNS
    /// listener has; those then start without the session ticket keys a predecessor handed over,
    /// which only costs DNS clients one full handshake.
    pub(crate) fn control_certificate(
        handle: &Arc<Mutex<Option<Arc<TlsSlots>>>>,
        cfg: &Config,
        self_signed_file: Option<&std::path::Path>,
    ) -> Result<onetdns_control::CertificateSource, String> {
        let slots = Self::get_or_build(handle, cfg, self_signed_file, TicketKeys::default)?;
        Ok(Arc::new(move || Some(slots.control.load_full())))
    }

    /// Reloads certificates whose contents changed under the same path. Renewal tools overwrite the
    /// certificate in place; the config keys stay the same, so comparing keys sees no change, and
    /// without this the expired certificate would keep being presented until restart.
    ///
    /// Returns the config keys whose material was swapped; empty when nothing changed or when
    /// running self-signed, which does not read files.
    pub(crate) fn refresh_certificate_files(
        &self,
        cfg: &Config,
    ) -> Result<Vec<&'static str>, String> {
        if cfg.tls_self_signed_host.is_some() || cfg.tls_cert.is_none() || cfg.tls_key.is_none() {
            return Ok(Vec::new());
        }
        // The whole swap happens under this lock. With a reapply and the watcher overlapping, slots
        // filled from different certificates would present a different one per transport.
        let mut live = self.live_files.lock_recover();
        let material = native_tls_material(cfg, None)?;
        let fresh = live_tls_files(cfg, material.0.clone())?;
        let mut changed = Vec::new();
        if live.certs != fresh.certs {
            changed.push("tls_cert");
        }
        if live.client_ca != fresh.client_ca {
            changed.push("tls_client_ca");
        }
        if changed.is_empty() {
            return Ok(changed);
        }
        let (dot, doh, doq, doh3) = tls_configs_from(cfg, &material, TicketKeys::default())?;
        let control = control_tls_config(cfg, &material)?;
        self.dot.store(dot);
        self.doh.store(doh);
        self.doq.store(doq);
        self.doh3.store(doh3);
        self.control.store(control);
        *live = fresh;
        Ok(changed)
    }

    /// Leaves the slots alone. Fails on an invalid certificate or private key.
    pub(crate) fn prepare(
        cfg: &Config,
        self_signed_file: Option<&std::path::Path>,
    ) -> Result<PreparedTls, String> {
        let material = native_tls_material(cfg, self_signed_file)?;
        let files = live_tls_files(cfg, material.0.clone())?;
        let (dot, doh, doq, doh3) = tls_configs_from(cfg, &material, TicketKeys::default())?;
        Ok(PreparedTls {
            dot,
            doh,
            doq,
            doh3,
            control: control_tls_config(cfg, &material)?,
            files,
        })
    }

    /// All at once; swapping some would present different certificates per transport.
    pub(crate) fn install(&self, prepared: PreparedTls) {
        let mut live = self.live_files.lock_recover();
        self.dot.store(prepared.dot);
        self.doh.store(prepared.doh);
        self.doq.store(prepared.doq);
        self.doh3.store(prepared.doh3);
        self.control.store(prepared.control);
        *live = prepared.files;
    }

    /// The chain every encrypted transport presents now, leaf first, and a signer holding its key.
    pub(crate) fn served_certificate(&self) -> (Vec<Vec<u8>>, client_setup::Signer) {
        let served = self.dot.load();
        let signer = client_setup::Signer {
            scheme: served.sign_scheme,
            sign: served.sign.clone(),
        };
        (served.cert_chain.clone(), signer)
    }

    pub(crate) fn ticket_keys(&self) -> TicketKeys {
        let key = |slot: &onetdns_core::SnapshotCell<onetdns_tls::ServerConfig>| {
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

/// Read but not yet installed.
pub(crate) struct PreparedTls {
    dot: Arc<onetdns_tls::ServerConfig>,
    doh: Arc<onetdns_tls::ServerConfig>,
    doq: Arc<onetdns_tls::ServerConfig>,
    doh3: Arc<onetdns_tls::ServerConfig>,
    control: Arc<onetdns_tls::ServerConfig>,
    files: LiveTlsFiles,
}

/// One certificate shared by all four transports; only ALPN differs.
#[allow(clippy::type_complexity)]
pub(crate) fn tls_configs_from(
    cfg: &Config,
    material: &(Vec<Vec<u8>>, Vec<u8>),
    tickets: TicketKeys,
) -> Result<
    (
        Arc<onetdns_tls::ServerConfig>,
        Arc<onetdns_tls::ServerConfig>,
        Arc<onetdns_tls::ServerConfig>,
        Arc<onetdns_tls::ServerConfig>,
    ),
    String,
> {
    let TicketKeys {
        dot,
        doh,
        doq,
        doh3,
    } = tickets;
    Ok((
        native_tls_config(cfg, vec![b"dot".to_vec()], material, dot)?,
        native_tls_config(
            cfg,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            material,
            doh,
        )?,
        native_tls_config(cfg, vec![b"doq".to_vec()], material, doq)?,
        native_tls_config(cfg, vec![b"h3".to_vec()], material, doh3)?,
    ))
}

/// Open listen addresses, each with a key naming the config it was opened with. An unchanged key
/// leaves that listener alone, so not one query to it is cut.
///
/// New listeners all open before the old ones close; the other way around would leave a gap with
/// nobody receiving. On Linux, SO_REUSEPORT lets the same address be opened twice.
pub(crate) struct ListenerSet {
    plain: Mutex<Vec<(String, onetdns_runtime::Server)>>,
    dot: Mutex<Vec<(String, EncryptedTcpListener)>>,
    doh: Mutex<Vec<(String, EncryptedTcpListener)>>,
    doq: Mutex<Vec<(String, quic_listener::QuicListener)>>,
    doh3: Mutex<Vec<(String, quic_listener::QuicListener)>>,
    /// Shared by DoQ and DoH3 connections on every address.
    quic_memory: Arc<onetdns_core::memory::Budget>,
    /// Admission shared by Do53 TCP, DoH, DoT, and DNSCrypt TCP connections on every address.
    tcp_connections: Arc<connection_limit::ConnectionLimiter>,
    dnscrypt: Mutex<Vec<dnscrypt::Listener>>,
    /// Open sockets that listeners take before binding their address.
    inherited: Mutex<SocketPool>,
    /// The management server, for the DoH listener on the shared address.
    dashboard: doh::DashboardSlot,
}

impl Default for ListenerSet {
    fn default() -> Self {
        Self {
            plain: Mutex::default(),
            dot: Mutex::default(),
            doh: Mutex::default(),
            doq: Mutex::default(),
            doh3: Mutex::default(),
            quic_memory: quic_memory::budget(),
            tcp_connections: Arc::default(),
            dnscrypt: Mutex::default(),
            inherited: Mutex::default(),
            dashboard: doh::DashboardSlot::default(),
        }
    }
}

/// Listeners that no longer read their sockets. Dropping them waits until the connections they
/// accepted are idle, for at most DRAIN_LIMIT.
pub(crate) struct Closed {
    _plain: Vec<(String, onetdns_runtime::Server)>,
    _dot: Vec<(String, EncryptedTcpListener)>,
    _doh: Vec<(String, EncryptedTcpListener)>,
    _doq: Vec<(String, quic_listener::QuicListener)>,
    _doh3: Vec<(String, quic_listener::QuicListener)>,
    _dnscrypt: Vec<dnscrypt::Listener>,
}

impl ListenerSet {
    pub(crate) fn with_dashboard(dashboard: doh::DashboardSlot) -> Self {
        Self {
            dashboard,
            ..Self::default()
        }
    }

    /// Every listener stops reading its listening sockets and closes its handles to them; returns
    /// once none reads them. All are told before any is waited for, so their waits overlap.
    /// Connections already accepted are served until `close_all`.
    pub(crate) fn stop_reading(&self) {
        for (_, server) in self.plain.lock_recover().iter_mut() {
            server.signal_stop();
        }
        for listeners in [&self.dot, &self.doh] {
            for (_, listener) in listeners.lock_recover().iter() {
                listener.signal_stop();
            }
        }
        for listener in self.dnscrypt.lock_recover().iter() {
            listener.signal_stop();
        }
        self.stop_reading_quic();
        for (_, server) in self.plain.lock_recover().iter_mut() {
            server.stop_reading();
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

    /// After `stop_reading`, whether every connection the listeners accepted has ended. QUIC
    /// listeners end theirs before they stop reading.
    pub(crate) fn drained(&self) -> bool {
        self.plain
            .lock_recover()
            .iter()
            .all(|(_, server)| server.drained())
            && [&self.dot, &self.doh].iter().all(|listeners| {
                listeners
                    .lock_recover()
                    .iter()
                    .all(|(_, listener)| listener.drained())
            })
            && self
                .dnscrypt
                .lock_recover()
                .iter()
                .all(dnscrypt::Listener::drained)
    }

    /// QUIC connection state lives in this process, so a successor reads these sockets only after
    /// this returns. Every QUIC listener drains at the same time.
    pub(crate) fn stop_reading_quic(&self) {
        for listeners in [&self.doq, &self.doh3] {
            for (_, listener) in listeners.lock_recover().iter() {
                listener.signal_stop();
            }
        }
        for listeners in [&self.doq, &self.doh3] {
            for (_, listener) in listeners.lock_recover().iter_mut() {
                listener.stop_reading();
            }
        }
    }

    /// Called when a generation ends. Connections already accepted answer what they receive until
    /// idle, for at most DRAIN_LIMIT.
    pub(crate) fn close_all(&self) {
        drop(self.take_all());
    }

    /// Stops every listener reading and takes them out, so new ones can open while the connections
    /// they accepted drain.
    pub(crate) fn take_all(&self) -> Closed {
        self.stop_reading();
        Closed {
            _plain: std::mem::take(&mut *self.plain.lock_recover()),
            _dot: std::mem::take(&mut *self.dot.lock_recover()),
            _doh: std::mem::take(&mut *self.doh.lock_recover()),
            _doq: std::mem::take(&mut *self.doq.lock_recover()),
            _doh3: std::mem::take(&mut *self.doh3.lock_recover()),
            _dnscrypt: std::mem::take(&mut *self.dnscrypt.lock_recover()),
        }
    }

    /// Listeners opened from now on take their sockets from `pool` where role and address match.
    pub(crate) fn adopt(&self, pool: SocketPool) {
        *self.inherited.lock_recover() = pool;
    }

    /// Closes the adopted sockets no listener took, after the listeners for the config are open.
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

    /// Duplicates of every listening socket. They stay open after the listeners close, so the next
    /// listeners, in this process or another, can take them over.
    pub(crate) fn export(&self) -> std::io::Result<SocketPool> {
        let mut pool = SocketPool::default();
        for (_, server) in self.plain.lock_recover().iter() {
            let sockets = server.sockets()?;
            for socket in sockets.udp {
                let addr = socket.local_addr()?;
                pool.put(SocketRole::Do53, addr, ListeningSocket::Udp(socket));
            }
            for socket in sockets.tcp {
                let addr = socket.local_addr()?;
                pool.put(SocketRole::Do53, addr, ListeningSocket::Tcp(socket));
            }
        }
        for (role, listeners) in [(SocketRole::Dot, &self.dot), (SocketRole::Doh, &self.doh)] {
            for (_, listener) in listeners.lock_recover().iter() {
                pool.put(
                    role,
                    listener.addr(),
                    ListeningSocket::Tcp(listener.socket()?),
                );
            }
        }
        for (role, listeners) in [(SocketRole::Doq, &self.doq), (SocketRole::Doh3, &self.doh3)] {
            for (_, listener) in listeners.lock_recover().iter() {
                pool.put(
                    role,
                    listener.addr(),
                    ListeningSocket::Udp(listener.socket()?),
                );
            }
        }
        for listener in self.dnscrypt.lock_recover().iter() {
            listener.export(&mut pool)?;
        }
        Ok(pool)
    }

    fn take_udp(&self, role: SocketRole, addr: SocketAddr) -> Option<UdpSocket> {
        self.inherited.lock_recover().take_udp(role, addr).pop()
    }

    fn take_tcp(&self, role: SocketRole, addr: SocketAddr) -> Option<TcpListener> {
        self.inherited.lock_recover().take_tcp(role, addr).pop()
    }

    fn take_dnscrypt_key(&self, addr: SocketAddr) -> Option<Zeroizing<[u8; 32]>> {
        self.inherited.lock_recover().take_dnscrypt_key(addr)
    }

    fn take_ticket_keys(&self) -> TicketKeys {
        self.inherited.lock_recover().take_ticket_keys()
    }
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

/// "Address in use" alone does not say who holds it, so the operator cannot fix it. A wildcard
/// address is blocked even when every specific address looks free, which makes the config look
/// wrong. The message adds a command that finds the holder. A public IP behind NAT is not on the
/// machine, so that error says what to listen on instead.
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

/// Removes the first entry whose configured or actual address matches. A new listener on the same
/// address opens before the old one closes, so removing every match would also drop the one just
/// opened.
///
/// Without this, an address removed from the config would stay listed as listening in the
/// dashboard.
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
    server: &onetdns_runtime::Server,
) {
    if let Some(bound) = server.udp_addr() {
        forget_listener(registry, "do53-udp", &bound.to_string());
    }
    if let Some(bound) = server.tcp_addr() {
        forget_listener(registry, "do53-tcp", &bound.to_string());
    }
}

/// Closes, before anything opens, each listener the config no longer lists under its protocol
/// whose port the config opens again on the same transport, under any protocol or for the
/// dashboard: the new listener could not bind while the old one holds the port.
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
    set.plain.lock_recover().retain(|(_, server)| {
        let freed = server
            .tcp_addr()
            .is_some_and(|at| taken(&tcp, &cfg.listen, at))
            || server
                .udp_addr()
                .is_some_and(|at| taken(&udp, &cfg.listen, at));
        if freed {
            forget_plain(registry, server);
        }
        !freed
    });
    for (live, own, kind) in [
        (&set.dot, &cfg.listen_dot, "dot"),
        (&set.doh, &cfg.listen_doh, "doh"),
    ] {
        let freed =
            |(_, listener): &mut (String, EncryptedTcpListener)| taken(&tcp, own, listener.addr());
        for (_, listener) in live.lock_recover().extract_if(.., freed) {
            forget_listener(registry, kind, &listener.addr().to_string());
            listener.retire();
        }
    }
    for (live, own, kind) in [
        (&set.doq, &cfg.listen_doq, "doq"),
        (&set.doh3, &cfg.listen_doh3, "doh3"),
    ] {
        let freed = |(_, listener): &mut (String, quic_listener::QuicListener)| {
            taken(&udp, own, listener.addr())
        };
        for (_, listener) in live.lock_recover().extract_if(.., freed) {
            forget_listener(registry, kind, &listener.addr().to_string());
            listener.retire();
        }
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

/// Startup and every swap go through this. Addresses whose config is unchanged are left alone, so
/// their queries are never cut. New listeners open before old ones close, except one whose port
/// another protocol takes, which closes first.
///
/// Fails when an address cannot be opened; the other old listeners then stay up and keep answering.
#[allow(clippy::too_many_arguments)]
pub(crate) fn reconcile_listeners(
    cfg: &Config,
    set: &ListenerSet,
    handler: &Arc<native::NativeServer>,
    tls: &Arc<Mutex<Option<Arc<TlsSlots>>>>,
    shutdown: &Arc<std::sync::atomic::AtomicBool>,
    registry: &Arc<Mutex<Vec<(&'static str, String, String)>>>,
    config_path: Option<&std::path::Path>,
    lookup: &odoh::TargetLookup,
) -> Result<(), String> {
    let workers = qworker::base_workers(cfg.workers);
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
        // The old listener must release the port before the same address reopens; its drop waits
        // for the workers to join.
        let same_addr = format!("{addr}|");
        plain.retain(|(have, server)| {
            let replaced = have.starts_with(&same_addr);
            if replaced {
                forget_plain(registry, server);
            }
            !replaced
        });
        let server = plain_sockets(cfg, set, *addr, workers)
            .and_then(|sockets| {
                onetdns_runtime::Server::serve(
                    sockets,
                    handler.clone(),
                    onetdns_runtime::ServerConfig {
                        proxy_protocol: cfg.proxy_protocol_ports.contains(&addr.port()),
                        trusted_proxies: cfg.proxy_protocol_trusted.clone(),
                        udp: cfg.do_udp,
                        tcp: cfg.do_tcp,
                        udp_workers: workers,
                        tcp_acceptors: workers,
                        udp_reactor: true,
                        tcp_connections: set.tcp_connections.clone(),
                        ..Default::default()
                    },
                )
            })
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
        fresh_plain.push((key.clone(), *addr, server));
    }
    // Old listeners close, through Drop, only after all new ones are open.
    plain.retain(|(key, server)| {
        let keep = wanted_plain.iter().any(|(want, _)| want == key);
        if !keep {
            forget_plain(registry, server);
        }
        keep
    });
    // Listed once every address opened: a failure closes the ones opened before it.
    let mut entries = registry.lock_recover();
    for (key, addr, server) in fresh_plain {
        if let Some(bound) = server.udp_addr() {
            entries.push(("do53-udp", addr.to_string(), bound.to_string()));
        }
        if let Some(bound) = server.tcp_addr() {
            entries.push(("do53-tcp", addr.to_string(), bound.to_string()));
        }
        plain.push((key, server));
    }
    drop(entries);
    drop(plain);

    reconcile_encrypted(
        cfg,
        set,
        handler,
        tls,
        shutdown,
        registry,
        config_path,
        lookup,
    )
}

/// Adopted sockets first, so a socket handed over keeps the queries queued on it.
fn plain_sockets(
    cfg: &Config,
    set: &ListenerSet,
    addr: SocketAddr,
    workers: usize,
) -> std::io::Result<onetdns_runtime::ServerSockets> {
    let mut sockets = onetdns_runtime::ServerSockets::default();
    if cfg.do_udp {
        sockets.udp = set
            .inherited
            .lock_recover()
            .take_udp(SocketRole::Do53, addr);
        if sockets.udp.is_empty() {
            sockets.udp = onetdns_runtime::bind_udp(addr, workers)?;
        }
    }
    if cfg.do_tcp {
        sockets.tcp = set
            .inherited
            .lock_recover()
            .take_tcp(SocketRole::Do53, addr);
        if sockets.tcp.is_empty() {
            sockets.tcp = onetdns_runtime::bind_tcp(addr, workers)?;
        }
    }
    Ok(sockets)
}

fn tcp_socket(
    set: &ListenerSet,
    role: SocketRole,
    addr: SocketAddr,
) -> std::io::Result<TcpListener> {
    match set.take_tcp(role, addr) {
        Some(socket) => Ok(socket),
        None => onetdns_core::listen::tcp(addr),
    }
}

fn quic_socket(
    set: &ListenerSet,
    role: SocketRole,
    addr: SocketAddr,
) -> std::io::Result<UdpSocket> {
    match set.take_udp(role, addr) {
        Some(socket) => Ok(socket),
        None => onetdns_core::listen::udp(addr),
    }
}

/// Plain DNS is left alone.
#[allow(clippy::too_many_arguments)]
#[expect(clippy::too_many_lines)]
fn reconcile_encrypted(
    cfg: &Config,
    set: &ListenerSet,
    handler: &Arc<native::NativeServer>,
    tls: &Arc<Mutex<Option<Arc<TlsSlots>>>>,
    shutdown: &Arc<std::sync::atomic::AtomicBool>,
    registry: &Arc<Mutex<Vec<(&'static str, String, String)>>>,
    config_path: Option<&std::path::Path>,
    lookup: &odoh::TargetLookup,
) -> Result<(), String> {
    const NEED_TLS: &str = "Encrypted DNS needs queries to be forwarded to upstream servers or resolved recursively, plus an ECDSA P-256 or ML-DSA certificate and private key";
    let self_signed_file = crate::tls_material::self_signed_file(config_path);
    let self_signed_file = self_signed_file.as_deref();
    let quic_workers = qworker::base_workers(0);
    let quic_common = |reset_key: &onetdns_quic::reset::ResetKey| quic_listener::QuicCommon {
        memory: set.quic_memory.clone(),
        reset_key: reset_key.clone(),
        workers: quic_workers,
    };

    // The DoH path, Oblivious DoH, and the QUIC worker count are fixed when the listener opens, so
    // they are part of its key. The same address reopens only after the old listener is taken down.
    macro_rules! sync_one {
        ($field:ident, $addrs:expr, $kind:literal, $open:expr) => {{
            let mut live = set.$field.lock_recover();
            let path_part = match $kind {
                "doh" => doh_listener_variant(cfg),
                "doh3" => format!("{}|{quic_workers}", cfg.doh_path),
                "doq" => quic_workers.to_string(),
                _ => String::new(),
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
                for (_, listener) in live.extract_if(.., |(have, _)| have.starts_with(&same_addr)) {
                    forget_listener(registry, $kind, &listener.addr().to_string());
                    listener.retire();
                }
                let listener = $open(*addr)?;
                onetdns_core::info!(
                    event = "listener.started",
                    transport = $kind,
                    bound = %listener.addr(),
                    "Opened encrypted DNS listener"
                );
                fresh.push((key.clone(), *addr, listener));
            }
            let unwanted = |(key, _): &mut (String, _)| !wanted.iter().any(|(want, _)| want == key);
            for (_, listener) in live.extract_if(.., unwanted) {
                forget_listener(registry, $kind, &listener.addr().to_string());
                listener.retire();
            }
            // Listed once every address opened: a failure closes the ones opened before it.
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
        sync_one!(dot, cfg.listen_dot, "dot", |addr| tcp_socket(
            set,
            SocketRole::Dot,
            addr
        )
        .and_then(|socket| dot::serve_dot(
            socket,
            tls_cfg.clone(),
            handler.clone(),
            set.tcp_connections.clone(),
            shutdown.clone()
        ))
        .map_err(|error| listener_open_error("DoT", addr, &error)));
    }
    if !cfg.listen_doh.is_empty() || !set.doh.lock_recover().is_empty() {
        let tls_cfg = slots()?.doh.clone();
        // Built only when a listener opens, so a reload that leaves DoH alone never reads the key
        // files, and before any listener closes, so a bad key file leaves the old ones up.
        // Listeners opened together share it and the proxy's target connections.
        let variant = doh_listener_variant(cfg);
        let opening = {
            let live = set.doh.lock_recover();
            cfg.listen_doh.iter().any(|addr| {
                let key = encrypted_listener_key("doh", addr, &variant);
                !live.iter().any(|(have, _)| *have == key)
            })
        };
        let oblivious = if opening {
            open_oblivious(cfg, config_path, lookup)?
        } else {
            None
        };
        sync_one!(doh, cfg.listen_doh, "doh", |addr| -> Result<_, String> {
            let oblivious = oblivious.clone();
            tcp_socket(set, SocketRole::Doh, addr)
                .and_then(|socket| {
                    doh::serve_doh(
                        socket,
                        tls_cfg.clone(),
                        handler.clone(),
                        cfg.doh_path.clone(),
                        oblivious,
                        set.tcp_connections.clone(),
                        shutdown.clone(),
                        Some(set.dashboard.at(addr)),
                    )
                })
                .map_err(|error| listener_open_error("DoH", addr, &error))
        });
    }
    if !cfg.listen_doq.is_empty() || !set.doq.lock_recover().is_empty() {
        let quic = slots()?;
        let (tls_cfg, reset) = (quic.doq.clone(), &quic.quic_reset);
        sync_one!(doq, cfg.listen_doq, "doq", |addr| quic_socket(
            set,
            SocketRole::Doq,
            addr
        )
        .and_then(|socket| doq::serve_doq(
            socket,
            tls_cfg.clone(),
            handler.clone(),
            shutdown.clone(),
            quic_common(reset)
        ))
        .map_err(|error| listener_open_error("DoQ", addr, &error)));
    }
    if !cfg.listen_doh3.is_empty() || !set.doh3.lock_recover().is_empty() {
        let quic = slots()?;
        let (tls_cfg, reset) = (quic.doh3.clone(), &quic.quic_reset);
        sync_one!(doh3, cfg.listen_doh3, "doh3", |addr| quic_socket(
            set,
            SocketRole::Doh3,
            addr
        )
        .and_then(|socket| doh3::serve_doh3(
            socket,
            tls_cfg.clone(),
            handler.clone(),
            cfg.doh_path.clone(),
            shutdown.clone(),
            quic_common(reset)
        ))
        .map_err(|error| listener_open_error("DoH3", addr, &error)));
    }
    Ok(())
}

/// Renewals are rare and a few minutes' delay is fine; a shorter period only adds reads while
/// nothing happens.
pub(crate) const TLS_CERT_WATCH_SECS: u64 = 300;

/// A renewal changes only the file contents at the same path, not the config. This lets new
/// connections use the new certificate even though the renewal tool tells this server nothing.
pub(crate) fn spawn_tls_cert_watch(
    runtime_cfg: Arc<onetdns_core::SnapshotCell<Config>>,
    slots: Arc<Mutex<Option<Arc<TlsSlots>>>>,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("tls-cert-watch".into())
        .spawn(move || {
            let mut last_error: Option<String> = None;
            loop {
                if threads::sleep_or_shutdown(TLS_CERT_WATCH_SECS, &shutdown) {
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
                    // A read or two fail while a renewal tool is writing the file; logging the same
                    // failure repeatedly would drown the log.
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

/// A listener closed just before releases its socket only after its loop sees the stop signal;
/// without waiting, reopening the address fails as in use. Returns the error if it never frees.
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
