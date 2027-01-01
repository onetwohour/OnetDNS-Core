use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use onetdns_config::Config;
use onetdns_core::signal::Signal;
use onetdns_core::MutexExt;
use onetdns_tls::{Identity, ServerConfig};
use zeroize::Zeroizing;

use super::{control_tls_config, native_tls_config, TlsMaterial, TlsSource};

/// All slots always come from one certificate; only ALPN differs.
pub(crate) struct TlsSlots {
    pub(crate) dot: Arc<onetdns_core::SnapshotCell<ServerConfig>>,
    pub(crate) doh: Arc<onetdns_core::SnapshotCell<ServerConfig>>,
    pub(crate) doq: Arc<onetdns_core::SnapshotCell<ServerConfig>>,
    pub(crate) doh3: Arc<onetdns_core::SnapshotCell<ServerConfig>>,
    control: Arc<onetdns_core::SnapshotCell<ServerConfig>>,
    /// From the private key, so connections made before a restart can still be reset.
    pub(crate) quic_reset: onetdns_quic::reset::ResetKey,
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
    pub(crate) fn get_or_build(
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

#[cfg(test)]
#[path = "../../tests/unit/tls_material/slots.rs"]
mod tests;
