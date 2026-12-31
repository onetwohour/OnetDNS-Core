//! Clients retry over TCP after a truncated answer, so UDP alone would break them.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use onetdns_config::Config;
use onetdns_core::signal::Signal;
use onetdns_core::MutexExt;
use onetdns_dnscrypt::relay::Relay;
use onetdns_dnscrypt::Provider;
use onetdns_runtime::stream::StreamListener;
use onetdns_runtime::{worker_count, RequestCtx, Transport};

use super::{
    forget_listener, listener_open_error, load_or_create_key_seed, open_when_free, KeyFileError,
    ListenerSet,
};
use crate::generation::handoff::{SocketPool, SocketRole};
use crate::native::NativeServer;
use crate::threads;

mod tcp;
#[cfg(test)]
#[path = "../../tests/unit/transport/dnscrypt/testing.rs"]
mod testing;
mod udp;

use tcp::DnscryptTcp;
use udp::DnscryptUdp;

/// The protocol intends a certificate to last a day.
const CERT_VALID_SECS: u32 = 24 * 60 * 60;

#[derive(Clone)]
pub(crate) struct DnscryptIdentity {
    pub(crate) provider_name: String,
    pub(crate) public_key: [u8; 32],
}

pub(crate) type DnscryptIdentitySlot = Arc<Mutex<Option<DnscryptIdentity>>>;

fn wanted(cfg: &Config, loops: usize) -> Vec<(String, SocketAddr)> {
    // The relay refuses this server's own listeners.
    let relay = cfg.dnscrypt_relay.then(|| {
        format!(
            "relay {:?} {:?} {:?}",
            cfg.dnscrypt_relay_ports,
            cfg.dnscrypt_relay_allow_targets,
            crate::resolver::upstream::dns_listeners(cfg)
        )
    });
    let settings = format!(
        "{}|{loops}|{}",
        cfg.dnscrypt_provider_name,
        relay.unwrap_or_default()
    );
    let addrs = cfg.listen_dnscrypt.iter();
    addrs
        .map(|addr| (format!("dnscrypt|{addr}|{settings}"), *addr))
        .collect()
}

pub(crate) fn reconcile_dnscrypt(
    cfg: &Config,
    set: &ListenerSet,
    handler: &Arc<NativeServer>,
    config_path: &Option<PathBuf>,
    tracker: &Arc<Mutex<Vec<JoinHandle<()>>>>,
    registry: &Arc<Mutex<Vec<(&'static str, String, String)>>>,
    identity: &DnscryptIdentitySlot,
) -> Result<(), String> {
    let loops = worker_count(cfg.workers);
    let wanted = wanted(cfg, loops);
    let mut live = set.dnscrypt.lock_recover();
    let need_new = wanted
        .iter()
        .any(|(key, _)| !live.iter().any(|listener| listener.key == *key));
    let retire_unwanted = |live: &mut Vec<Listener>| {
        live.retain(|listener| {
            let keep = wanted.iter().any(|(want, _)| *want == listener.key);
            if !keep {
                if let Some(addr) = listener.key.split('|').nth(1) {
                    forget_listener(registry, "dnscrypt", addr);
                }
            }
            keep
        });
    };
    if !need_new {
        retire_unwanted(&mut live);
        if live.is_empty() {
            *identity.lock_recover() = None;
        }
        drop(live);
        set.release_streams();
        return Ok(());
    }

    let provider = load_or_create_provider(cfg, config_path, CERT_VALID_SECS)?;
    *identity.lock_recover() = Some(DnscryptIdentity {
        provider_name: cfg.dnscrypt_provider_name.clone(),
        public_key: provider.provider_public_key(),
    });
    let pubkey: String = provider
        .provider_public_key()
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect();
    onetdns_core::info!(event = "dnscrypt.provider_key_loaded",
        provider = %cfg.dnscrypt_provider_name,
        provider_pubkey = %pubkey,
        "Loaded DNSCrypt provider key; clients must trust this public key"
    );

    let relay = relay(cfg);
    let mut fresh = Vec::new();
    let mut opened = Vec::new();
    for (key, addr) in &wanted {
        if live.iter().any(|listener| listener.key == *key) {
            continue;
        }
        // Its config changed, so the old listener closes first to free the address.
        let prefix = format!("dnscrypt|{addr}|");
        let mut index = 0;
        while index < live.len() {
            if live[index].key != *key && live[index].key.starts_with(&prefix) {
                drop(live.swap_remove(index));
                forget_listener(registry, "dnscrypt", &addr.to_string());
            } else {
                index += 1;
            }
        }
        // Clients that fetched the old certificate seal to its resolver key.
        let provider = match set.take_dnscrypt_key(*addr) {
            Some(secret) => provider.with_resolver_secret(&secret, CERT_VALID_SECS),
            None => provider.clone(),
        };
        let server = Server {
            provider,
            handler: handler.clone(),
            relay: relay.clone(),
        };
        let listener = Listener::open(set, server, key, *addr, loops)?;
        // Last, as only a listener stops it.
        let renewal = listener.renew_certificate().map_err(|error| {
            format!("Could not start the DNSCrypt certificate renewal task: {error}")
        })?;
        threads::track_service_thread(tracker, renewal);
        opened.push((addr.to_string(), listener.udp.addr().to_string()));
        fresh.push(listener);
    }
    retire_unwanted(&mut live);
    live.extend(fresh);
    // After every address opened, as a failure drops those opened before it.
    for (addr, bound) in opened {
        onetdns_core::info!(event = "dnscrypt.started", %addr, "Accepting DNSCrypt queries (UDP and TCP)");
        registry.lock_recover().push(("dnscrypt", addr, bound));
    }
    Ok(())
}

struct Server {
    provider: Provider,
    handler: Arc<NativeServer>,
    relay: Option<Arc<Relay>>,
}

impl Server {
    fn allows(&self, client: SocketAddr, transport: Transport) -> bool {
        let ctx = RequestCtx::new(client, transport);
        self.handler.client_allowed(&ctx)
    }
}

pub(super) struct Listener {
    key: String,
    stop: Arc<Signal>,
    udp: StreamListener<UdpSocket>,
    tcp: StreamListener,
    provider: Provider,
}

impl Listener {
    fn open(
        set: &ListenerSet,
        server: Server,
        key: &str,
        addr: SocketAddr,
        loops: usize,
    ) -> Result<Self, String> {
        let provider = server.provider.clone();
        let serve = || {
            let udp = open_when_free(|| set.udp_sockets(SocketRole::Dnscrypt, addr, loops))?;
            let tcp = open_when_free(|| set.tcp_sockets(SocketRole::Dnscrypt, addr, loops))?;
            udp.iter().for_each(onetdns_core::udp::allow_fragmentation);
            // Not with plain UDP, which would wait for every key exchange.
            let streams = set.streams(&server.handler, loops)?;
            let server = Arc::new(server);
            let udp = streams.listen_queries(udp, DnscryptUdp(server.clone()))?;
            io::Result::Ok((udp, streams.listen(tcp, DnscryptTcp(server))?))
        };
        let (udp, tcp) = serve().map_err(|error| listener_open_error("DNSCrypt", addr, &error))?;
        Ok(Self {
            key: key.into(),
            stop: Arc::default(),
            udp,
            tcp,
            provider,
        })
    }

    fn renew_certificate(&self) -> io::Result<JoinHandle<()>> {
        let (stop, provider) = (self.stop.clone(), self.provider.clone());
        std::thread::Builder::new()
            .name("dnscrypt-cert-refresh".into())
            .spawn(move || loop {
                if stop.sleep(Duration::from_secs((CERT_VALID_SECS / 2) as u64)) {
                    break;
                }
                provider.reissue_cert(CERT_VALID_SECS);
                onetdns_core::info!(
                    event = "dnscrypt.cert_rotated",
                    "Renewed the DNSCrypt resolver certificate before it expired"
                );
            })
    }

    pub(super) fn addr(&self) -> SocketAddr {
        self.tcp.addr()
    }

    pub(super) fn signal_stop(&mut self) {
        self.stop.raise();
        self.udp.signal_stop();
        self.tcp.signal_stop();
    }

    pub(super) fn stop_reading(&mut self) {
        self.signal_stop();
        self.udp.stop_reading();
        self.tcp.stop_reading();
    }

    pub(super) fn drained(&self) -> bool {
        self.udp.drained() && self.tcp.drained()
    }

    pub(super) fn drain(&mut self) {
        self.stop_reading();
        self.udp.drain();
        self.tcp.drain();
    }

    pub(super) fn export(&self, pool: &mut SocketPool) -> io::Result<()> {
        let addr = self.udp.addr();
        pool.put_udp(SocketRole::Dnscrypt, addr, self.udp.sockets()?);
        pool.put_dnscrypt_key(addr, self.provider.resolver_secret());
        pool.put_tcp(SocketRole::Dnscrypt, &self.tcp)
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.signal_stop();
        self.udp.drain();
    }
}

fn provider_key_path(config_path: &Option<PathBuf>) -> Option<PathBuf> {
    let p = config_path.as_ref()?;
    let dir = p.parent()?;
    Some(dir.join("dnscrypt-provider.key"))
}

fn load_or_create_provider(
    cfg: &Config,
    config_path: &Option<PathBuf>,
    valid_secs: u32,
) -> Result<Provider, String> {
    let path = provider_key_path(config_path).ok_or_else(|| {
        "There is no configuration file path to store the DNSCrypt provider key, so DNSCrypt is not started; this keeps the public key from changing on restart".to_string()
    })?;
    let seed = load_or_create_key_seed(&path).map_err(|error| match error {
        KeyFileError::Corrupt => format!(
            "DNSCrypt provider key file is corrupted ({}); it is not replaced automatically so that clients that trust the current public key keep working",
            path.display()
        ),
        KeyFileError::Read(error) => format!(
            "Could not read the DNSCrypt provider key file ({}): {error}",
            path.display()
        ),
        KeyFileError::Write(error) => format!(
            "Could not save the DNSCrypt provider key to a file ({}): {error}. DNSCrypt is not started because the public key could not be kept across restarts",
            path.display()
        ),
    })?;
    Ok(Provider::with_signing_seed(
        &seed,
        &cfg.dnscrypt_provider_name,
        valid_secs,
    ))
}

/// Long enough for a header, with QR clear.
fn is_query(message: &[u8]) -> bool {
    message.len() >= 12 && message[2] & 0x80 == 0
}

/// Only a public address, unless an allowed network names it.
fn relay(cfg: &Config) -> Option<Arc<Relay>> {
    if !cfg.dnscrypt_relay {
        return None;
    }
    let ports = cfg.dnscrypt_relay_ports.clone();
    let allowed = cfg.dnscrypt_relay_allow_targets.clone();
    let listeners = crate::resolver::upstream::dns_listeners(cfg);
    let relay = Relay::new(move |target: SocketAddr| {
        ports.contains(&target.port())
            && (allowed.iter().any(|net| net.contains(&target.ip()))
                || onetdns_core::is_globally_routable(target.ip())
                    && !crate::resolver::upstream::points_at_listener(target, &listeners))
    });
    match relay {
        Ok(relay) => Some(Arc::new(relay)),
        Err(error) => {
            onetdns_core::error!(event = "dnscrypt.relay_start_failed", %error, "Could not start the DNSCrypt relay; relayed queries are dropped");
            None
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/transport/dnscrypt.rs"]
mod tests;
