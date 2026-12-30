//! DNSCrypt listeners, on UDP and TCP at the same address, and the provider key that signs their
//! certificates. Clients retry over TCP after a failure or a truncated response, so UDP alone
//! would break them.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use onetdns_config::Config;
use onetdns_core::MutexExt;
use onetdns_dnscrypt::relay::Relay;
use onetdns_dnscrypt::server::{Handler, Local};
use onetdns_dnscrypt::Provider;
use onetdns_proto::{Message, Writer};
use onetdns_runtime::stream::StreamListener;
use onetdns_runtime::{Datagram, Handler as _, Now, RequestCtx, Transport, WireDisposition};

use super::{
    forget_listener, listener_open_error, load_or_create_key_seed, open_when_free, qworker,
    KeyFileError, ListenerSet,
};
use crate::generation::handoff::{ListeningSocket, SocketPool, SocketRole};
use crate::native::NativeServer;
use crate::threads;

mod tcp;

use tcp::{DnscryptTcp, Server};

const CERT_VALID_SECS: u32 = 24 * 60 * 60;

/// The provider name and public key DNSCrypt clients must trust; `None` while no DNSCrypt listener
/// is open.
#[derive(Clone)]
pub(crate) struct DnscryptIdentity {
    pub(crate) provider_name: String,
    pub(crate) public_key: [u8; 32],
}

pub(crate) type DnscryptIdentitySlot = Arc<Mutex<Option<DnscryptIdentity>>>;

/// Keyed by address, provider name, thread counts and relay settings; a listener whose key is
/// unchanged is left alone. Fails when the provider key cannot be read or an address cannot be
/// opened.
#[expect(clippy::too_many_lines)]
pub(crate) fn reconcile_dnscrypt(
    cfg: &Config,
    set: &ListenerSet,
    handler: &Arc<NativeServer>,
    config_path: &Option<PathBuf>,
    tracker: &Arc<Mutex<Vec<JoinHandle<()>>>>,
    registry: &Arc<Mutex<Vec<(&'static str, String, String)>>>,
    identity: &DnscryptIdentitySlot,
) -> Result<(), String> {
    // The relay refuses this server's own listeners, so they are part of its settings.
    let relay_settings = if cfg.dnscrypt_relay {
        format!(
            "relay {:?} {:?} {:?}",
            cfg.dnscrypt_relay_ports,
            cfg.dnscrypt_relay_allow_targets,
            crate::resolver::upstream::dns_listeners(cfg)
        )
    } else {
        String::new()
    };
    let workers = qworker::base_workers(0);
    let loops = qworker::base_workers(cfg.workers);
    let wanted: Vec<(String, SocketAddr)> = cfg
        .listen_dnscrypt
        .iter()
        .map(|addr| {
            (
                format!(
                    "dnscrypt|{addr}|{}|{workers}|{loops}|{relay_settings}",
                    cfg.dnscrypt_provider_name
                ),
                *addr,
            )
        })
        .collect();
    let mut live = set.dnscrypt.lock_recover();
    let need_new = wanted
        .iter()
        .any(|(key, _)| !live.iter().any(|listener| listener.key == *key));
    // Closes the listeners the config no longer names, with their entries.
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
        // The address is unchanged but its config changed, so the old listener closes first;
        // reopening while it holds the address would fail as in use.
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
        // Clients that fetched the handed-over listener's certificate seal to its resolver key.
        let provider = match set.take_dnscrypt_key(*addr) {
            Some(secret) => provider.with_resolver_secret(&secret, CERT_VALID_SECS),
            None => provider.clone(),
        };
        let socket = open_when_free(|| match set.take_udp(SocketRole::Dnscrypt, *addr) {
            Some(socket) => Ok(socket),
            None => onetdns_core::listen::udp(*addr),
        })
        .map_err(|error| listener_open_error("DNSCrypt", *addr, &error))?;
        onetdns_core::udp::allow_fragmentation(&socket);
        let kept = socket
            .try_clone()
            .map_err(|error| listener_open_error("DNSCrypt", *addr, &error))?;
        let bound = socket
            .local_addr()
            .map(|value| value.to_string())
            .unwrap_or_else(|_| addr.to_string());
        let stop = Arc::new(AtomicBool::new(false));
        // The spec sends certificate lookups and truncated-response retries over TCP, and UDP alone
        // would break them, so the same address listens on both.
        let server = Server {
            provider: provider.clone(),
            handler: handler.clone(),
            relay: relay.clone(),
        };
        let tcp = open_when_free(|| set.tcp_sockets(SocketRole::Dnscrypt, *addr, loops))
            .and_then(|sockets| {
                let service = DnscryptTcp(Arc::new(server));
                set.streams(handler, loops)?.listen(sockets, service)
            })
            .map_err(|error| listener_open_error("DNSCrypt TCP", *addr, &error))?;
        let handler = handler.clone();
        let udp_provider = provider.clone();
        let udp_relay = relay.clone();
        let listener_stop = stop.clone();
        let (started, starting) = std::sync::mpsc::channel::<Result<(), String>>();
        let thread = std::thread::Builder::new()
            .name(format!("dnscrypt-{bound}"))
            .spawn(move || {
                let ready = started.clone();
                let served = serve(
                    handler,
                    socket,
                    udp_provider,
                    udp_relay,
                    workers,
                    listener_stop,
                    move || drop(ready.send(Ok(()))),
                );
                // An error comes only before any reader started, so the opener reports it.
                if let Err(error) = served {
                    let _ = started.send(Err(error.to_string()));
                }
            })
            .map_err(|error| {
                format!("Could not start the DNSCrypt listener thread: {bound}: {error}")
            })?;
        let outcome = starting
            .recv()
            .unwrap_or_else(|_| Err("its thread stopped".into()));
        outcome
            .map_err(|error| format!("Could not start the DNSCrypt workers on {bound}: {error}"))?;
        let renewal_provider = provider.clone();
        let listener = Listener {
            key: key.clone(),
            stop: stop.clone(),
            udp_thread: Some(thread),
            udp: Some(kept),
            tcp,
            provider,
        };
        // Started last: only a listener stops it, so a listener that failed to open would leave it
        // asleep for the generation's end to wait on.
        let renewal = std::thread::Builder::new()
            .name("dnscrypt-cert-refresh".into())
            .spawn(move || loop {
                if threads::sleep_or_shutdown((CERT_VALID_SECS / 2) as u64, &stop) {
                    break;
                }
                renewal_provider.reissue_cert(CERT_VALID_SECS);
                onetdns_core::info!(
                    event = "dnscrypt.cert_rotated",
                    "Renewed the DNSCrypt resolver certificate before it expired"
                );
            })
            .map_err(|error| {
                format!("Could not start the DNSCrypt certificate renewal task: {error}")
            })?;
        threads::track_service_thread(tracker, renewal);
        fresh.push(listener);
        opened.push((addr.to_string(), bound));
    }
    retire_unwanted(&mut live);
    live.extend(fresh);
    // Listed once every address opened: a failure drops the listeners opened before it.
    for (addr, bound) in opened {
        onetdns_core::info!(event = "dnscrypt.started", %addr, "Accepting DNSCrypt queries (UDP and TCP)");
        registry.lock_recover().push(("dnscrypt", addr, bound));
    }
    Ok(())
}

/// UDP is served by a thread of its own, TCP by the stream loops.
pub(super) struct Listener {
    key: String,
    /// Ends the UDP thread and the certificate renewal.
    stop: Arc<AtomicBool>,
    udp_thread: Option<JoinHandle<()>>,
    /// Kept so `export` can hand it on; closed when the listener stops reading.
    udp: Option<UdpSocket>,
    tcp: StreamListener,
    /// Kept so `export` can hand its resolver key on.
    provider: Provider,
}

impl Listener {
    pub(super) fn addr(&self) -> SocketAddr {
        self.tcp.addr()
    }

    pub(super) fn signal_stop(&mut self) {
        threads::raise(&self.stop);
        self.tcp.signal_stop();
    }

    pub(super) fn stop_reading(&mut self) {
        self.signal_stop();
        if let Some(thread) = self.udp_thread.take() {
            let _ = thread.join();
        }
        self.udp = None;
        self.tcp.stop_reading();
    }

    pub(super) fn drained(&self) -> bool {
        self.tcp.drained()
    }

    pub(super) fn drain(&mut self) {
        self.stop_reading();
        self.tcp.drain();
    }

    /// Puts both sockets and the resolver key in `pool`; fails once it has stopped reading.
    pub(super) fn export(&self, pool: &mut SocketPool) -> io::Result<()> {
        let udp = match &self.udp {
            Some(udp) => udp.try_clone()?,
            None => return Err(io::Error::other("the listener has stopped reading")),
        };
        let addr = udp.local_addr()?;
        pool.put(SocketRole::Dnscrypt, addr, ListeningSocket::Udp(udp));
        pool.put_dnscrypt_key(addr, self.provider.resolver_secret());
        pool.put_tcp(SocketRole::Dnscrypt, &self.tcp)
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stop_reading();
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

/// The pipeline as a UDP listener sees it.
struct Pipeline(Arc<NativeServer>);

fn udp_ctx(src: SocketAddr, raw: Option<&[u8]>) -> RequestCtx<'_> {
    RequestCtx {
        raw,
        ..RequestCtx::new(src, Transport::DnsCryptUdp)
    }
}

/// Long enough for a header, with QR clear.
fn is_query(message: &[u8]) -> bool {
    message.len() >= 12 && message[2] & 0x80 == 0
}

impl Handler for Pipeline {
    fn local(&self, query: &[u8], src: SocketAddr, budget: usize) -> Local {
        if !is_query(query) {
            return Local::Drop;
        }
        let mut out = Writer::with_limit(budget);
        let ctx = udp_ctx(src, Some(query));
        match self.0.handle_wire_local(query, &ctx, &mut out, Now::read()) {
            WireDisposition::Respond if !out.buf.is_empty() => Local::Answer(out.buf),
            WireDisposition::Respond | WireDisposition::Drop => Local::Drop,
            WireDisposition::Fallback => Local::Resolve,
        }
    }

    /// The wire path goes first, so what it resolves lands in the wire cache and the reader answers
    /// it next time.
    fn resolve(&self, query: &[u8], src: SocketAddr, budget: usize) -> Option<Vec<u8>> {
        if !is_query(query) {
            return None;
        }
        let mut out = Writer::with_limit(budget);
        let ctx = udp_ctx(src, Some(query));
        let now = Now::read();
        match self.0.handle_wire(query, &ctx, &mut out, now) {
            WireDisposition::Respond => return (!out.buf.is_empty()).then_some(out.buf),
            WireDisposition::Drop => return None,
            WireDisposition::Fallback => out.clear(),
        }
        let request = Message::parse(query).ok()?;
        let sent = self.0.respond(
            &request,
            &ctx,
            now.instant,
            &mut Datagram::within(&request, &mut out, budget),
        );
        sent.then(|| out.finish().ok()).flatten()
    }

    fn allowed(&self, src: SocketAddr) -> bool {
        self.0.client_allowed(&udp_ctx(src, None))
    }

    fn drops(&self, src: SocketAddr) -> bool {
        self.0.drops_source(src.ip())
    }
}

/// None when relaying is off. A relayed query goes only to an allowed port, and only to a public
/// address that is not one of this server's listeners unless an allowed network names it.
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

/// Serves DNSCrypt over UDP through the shared pipeline. A response larger than the query packet
/// allows is truncated with TC set, as Do53 does, and the client retries over TCP or with more
/// padding.
fn serve(
    handler: Arc<NativeServer>,
    socket: UdpSocket,
    provider: Provider,
    relay: Option<Arc<Relay>>,
    workers: usize,
    shutdown: Arc<AtomicBool>,
    ready: impl FnOnce(),
) -> io::Result<()> {
    let pipeline = Arc::new(Pipeline(handler));
    onetdns_dnscrypt::server::serve(provider, socket, pipeline, relay, workers, &shutdown, ready)
}

#[cfg(test)]
#[path = "../../tests/unit/transport/dnscrypt.rs"]
mod tests;
