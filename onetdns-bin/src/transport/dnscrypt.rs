//! DNSCrypt listeners, on UDP and TCP at the same address, and the provider key that signs their
//! certificates. Clients retry over TCP after a failure or a truncated response, so UDP alone
//! would break them.

use std::io::{self, Read, Write};
#[cfg(test)]
use std::net::TcpStream;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use onetdns_config::Config;
use onetdns_core::tcp::DeadlineTcp;
use onetdns_core::MutexExt;
use onetdns_dnscrypt::relay::{self, Relay};
use onetdns_dnscrypt::server::{Handler, Local};
use onetdns_dnscrypt::Provider;
use onetdns_proto::{Message, Writer};
use onetdns_runtime::{
    Datagram, Handler as _, Now, RequestCtx, Transport as RtTransport, WireDisposition,
};

use super::connection_limit::{
    spawn_bounded_connection_thread, AdmissionProtocol, AdmittedConnection, ConnectionLimiter,
    EncryptedTcpListener, PrefixedTcp,
};
use super::{
    forget_listener, listener_open_error, load_or_create_key_seed, observe, open_when_free,
    qworker, tcp_socket, KeyFileError, ListenerSet,
};
use crate::generation::handoff::{ListeningSocket, SocketPool, SocketRole};
use crate::native::NativeServer;
use crate::threads;

const IO_TIMEOUT: Duration = Duration::from_secs(30);
const CERT_VALID_SECS: u32 = 24 * 60 * 60;

/// The provider name and public key DNSCrypt clients must trust; `None` while no DNSCrypt listener
/// is open.
#[derive(Clone)]
pub(crate) struct DnscryptIdentity {
    pub(crate) provider_name: String,
    pub(crate) public_key: [u8; 32],
}

pub(crate) type DnscryptIdentitySlot = Arc<Mutex<Option<DnscryptIdentity>>>;

/// Keyed by address, provider name, worker count and relay settings; a listener whose key is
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
    let wanted: Vec<(String, SocketAddr)> = cfg
        .listen_dnscrypt
        .iter()
        .map(|addr| {
            (
                format!(
                    "dnscrypt|{addr}|{}|{workers}|{relay_settings}",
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
        let tcp = open_when_free(|| {
            tcp_socket(set, SocketRole::Dnscrypt, *addr).and_then(|socket| {
                serve_tcp(
                    socket,
                    handler.clone(),
                    provider.clone(),
                    relay.clone(),
                    set.tcp_connections.clone(),
                )
            })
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

/// UDP is served by a thread of its own, TCP by an encrypted TCP listener on the same address.
pub(super) struct Listener {
    key: String,
    /// Ends the UDP thread and the certificate renewal.
    stop: Arc<AtomicBool>,
    udp_thread: Option<JoinHandle<()>>,
    /// Kept so `export` can hand it on; closed when the listener stops reading.
    udp: Option<UdpSocket>,
    tcp: EncryptedTcpListener,
    /// Kept so `export` can hand its resolver key on.
    provider: Provider,
}

impl Listener {
    pub(super) fn addr(&self) -> SocketAddr {
        self.tcp.addr()
    }

    pub(super) fn signal_stop(&self) {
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

    /// Puts both sockets and the resolver key in `pool`; fails once it has stopped reading.
    pub(super) fn export(&self, pool: &mut SocketPool) -> io::Result<()> {
        let udp = match &self.udp {
            Some(udp) => udp.try_clone()?,
            None => return Err(io::Error::other("the listener has stopped reading")),
        };
        let addr = udp.local_addr()?;
        pool.put(SocketRole::Dnscrypt, addr, ListeningSocket::Udp(udp));
        pool.put_dnscrypt_key(addr, self.provider.resolver_secret());
        pool.put(
            SocketRole::Dnscrypt,
            self.tcp.addr(),
            ListeningSocket::Tcp(self.tcp.socket()?),
        );
        Ok(())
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

/// The pipeline as a DNSCrypt listener sees it.
struct Pipeline {
    server: Arc<NativeServer>,
    transport: RtTransport,
}

impl Pipeline {
    fn ctx<'a>(&self, src: SocketAddr, raw: Option<&'a [u8]>) -> RequestCtx<'a> {
        RequestCtx {
            src,
            transport: self.transport,
            raw,
            auth_identity: None,
        }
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
        let ctx = self.ctx(src, Some(query));
        match self
            .server
            .handle_udp_wire_local(query, &ctx, &mut out, Now::read())
        {
            WireDisposition::Respond if !out.buf.is_empty() => Local::Answer(out.buf),
            WireDisposition::Respond | WireDisposition::Drop => Local::Drop,
            WireDisposition::Fallback => Local::Resolve,
        }
    }

    /// Over UDP the wire path goes first, so what it resolves lands in the wire cache and the
    /// reader answers it next time.
    fn resolve(&self, query: &[u8], src: SocketAddr, budget: usize) -> Option<Vec<u8>> {
        if !is_query(query) {
            return None;
        }
        let mut out = Writer::with_limit(budget);
        let ctx = self.ctx(src, Some(query));
        if self.transport == RtTransport::DnsCryptUdp {
            match self
                .server
                .handle_udp_wire(query, &ctx, &mut out, Now::read())
            {
                WireDisposition::Respond => return (!out.buf.is_empty()).then_some(out.buf),
                WireDisposition::Drop => return None,
                WireDisposition::Fallback => out.clear(),
            }
        }
        let request = Message::parse(query).ok()?;
        let sent = self.server.respond(
            &request,
            &ctx,
            &mut Datagram::within(&request, &mut out, budget),
        );
        sent.then(|| out.finish().ok()).flatten()
    }

    fn allowed(&self, src: SocketAddr) -> bool {
        self.server.client_allowed(&self.ctx(src, None))
    }

    fn drops(&self, src: SocketAddr) -> bool {
        self.server.drops_source(src.ip())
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
    let pipeline = Arc::new(Pipeline {
        server: handler,
        transport: RtTransport::DnsCryptUdp,
    });
    onetdns_dnscrypt::server::serve(provider, socket, pipeline, relay, workers, &shutdown, ready)
}

/// Serves DNSCrypt over TCP on `listener`, already bound, one transaction per connection as the
/// spec requires.
///
/// A length prefix over the limit closes the connection unread; allocating what it says would let
/// any peer choose this server's memory use.
fn serve_tcp(
    listener: TcpListener,
    handler: Arc<NativeServer>,
    provider: Provider,
    relay: Option<Arc<Relay>>,
    admission: Arc<ConnectionLimiter>,
) -> io::Result<EncryptedTcpListener> {
    let drops = handler.clone();
    EncryptedTcpListener::spawn(
        listener,
        "dnscrypt",
        AdmissionProtocol::Dnscrypt,
        admission,
        move |source| drops.drops_source(source),
        None,
        move |connection: AdmittedConnection| {
            let peer = connection.peer;
            let provider = provider.clone();
            let handler = handler.clone();
            let relay = relay.clone();
            let spawned = spawn_bounded_connection_thread("dnscrypt-tcp-connection", move || {
                let AdmittedConnection {
                    stream,
                    signals,
                    hold: _hold,
                    ..
                } = connection;
                let result = onetdns_core::isolation::catch_request(|| {
                    serve_conn(
                        signals.watch(DeadlineTcp::new(
                            stream,
                            std::time::Instant::now() + IO_TIMEOUT,
                        )),
                        peer,
                        &provider,
                        &handler,
                        relay.as_deref(),
                    )
                });
                if let Ok(Err(error)) = result {
                    observe::record_error("dnscrypt", "connection", Some(peer), error);
                }
            });
            match spawned {
                Ok(thread) => drop(thread),
                Err(error) => observe::record_error("dnscrypt", "spawn", Some(peer), error),
            }
        },
    )
}

/// A relayed query is sent on over UDP, as relays always do, and waited for here.
fn serve_conn(
    mut stream: DeadlineTcp<PrefixedTcp>,
    peer: SocketAddr,
    provider: &Provider,
    handler: &Arc<NativeServer>,
    relay: Option<&Relay>,
) -> io::Result<()> {
    let mut len_bytes = [0u8; 2];
    stream.read_exact(&mut len_bytes)?;
    let len = usize::from(u16::from_be_bytes(len_bytes));
    if len == 0 || len > onetdns_dnscrypt::server::MAX_TCP_QUERY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNSCrypt TCP query length is out of range",
        ));
    }
    let mut packet = vec![0u8; len];
    stream.read_exact(&mut packet)?;

    let pipeline = Pipeline {
        server: handler.clone(),
        transport: RtTransport::DnsCryptTcp,
    };
    if let Some(relay) = relay.filter(|_| relay::is_anonymized(&packet)) {
        return match relay.accept(&packet).filter(|_| pipeline.allowed(peer)) {
            Some(forward) => match forward.exchange() {
                Some(answer) => write_framed(&mut stream, &answer),
                None => Ok(()),
            },
            None => Ok(()),
        };
    }
    let Some(payload) = onetdns_dnscrypt::server::respond(provider, &packet, peer, &pipeline)
    else {
        return Ok(());
    };
    write_framed(&mut stream, &payload)
}

/// One write, so the length prefix does not leave in a packet of its own.
fn write_framed(stream: &mut impl Write, payload: &[u8]) -> io::Result<()> {
    let Ok(prefix) = u16::try_from(payload.len()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNSCrypt TCP response does not fit in the length prefix",
        ));
    };
    let mut framed = Vec::with_capacity(2 + payload.len());
    framed.extend_from_slice(&prefix.to_be_bytes());
    framed.extend_from_slice(payload);
    stream.write_all(&framed)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_core::test_scratch::ScratchDir;
    use std::sync::atomic::Ordering;

    #[test]
    fn a_tcp_response_goes_out_in_one_write() {
        struct Writes(Vec<Vec<u8>>);
        impl Write for Writes {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.0.push(data.to_vec());
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut writes = Writes(Vec::new());
        write_framed(&mut writes, b"answer").unwrap();
        assert_eq!(
            writes.0,
            [b"\x00\x06answer".to_vec()],
            "길이 접두사가 따로 나가지 않아야 합니다"
        );
    }

    #[test]
    fn the_provider_key_survives_a_restart() {
        let dir = ScratchDir::new();
        let config_path = Some(dir.join(crate::CONFIG_FILE_NAME));
        let cfg = Config::default();

        let first = load_or_create_provider(&cfg, &config_path, 86_400).unwrap();
        let key_path = provider_key_path(&config_path).unwrap();
        let persisted = zeroize::Zeroizing::new(std::fs::read_to_string(&key_path).unwrap());
        assert_eq!(persisted.len(), 64, "개인키 파일은 정확한 32바이트 hex");

        let restored = load_or_create_provider(&cfg, &config_path, 86_400).unwrap();
        assert_eq!(restored.provider_public_key(), first.provider_public_key());
    }

    /// Whether the relay built from `settings` passes a sealed-looking packet on to `target`.
    fn relays_to(settings: &str, target: &str) -> bool {
        let cfg = Config::from_toml_str(&format!("dnscrypt_relay = true\n{settings}")).unwrap();
        let packet = relay::wrap(target.parse().unwrap(), &[0x42; 256]);
        relay(&cfg).unwrap().accept(&packet).is_some()
    }

    #[test]
    /// A relay is an open path to whatever address a stranger names, so by default it reaches
    /// only public servers on port 443 other than this one.
    fn the_relay_reaches_only_public_servers_on_allowed_ports() {
        assert!(
            relay(&Config::default()).is_none(),
            "기본값은 꺼져 있어야 합니다"
        );
        assert!(relays_to("", "8.8.8.8:443"));
        assert!(relays_to("", "[2606:4700::1111]:443"));
        assert!(!relays_to("", "8.8.8.8:53"), "허용하지 않은 포트");
        assert!(relays_to("dnscrypt_relay_ports = [5443]", "8.8.8.8:5443"));
        for internal in [
            "127.0.0.1:443",
            "192.168.1.5:443",
            "[::1]:443",
            "[fd00::1]:443",
        ] {
            assert!(!relays_to("", internal), "{internal}");
        }
        assert!(
            !relays_to("listen_dnscrypt = [\"8.8.4.4:443\"]", "8.8.4.4:443"),
            "자기 자신"
        );
        assert!(
            !relays_to("listen = [\"8.8.4.4:443\"]", "8.8.4.4:443"),
            "자기 Do53"
        );
        let allowed = "dnscrypt_relay_allow_targets = [\"127.0.0.0/8\", \"8.8.4.4\"]";
        assert!(relays_to(allowed, "127.0.0.1:443"));
        assert!(
            !relays_to(allowed, "127.0.0.1:53"),
            "허용 대상도 포트는 지켜야 합니다"
        );
        assert!(relays_to(
            &format!("{allowed}\nlisten_dnscrypt = [\"8.8.4.4:443\"]"),
            "8.8.4.4:443"
        ));
    }

    #[test]
    /// A partial frame must not hold shutdown until the I/O deadline.
    fn stalled_tcp_read_observes_listener_stop() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let signals = crate::transport::connection_limit::ConnectionSignals::default();
        let mut server = signals.watch(DeadlineTcp::new(
            PrefixedTcp::new(server, Vec::new(), None),
            std::time::Instant::now() + IO_TIMEOUT,
        ));
        let worker = std::thread::spawn(move || {
            let mut length = [0u8; 2];
            server.read_exact(&mut length).unwrap_err().kind()
        });

        std::thread::sleep(Duration::from_millis(20));
        let started = std::time::Instant::now();
        signals.stop.store(true, Ordering::Release);
        assert_eq!(worker.join().unwrap(), io::ErrorKind::ConnectionAborted);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "리스너 종료가 DNSCrypt 30초 I/O 데드라인까지 지연됐습니다"
        );
        drop(client);
    }

    fn native_handler(acl: onetdns_security::IpAcl, upstream: SocketAddr) -> Arc<NativeServer> {
        Arc::new(NativeServer::new(
            Arc::new(onetdns_filter::SharedFilter::from_pointee(
                onetdns_filter::build_from_str("", "", onetdns_core::BlockResponse::NxDomain),
            )),
            Arc::new(acl),
            vec![],
            Arc::new(crate::native::NativeBackend::forward(
                onetdns_forward::Forwarder::new(vec![upstream], Duration::from_secs(1)),
            )),
            60,
        ))
    }

    /// A listener with this ACL, and a certificate query to send it.
    fn certificate_listener(
        acl: onetdns_security::IpAcl,
    ) -> (
        crate::transport::connection_limit::EncryptedTcpListener,
        Vec<u8>,
    ) {
        let listener = serve_tcp(
            std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
            native_handler(acl, "127.0.0.1:1".parse().unwrap()),
            Provider::generate("2.dnscrypt-cert.onetdns", 86400),
            None,
            Arc::new(ConnectionLimiter::default()),
        )
        .expect("TCP 리스너");

        let mut question = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in "2.dnscrypt-cert.onetdns".split('.') {
            question.push(label.len() as u8);
            question.extend_from_slice(label.as_bytes());
        }
        question.extend_from_slice(&[0, 0, 16, 0, 1]);
        (listener, question)
    }

    #[test]
    /// Clients need the certificate before they can send an encrypted query, so without this every
    /// TCP client fails.
    fn tcp_listener_answers_a_certificate_lookup_and_closes() {
        let (listener, question) = certificate_listener(onetdns_security::IpAcl::allow_all());
        let mut stream = TcpStream::connect(listener.addr()).expect("연결");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("수신 제한 시간");
        let mut framed = (question.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&question);
        stream.write_all(&framed).expect("질의 전송");

        let mut length = [0u8; 2];
        stream.read_exact(&mut length).expect("응답 길이");
        let mut response = vec![0u8; u16::from_be_bytes(length) as usize];
        stream.read_exact(&mut response).expect("응답 본문");
        assert_eq!(
            &response[..2],
            &question[..2],
            "응답이 질의 ID를 되울립니다"
        );
        assert!(
            response.windows(4).any(|window| window == b"DNSC"),
            "TXT 레코드에 인증서가 실려 있지 않습니다"
        );

        let mut extra = [0u8; 1];
        assert_eq!(
            stream.read(&mut extra).expect("연결 종료 확인"),
            0,
            "거래 하나를 마친 뒤에도 연결이 열려 있습니다"
        );
    }

    #[test]
    /// Even a certificate response shows that a DNSCrypt server is at this address.
    fn tcp_listener_sends_nothing_to_dropped_clients() {
        let (listener, question) = certificate_listener(
            onetdns_security::IpAcl::allow_all().with_drop(vec!["127.0.0.0/8".parse().unwrap()]),
        );
        let mut stream = TcpStream::connect(listener.addr()).expect("연결");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("수신 제한 시간");
        let mut framed = (question.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&question);
        // The server may already have closed; only what was received matters.
        let _ = stream.write_all(&framed);
        let mut received = Vec::new();
        let _ = stream.read_to_end(&mut received);
        assert!(received.is_empty(), "버리는 주소에 인증서를 보냈습니다");
    }

    /// A plain DNS server answering every query with `answers` A records.
    fn many_answers_upstream(answers: u8) -> SocketAddr {
        let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let addr = socket.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buf) {
                let Ok(mut answer) = Message::parse(&buf[..len]) else {
                    continue;
                };
                answer.header.response = true;
                answer.additionals.clear();
                let name = answer.questions[0].name.clone();
                for index in 0..answers {
                    answer.answers.push(onetdns_proto::Record::new(
                        name.clone(),
                        60,
                        onetdns_proto::RData::A(std::net::Ipv4Addr::new(192, 0, 2, index)),
                    ));
                }
                let _ = socket.send_to(&answer.try_encode().unwrap(), from);
            }
        });
        addr
    }

    #[test]
    /// The relay in front is another OnetDNS listener, so this covers both ends. The answer does
    /// not fit the first UDP query, so the client asks the relay again over TCP and the relay still
    /// passes it on over UDP.
    fn a_query_through_a_relay_is_answered_by_the_listener() {
        let stop = Arc::new(AtomicBool::new(false));
        let handler = native_handler(
            onetdns_security::IpAcl::allow_all(),
            many_answers_upstream(40),
        );
        let provider = Provider::generate("2.dnscrypt-cert.onetdns", 86_400);
        let server = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let server_addr = server.local_addr().unwrap();
        let (server_provider, server_handler, server_stop) =
            (provider.clone(), handler.clone(), stop.clone());
        std::thread::spawn(move || {
            serve(
                server_handler,
                server,
                server_provider,
                None,
                2,
                server_stop,
                || {},
            )
        });

        let cfg = Config::from_toml_str(&format!(
            "dnscrypt_relay = true\n\
             dnscrypt_relay_ports = [{}]\n\
             dnscrypt_relay_allow_targets = [\"127.0.0.0/8\"]\n",
            server_addr.port()
        ))
        .unwrap();
        // TCP first, as Windows reserves TCP port ranges that UDP may still be given.
        let mut taken = Vec::new();
        let (relay_tcp, relay_udp) = loop {
            let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
            match onetdns_core::udp::bind(tcp.local_addr().unwrap()) {
                Ok(udp) => break (tcp, udp),
                Err(_) => taken.push(tcp),
            }
        };
        let relay_addr = relay_udp.local_addr().unwrap();
        let relay_provider = Provider::generate("2.dnscrypt-cert.relay", 86_400);
        let _relay_tcp = serve_tcp(
            relay_tcp,
            handler.clone(),
            relay_provider.clone(),
            relay(&cfg),
            Arc::new(ConnectionLimiter::default()),
        )
        .expect("릴레이 TCP 리스너");
        let (relay_handler, relay_stop) = (handler.clone(), stop.clone());
        std::thread::spawn(move || {
            serve(
                relay_handler,
                relay_udp,
                relay_provider,
                relay(&cfg),
                2,
                relay_stop,
                || {},
            )
        });

        let client = onetdns_forward::Forwarder::with_upstreams(
            vec![onetdns_forward::Upstream::dnscrypt(
                server_addr,
                "2.dnscrypt-cert.onetdns",
                provider.provider_public_key(),
                Some(relay_addr),
            )],
            Duration::from_secs(3),
        );
        let query = Message::query(
            0x5151,
            onetdns_proto::Name::from_str("many.test").unwrap(),
            onetdns_proto::RecordType::A,
        );
        let response = client.resolve(&query);
        stop.store(true, Ordering::Release);
        let response = response.expect("릴레이를 거친 응답");
        assert_eq!(response.header.id, 0x5151);
        assert!(!response.header.truncated);
        assert_eq!(response.answers.len(), 40);
    }

    #[test]
    /// The answer does not fit the UDP query, so the client asks again over TCP, and dnstap tells
    /// the two responses apart.
    fn dnstap_tells_dnscrypt_over_tcp_from_udp() {
        let dir = ScratchDir::new();
        let path = dir.join("tap.fstrm");
        let handler = native_handler(
            onetdns_security::IpAcl::allow_all(),
            many_answers_upstream(40),
        );
        let mut features = (*handler.features.load()).clone();
        features.dnstap = Some(Arc::new(
            onetdns_control::DnstapWriter::create(&path, "test").unwrap(),
        ));
        handler.features.store(Arc::new(features));

        // TCP first, as Windows reserves TCP port ranges that UDP may still be given.
        let mut taken = Vec::new();
        let (tcp, udp) = loop {
            let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
            match onetdns_core::udp::bind(tcp.local_addr().unwrap()) {
                Ok(udp) => break (tcp, udp),
                Err(_) => taken.push(tcp),
            }
        };
        let addr = udp.local_addr().unwrap();
        let provider = Provider::generate("2.dnscrypt-cert.onetdns", 86_400);
        let _tcp = serve_tcp(
            tcp,
            handler.clone(),
            provider.clone(),
            None,
            Arc::new(ConnectionLimiter::default()),
        )
        .expect("TCP 리스너");
        let stop = Arc::new(AtomicBool::new(false));
        let (udp_handler, udp_provider, udp_stop) =
            (handler.clone(), provider.clone(), stop.clone());
        std::thread::spawn(move || serve(udp_handler, udp, udp_provider, None, 2, udp_stop, || {}));

        let client = onetdns_forward::Forwarder::with_upstreams(
            vec![onetdns_forward::Upstream::dnscrypt(
                addr,
                "2.dnscrypt-cert.onetdns",
                provider.provider_public_key(),
                None,
            )],
            Duration::from_secs(3),
        );
        let query = Message::query(
            0x7a7a,
            onetdns_proto::Name::from_str("many.test").unwrap(),
            onetdns_proto::RecordType::A,
        );
        let response = client.resolve(&query);
        stop.store(true, Ordering::Release);
        assert_eq!(response.expect("TCP 로 다시 물은 응답").answers.len(), 40);

        // A message opens with its type, the client's address family, then the protocol.
        let holds = |file: &[u8], protocol: u8| {
            file.windows(6)
                .any(|bytes| bytes == [0x08, 6, 0x10, 1, 0x18, protocol])
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let logged = loop {
            let file = std::fs::read(&path).unwrap_or_default();
            if (holds(&file, 5) && holds(&file, 6)) || std::time::Instant::now() > deadline {
                break file;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(
            holds(&logged, 5),
            "UDP 로 잘라 보낸 응답이 DNSCryptUDP 로 남지 않았습니다"
        );
        assert!(
            holds(&logged, 6),
            "TCP 로 다시 보낸 응답이 DNSCryptTCP 로 남지 않았습니다"
        );
    }

    /// Answers every query after `delay`, each on its own thread.
    fn slow_upstream(delay: Duration) -> SocketAddr {
        let socket = Arc::new(onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap());
        let addr = socket.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buf) {
                let Ok(mut answer) = Message::parse(&buf[..len]) else {
                    continue;
                };
                let socket = socket.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(delay);
                    answer.header.response = true;
                    answer.additionals.clear();
                    let _ = socket.send_to(&answer.try_encode().unwrap(), from);
                });
            }
        });
        addr
    }

    #[test]
    /// One reader: queries waiting on the upstream go to spares, so the socket goes on being read.
    fn a_slow_upstream_answer_does_not_hold_up_other_queries() {
        const DELAY: Duration = Duration::from_millis(200);
        const CLIENTS: u16 = 8;
        let stop = Arc::new(AtomicBool::new(false));
        let handler = native_handler(onetdns_security::IpAcl::allow_all(), slow_upstream(DELAY));
        let provider = Provider::generate("2.dnscrypt-cert.onetdns", 86_400);
        let server = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let addr = server.local_addr().unwrap();
        let (server_provider, server_stop) = (provider.clone(), stop.clone());
        std::thread::spawn(move || {
            serve(
                handler,
                server,
                server_provider,
                None,
                1,
                server_stop,
                || {},
            )
        });

        let key = provider.provider_public_key();
        let started = std::time::Instant::now();
        let clients: Vec<_> = (0..CLIENTS)
            .map(|index| {
                std::thread::spawn(move || {
                    let client = onetdns_forward::Forwarder::with_upstreams(
                        vec![onetdns_forward::Upstream::dnscrypt(
                            addr,
                            "2.dnscrypt-cert.onetdns",
                            key,
                            None,
                        )],
                        Duration::from_secs(5),
                    );
                    let query = Message::query(
                        index,
                        onetdns_proto::Name::from_str(&format!("slow{index}.test")).unwrap(),
                        onetdns_proto::RecordType::A,
                    );
                    client
                        .resolve(&query)
                        .err()
                        .map(|error| format!("{error:?} after {:?}", started.elapsed()))
                })
            })
            .collect();
        let failed: Vec<String> = clients
            .into_iter()
            .filter_map(|client| client.join().unwrap())
            .collect();
        let elapsed = started.elapsed();
        stop.store(true, Ordering::Release);
        assert!(
            failed.is_empty(),
            "답을 받지 못한 질의가 있습니다: {failed:?}"
        );
        assert!(
            elapsed < DELAY * 4,
            "업스트림을 기다리는 질의 {CLIENTS}개가 차례로 처리됐습니다: {elapsed:?}"
        );
    }

    /// Answers every query with `.0` A records.
    struct Addresses(u8);

    impl crate::native::Resolver for Addresses {
        fn resolve(&self, request: &Message) -> Option<Message> {
            let mut response = request.clone();
            response.header.response = true;
            response.additionals.clear();
            let name = response.questions.first()?.name.clone();
            for index in 0..self.0 {
                response.answers.push(onetdns_proto::Record::new(
                    name.clone(),
                    60,
                    onetdns_proto::RData::A(std::net::Ipv4Addr::new(192, 0, 2, index)),
                ));
            }
            Some(response)
        }
    }

    /// A UDP pipeline whose answers go through the response cache, which the wire path reads too.
    fn cached_pipeline(addresses: u8) -> Pipeline {
        let layer = crate::cache::CacheLayer::new(
            Arc::new(Addresses(addresses)),
            64,
            1,
            0,
            86_400,
            0,
            86_400,
        );
        let cache = layer.handle();
        let server = NativeServer::new(
            Arc::new(onetdns_filter::SharedFilter::from_pointee(
                onetdns_filter::build_from_str("", "", onetdns_core::BlockResponse::NxDomain),
            )),
            Arc::new(onetdns_security::IpAcl::allow_all()),
            vec![],
            Arc::new(layer),
            60,
        )
        .with_wire_fast_path(Some((
            crate::cache::wire::WireEntryFactory::new(0, 86_400),
            cache,
        )));
        Pipeline {
            server: Arc::new(server),
            transport: RtTransport::DnsCryptUdp,
        }
    }

    fn query_for(name: &str) -> Vec<u8> {
        Message::query(
            0x0101,
            onetdns_proto::Name::from_str(name).unwrap(),
            onetdns_proto::RecordType::A,
        )
        .try_encode()
        .unwrap()
    }

    #[test]
    /// A spare's answer lands in the wire cache, so only the first query for a name is handed off.
    fn the_reader_answers_what_a_spare_resolved_before() {
        let pipeline = cached_pipeline(1);
        let src: SocketAddr = "192.0.2.10:5353".parse().unwrap();
        let query = query_for("cached.test");
        assert!(
            matches!(pipeline.local(&query, src, 400), Local::Resolve),
            "처음 묻는 이름을 리더가 답했습니다"
        );
        let resolved = pipeline.resolve(&query, src, 400).expect("예비 워커의 답");
        let Local::Answer(hit) = pipeline.local(&query, src, 400) else {
            panic!("예비 워커가 푼 답을 리더가 캐시에서 내주지 않았습니다");
        };
        let (hit, resolved) = (
            Message::parse(&hit).unwrap(),
            Message::parse(&resolved).unwrap(),
        );
        assert_eq!(hit.answers.len(), 1);
        assert_eq!(hit.answers[0].rdata, resolved.answers[0].rdata);
    }

    #[test]
    /// Without EDNS a Do53 client takes 512 bytes. DNSCrypt sends a longer answer whole when the
    /// query packet allows it, and keeps it out of the wire cache Do53 clients hit too.
    fn an_answer_too_long_for_do53_is_sent_whole_but_not_cached() {
        let pipeline = cached_pipeline(40);
        let src: SocketAddr = "192.0.2.10:5353".parse().unwrap();
        let query = query_for("many.test");
        let answer = pipeline.resolve(&query, src, 1000).expect("답");
        assert!(answer.len() > 512, "{}B", answer.len());
        let answer = Message::parse(&answer).unwrap();
        assert!(!answer.header.truncated, "예산 안에 드는 답을 잘랐습니다");
        assert_eq!(answer.answers.len(), 40);
        assert!(
            matches!(pipeline.local(&query, src, 1000), Local::Resolve),
            "Do53 클라이언트가 받을 수 없는 답을 wire 캐시에 담았습니다"
        );
    }
}
