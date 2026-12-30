//! Thread-per-core Do53 server runtime without an async executor. Each worker owns its socket and
//! makes blocking system calls, so there is no work stealing or task scheduling; DNS queries are
//! short and uniform, and this fills the cores without executor overhead.
//!
//! On Linux each worker group opens its own socket with SO_REUSEPORT and the kernel spreads queries
//! across them; other platforms share one socket.

pub mod proxy;
mod sys;
mod tcp;
mod udp;

pub use udp::encode_limited;
pub use udp::encode_within;
pub use udp::fallbacks_dropped;
pub use udp::max_udp;
pub use udp::process_datagram;
pub use udp::recv_batch_counters;
pub use udp::Datagram;
pub use udp::MAX_UDP_REQUEST;
pub use udp::NON_EDNS_UDP_MAX;
pub use udp::SERVER_UDP_MAX;

pub use sys::{bind_tcp, bind_udp};
pub use tcp::TcpDrop;

use std::io;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use onetdns_core::admission::ConnectionLimiter;
#[cfg(unix)]
use onetdns_core::poll::{Poller, Ready};
use onetdns_core::IpNet;

pub use onetdns_proto::Message;

/// Minimal SERVFAIL for when `unencodable` cannot be encoded, used only at the transport boundary.
/// Staying silent would leave the client waiting for its timeout. It has no question section, so
/// encoding always succeeds, and it keeps the handler's RA, which says what the server offers.
/// Called per query, so only powers of two are logged.
fn encoding_failure_response(request: &Message, unencodable: &Message) -> Message {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let count = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        let qname = request
            .questions
            .first()
            .map(|question| question.name.to_ascii_lower())
            .unwrap_or_default();
        onetdns_core::error!(
            event = "dns.response_encode_failed",
            qname = %qname,
            count,
            "Could not encode the response; answered SERVFAIL"
        );
    }
    let mut response = Message::default();
    response.header.id = request.header.id;
    response.header.response = true;
    response.header.opcode = request.header.opcode;
    response.header.recursion_desired = request.header.recursion_desired;
    response.header.recursion_available = unencodable.header.recursion_available;
    response.header.checking_disabled = request.header.checking_disabled;
    response.header.rcode = onetdns_proto::ResponseCode::ServFail.0;
    response
}

/// Not the same type as `onetdns_core::client::Transport`, despite the name; neither re-exports the
/// other and callers convert at the boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Do53Udp,
    Do53Tcp,
    DoT,
    DoH,
    DoH3,
    DoQ,
    DnsCryptUdp,
    DnsCryptTcp,
}

impl Transport {
    pub fn is_plain_do53(self) -> bool {
        matches!(self, Transport::Do53Udp | Transport::Do53Tcp)
    }

    pub fn is_encrypted(self) -> bool {
        !self.is_plain_do53()
    }

    /// Only stream transports: a transfer does not fit one UDP response, and DoH and DoQ framing
    /// assumes one response per query.
    pub fn supports_xfr(self) -> bool {
        matches!(self, Transport::Do53Tcp | Transport::DoT)
    }
}

/// Transport details a handler learned from its protocol, passed to the shared pipeline.
#[derive(Debug, Clone)]
pub struct RequestCtx<'a> {
    /// Replaced by the original client address after the PROXY protocol.
    pub src: SocketAddr,
    pub transport: Transport,

    /// The wire bytes before parsing, for paths that need them.
    pub raw: Option<&'a [u8]>,

    /// The identity the transport verified: the `mtls:` one a client certificate proved, else the
    /// `token:` one of a DoH path token a client entry lists. None for a client the transport did
    /// not authenticate.
    pub auth_identity: Option<&'a str>,
}

impl RequestCtx<'_> {
    pub fn new(src: SocketAddr, transport: Transport) -> Self {
        RequestCtx {
            src,
            transport,
            raw: None,
            auth_identity: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireDisposition {
    /// Parse and take the normal path.
    Fallback,

    /// The output buffer holds a complete response.
    Respond,

    /// Send nothing: rate limiting or policy chose silence.
    Drop,
}

/// Both clocks, read once for the requests handled together: `instant` times the work from when
/// they were read, and `uptime` ages cached answers, since only it counts the time the system
/// slept.
#[derive(Debug, Clone, Copy)]
pub struct Now {
    pub instant: Instant,
    pub uptime: onetdns_core::Uptime,
}

impl Now {
    pub fn read() -> Self {
        Now {
            instant: Instant::now(),
            uptime: onetdns_core::Uptime::now(),
        }
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaneDisposition {
    /// The output buffer holds a complete response.
    Respond,

    /// The response comes from a later `Lane::advance`.
    Submitted,

    /// The query must go upstream, and the lane has no room for it.
    Full,

    /// Only the synchronous path can resolve it.
    Fallback,
}

/// The queries one UDP worker keeps in flight. Its sockets are in the poller `Handler::lane` got,
/// under tags of its own choosing. The default methods make a lane that leaves every query to the
/// synchronous path.
///
/// In each round the worker submits what it read, then calls `advance`, then waits.
#[cfg(unix)]
pub trait Lane {
    /// Answers in `out` what waits on no upstream, and starts resolving the rest. The worker read
    /// the query at `received`, before `now` if it waited for room.
    fn submit(
        &mut self,
        _packet: &[u8],
        _ctx: &RequestCtx<'_>,
        _received: Instant,
        _now: Now,
        _out: &mut onetdns_proto::Writer,
    ) -> LaneDisposition {
        LaneDisposition::Fallback
    }

    /// Whether `submit` would find room for a query that must go upstream.
    fn has_room(&mut self) -> bool {
        true
    }

    /// Whether a client still waits for its answer here or a resolution runs. The drain at shutdown
    /// lasts until neither does, whatever connections the lane keeps.
    fn busy(&self) -> bool {
        false
    }

    /// When the lane has something to do though its sockets stay quiet, such as a retry.
    fn next_wake(&self) -> Option<Instant> {
        None
    }

    /// Moves on the exchanges whose sockets are `ready` and those whose time has come, and leaves
    /// what ended with `sink`.
    fn advance(&mut self, _ready: &[Ready], _now: Instant, _sink: &mut dyn LaneSink) {}
}

#[cfg(unix)]
pub trait LaneSink {
    fn answer(&mut self, client: SocketAddr, wire: &[u8]);

    /// Hands a query the lane could not finish to the synchronous path. `received` is when it came.
    fn hold(&mut self, client: SocketAddr, packet: Box<[u8]>, received: Instant);
}

#[cfg(unix)]
impl Lane for () {}

/// How a transport puts responses on the wire.
pub trait Transmit {
    /// Encodes `response` and sends it. Returns the DNS message that went out, without the
    /// transport's framing or encryption, or None when nothing did.
    fn send(&mut self, response: &Message) -> Option<&[u8]>;
}

/// Every default method means "this optimisation is not used", so an implementation only needs
/// `handle`; the fast paths and the lane are optional overrides.
pub trait Handler: Send + Sync + 'static {
    /// `None` sends no response.
    fn handle(&self, request: &Message, ctx: &RequestCtx<'_>) -> Option<Message>;

    /// Sends the response through `out`, which tells the handler what went out. `received` is when
    /// the request was read. True when a response went out.
    fn respond(
        &self,
        request: &Message,
        ctx: &RequestCtx<'_>,
        _received: Instant,
        out: &mut dyn Transmit,
    ) -> bool {
        self.handle(request, ctx)
            .is_some_and(|response| out.send(&response).is_some())
    }

    /// Tries to answer a UDP packet without parsing it: a cache hit goes out without parsing,
    /// response assembly or name compression, patching only the transaction ID, query name case and
    /// TTLs of the stored wire.
    fn handle_udp_wire(
        &self,
        _packet: &[u8],
        _ctx: &RequestCtx<'_>,
        _out: &mut onetdns_proto::Writer,
        _now: Now,
    ) -> WireDisposition {
        WireDisposition::Fallback
    }

    /// `handle_udp_wire` without resolving: answers only what waits on no upstream, so a reader
    /// leaves the rest to a spare.
    fn handle_udp_wire_local(
        &self,
        _packet: &[u8],
        _ctx: &RequestCtx<'_>,
        _out: &mut onetdns_proto::Writer,
        _now: Now,
    ) -> WireDisposition {
        WireDisposition::Fallback
    }

    fn handle_tcp_wire(
        &self,
        _packet: &[u8],
        _ctx: &RequestCtx<'_>,
        _out: &mut onetdns_proto::Writer,
        _now: Now,
    ) -> WireDisposition {
        WireDisposition::Fallback
    }

    /// Used by zone transfers.
    fn handle_multi(&self, request: &Message, ctx: &RequestCtx<'_>) -> Option<Vec<Message>> {
        self.handle(request, ctx).map(|m| vec![m])
    }

    /// Dropping the packet leaves the client waiting until its deadline and retrying; RFC 8906 asks
    /// for a response code even to queries we do not understand. This runs before parsing, so the
    /// normal path's access control and rate limiting have not run; implementations must check
    /// both. `packet` has at least the 12-byte header and QR 0.
    fn handle_unparsable(&self, _packet: &[u8], _ctx: &RequestCtx<'_>) -> Option<Message> {
        None
    }

    /// A UDP worker calls this before it handles a round of datagrams and `end_round` once their
    /// responses are sent, so work the responses do not need, such as queuing query log entries,
    /// does not delay them.
    fn begin_round(&self) {}

    fn end_round(&self) {}

    /// Whether the UDP workers of a reactor server drive lanes now. They ask on every round and
    /// change over when the answer does, so keep it cheap.
    #[cfg(unix)]
    fn reactor_active(&self) -> bool {
        false
    }

    /// The lane of the calling worker, which leaves it once `reactor_active` is false and the lane
    /// is not busy. Until then the lane must take no more queries, or it would never finish.
    #[cfg(unix)]
    fn lane<'a>(&'a self, _poller: &'a Poller) -> Box<dyn Lane + 'a> {
        Box::new(())
    }

    /// Streams responses one at a time through `out` for stream transports, stopping at the first
    /// that does not go out; true when every response went out.
    fn handle_stream(
        &self,
        request: &Message,
        ctx: &RequestCtx<'_>,
        out: &mut dyn Transmit,
    ) -> bool {
        let Some(responses) = self.handle_multi(request, ctx) else {
            return false;
        };
        !responses.is_empty()
            && responses
                .iter()
                .all(|response| out.send(response).is_some())
    }

    /// Sends wire that is already encoded, such as a zone transfer, without re-encoding. `None`
    /// when this path is not used; the caller then takes the normal stream path.
    fn handle_preencoded_stream(
        &self,
        _request: &Message,
        _ctx: &RequestCtx<'_>,
        _out: &mut onetdns_proto::Writer,
        _emit: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Option<bool> {
        None
    }

    /// How long a stream connection stays open waiting for its next query. A handler that
    /// advertises an EDNS TCP Keepalive timeout returns it here, since RFC 7828 has the server
    /// advertise the timeout the connection keeps. None keeps the transport's own.
    fn stream_idle_timeout(&self) -> Option<Duration> {
        None
    }
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub udp: bool,

    pub tcp: bool,

    /// Zero derives the count from the cores.
    pub udp_workers: usize,

    /// Zero derives the count from the cores.
    pub tcp_acceptors: usize,

    /// Keeps cache locality but stops the scheduler from moving workers.
    pub pin_cores: bool,

    /// How often workers check for shutdown and reload: responsiveness against idle wake-ups.
    /// Windows UDP workers do not wake on it; see `onetdns_core::udp::shared_read_timeout`.
    pub poll_interval: Duration,

    /// Only meaningful on Unix.
    pub udp_reactor: bool,

    pub proxy_protocol: bool,

    /// With PROXY on and this empty, anyone can forge the source address and the ACL means nothing.
    pub trusted_proxies: Vec<IpNet>,

    /// Shared with every other TCP listener of the process.
    pub tcp_connections: Arc<ConnectionLimiter>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            udp: true,
            tcp: true,
            udp_workers: 0,
            tcp_acceptors: 0,
            pin_cores: true,
            poll_interval: Duration::from_millis(500),
            udp_reactor: false,
            proxy_protocol: false,
            trusted_proxies: Vec::new(),
            tcp_connections: Arc::default(),
        }
    }
}

/// The distinct listening sockets of one address, without the per-worker duplicates: what
/// `bind_udp` and `bind_tcp` open, and what is handed to the process that replaces this one.
#[derive(Debug, Default)]
pub struct ServerSockets {
    pub udp: Vec<UdpSocket>,
    pub tcp: Vec<TcpListener>,
}

impl ServerSockets {
    /// Fails when a socket cannot be duplicated, which happens only when the process is out of
    /// descriptors.
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            udp: self
                .udp
                .iter()
                .map(UdpSocket::try_clone)
                .collect::<io::Result<_>>()?,
            tcp: self
                .tcp
                .iter()
                .map(TcpListener::try_clone)
                .collect::<io::Result<_>>()?,
        })
    }
}

/// Stops and joins its workers when dropped.
pub struct Server {
    stop: tcp::ConnectionStop,
    workers: Workers,
    udp_addr: Option<SocketAddr>,
    tcp_addr: Option<SocketAddr>,
    /// Kept so `sockets` can hand them on; dropped after the workers have stopped.
    sockets: ServerSockets,
}

impl Server {
    /// Binds every socket before starting any thread: in the other order, a failure after partial
    /// success would leave started workers holding ports as ghost listeners. Sockets opened before
    /// a bind failure are closed.
    pub fn bind<H: Handler>(
        addr: SocketAddr,
        handler: Arc<H>,
        cfg: ServerConfig,
    ) -> io::Result<Server> {
        let sockets = ServerSockets {
            udp: if cfg.udp {
                sys::bind_udp(addr, sys::worker_count(cfg.udp_workers))?
            } else {
                Vec::new()
            },
            tcp: if cfg.tcp {
                sys::bind_tcp(addr, sys::worker_count(cfg.tcp_acceptors))?
            } else {
                Vec::new()
            },
        };
        Self::serve(sockets, handler, cfg)
    }

    /// Serves sockets that are already open, such as ones handed over by the process this one
    /// replaces. Each protocol is served when it has a socket, whatever `cfg.udp` and `cfg.tcp`
    /// say. On Linux, one reuseport group of TCP sockets gets one acceptor per socket, and every
    /// UDP socket gets a worker even beyond `cfg.udp_workers`: the group keeps routing datagrams to
    /// a socket nobody reads.
    pub fn serve<H: Handler>(
        sockets: ServerSockets,
        handler: Arc<H>,
        mut cfg: ServerConfig,
    ) -> io::Result<Server> {
        let udp_workers = sys::worker_count(cfg.udp_workers).max(sockets.udp.len());
        let tcp_acceptors = sys::worker_count(cfg.tcp_acceptors);
        cfg.poll_interval = sys::poll_interval(cfg.poll_interval);
        let stop = tcp::ConnectionStop::default();

        let udp_socks = if sockets.udp.is_empty() {
            None
        } else {
            Some(sys::fan_out_udp(&sockets.udp, udp_workers)?)
        };
        let tcp_listeners = if sockets.tcp.is_empty() {
            None
        } else {
            Some(sys::acceptor_sockets(&sockets.tcp, tcp_acceptors)?)
        };

        let mut workers = Workers::default();
        let mut udp_addr = None;
        let mut tcp_addr = None;
        if let Err(e) = Self::start_workers(
            &mut workers,
            &mut udp_addr,
            &mut tcp_addr,
            udp_socks,
            sockets.udp.len(),
            tcp_listeners,
            &handler,
            &cfg,
            &stop,
        ) {
            workers.stop(&stop, udp_addr);
            return Err(e);
        }

        Ok(Server {
            stop,
            workers,
            udp_addr,
            tcp_addr,
            sockets,
        })
    }

    /// If spawning fails midway, the caller signals shutdown and joins the threads started so far;
    /// no thread may survive a failure. Overlapped processing gets a larger stack, since every
    /// request in flight adds frames.
    ///
    /// TCP connection threads and the queue size follow the requested acceptor count, not the
    /// number of listening sockets, so platforms with a single listening socket such as Windows
    /// keep the same connection capacity.
    ///
    /// See `udp::roles` for what each UDP worker does.
    #[allow(clippy::too_many_arguments)]
    fn start_workers<H: Handler>(
        workers: &mut Workers,
        udp_addr: &mut Option<SocketAddr>,
        tcp_addr: &mut Option<SocketAddr>,
        udp_socks: Option<Vec<std::net::UdpSocket>>,
        udp_sockets: usize,
        tcp_listeners: Option<Vec<std::net::TcpListener>>,
        handler: &Arc<H>,
        cfg: &ServerConfig,
        stop: &tcp::ConnectionStop,
    ) -> io::Result<()> {
        if let Some(socks) = udp_socks {
            *udp_addr = Some(socks[0].local_addr()?);
            let batch_size = udp::worker_batch_size(socks.len());
            for sock in &socks {
                sock.set_read_timeout(onetdns_core::udp::shared_read_timeout(cfg.poll_interval))?;
            }
            let (roles, queues) = udp::roles(
                socks,
                udp_sockets,
                cfg.udp_reactor,
                cfg.poll_interval,
                handler,
                &workers.udp_drain,
            )?;
            workers.queues = queues;
            for (i, role) in roles.into_iter().enumerate() {
                let h = handler.clone();
                let sd = stop.shutdown.clone();
                let queue = workers.queues[i % workers.queues.len()].clone();
                let pin = cfg.pin_cores;
                let spare = role.is_spare();
                let builder = std::thread::Builder::new().name(format!("onetdns-udp-{i}"));
                let thread = builder.spawn(move || {
                    if pin {
                        sys::pin_to_core(i);
                    }
                    udp::worker(h, sd, batch_size, role, queue);
                })?;
                if spare {
                    workers.spares.push(thread);
                } else {
                    workers.udp.push(thread);
                }
            }
        }

        if let Some(listeners) = tcp_listeners {
            *tcp_addr = Some(listeners[0].local_addr()?);
            let config = Arc::new(tcp::ConnectionConfig {
                poll: cfg.poll_interval,
                proxy_protocol: cfg.proxy_protocol,
                trusted_proxies: cfg.trusted_proxies.clone(),
            });
            for (i, listener) in listeners.into_iter().enumerate() {
                let bell = onetdns_core::poll::Bell::new()?;
                workers.bells.push(bell.addr());
                let stop = stop.clone();
                let pin = cfg.pin_cores;
                let limiter = cfg.tcp_connections.clone();
                let handler = handler.clone();
                let config = config.clone();
                workers.acceptors.push(
                    std::thread::Builder::new()
                        .name(format!("onetdns-tcp-{i}"))
                        .spawn(move || {
                            if pin {
                                sys::pin_to_core(i);
                            }
                            tcp::accept_worker(listener, bell, stop, limiter, handler, config);
                        })?,
                );
            }
        }
        Ok(())
    }

    /// For finding the port when bound to port 0.
    pub fn udp_addr(&self) -> Option<SocketAddr> {
        self.udp_addr
    }

    pub fn tcp_addr(&self) -> Option<SocketAddr> {
        self.tcp_addr
    }

    /// Duplicates of the listening sockets. They stay open after this server stops, so another
    /// server, in this process or the next, can keep answering on them.
    pub fn sockets(&self) -> io::Result<ServerSockets> {
        self.sockets.try_clone()
    }

    /// Tells the workers that read the listening sockets to stop, without waiting for them. Servers
    /// stopped together are all told first, so their waits overlap.
    pub fn signal_stop(&mut self) {
        self.workers.signal(&self.stop, self.udp_addr);
    }

    /// Stops reading the listening sockets and closes this server's handles to them, returning
    /// once no worker reads them. TCP connections already accepted are served until the server is
    /// dropped.
    pub fn stop_reading(&mut self) {
        report_panicked(self.workers.stop_reading(&self.stop, self.udp_addr));
        self.sockets = ServerSockets::default();
    }

    /// After `stop_reading`, whether every TCP connection this server accepted has closed.
    pub fn drained(&self) -> bool {
        self.stop.open() == 0
    }

    /// Joining is required: otherwise a worker still alive holds the port when the next generation
    /// binds it.
    fn stop(&mut self) {
        report_panicked(self.workers.stop(&self.stop, self.udp_addr));
    }

    pub fn shutdown(mut self) {
        self.stop();
    }
}

fn report_panicked(workers: usize) {
    if workers > 0 {
        onetdns_core::error!(event = "server.worker_panicked", workers, "A query worker thread exited outside a request boundary; running with that many fewer threads meanwhile");
    }
}

#[derive(Default)]
struct Workers {
    udp: Vec<JoinHandle<()>>,
    /// UDP workers that lend themselves to a queue while the reactor runs.
    spares: Vec<JoinHandle<()>>,
    /// The queues of the UDP readers, which own the spares they started.
    queues: Vec<Arc<udp::Fallbacks>>,
    acceptors: Vec<JoinHandle<()>>,
    /// One per acceptor, which waits on it along with its listening socket.
    bells: Vec<SocketAddr>,
    /// When the listening sockets stopped being read.
    draining_since: Option<Instant>,
    /// UDP DRAIN_LIMIT after that, for every queue.
    udp_drain: Arc<OnceLock<Instant>>,
}

impl Workers {
    fn signal(&mut self, stop: &tcp::ConnectionStop, udp_addr: Option<SocketAddr>) {
        let since = *self.draining_since.get_or_insert_with(Instant::now);
        self.udp_drain
            .get_or_init(|| since + onetdns_core::udp::DRAIN_LIMIT);
        if !stop.shutdown.swap(true, Ordering::SeqCst) {
            for bell in &self.bells {
                onetdns_core::poll::ring(*bell);
            }
            for queue in &self.queues {
                queue.wake();
            }
            if let Some(addr) = woken_udp(udp_addr) {
                // `stop_reading` wakes them again until none is left, and reports a failure.
                let _ = onetdns_core::udp::ring_readers(addr, udp_readers(&self.queues));
            }
        }
    }

    /// Joins the acceptors, and the UDP workers that end by the drain deadline. The rest finish the
    /// query they resolve without the socket, which their queues give up then once no worker reads
    /// it. Returns how many ended outside a request boundary.
    fn stop_reading(&mut self, stop: &tcp::ConnectionStop, udp_addr: Option<SocketAddr>) -> usize {
        self.signal(stop, udp_addr);
        if let Some(addr) = woken_udp(udp_addr) {
            wake_udp_workers(&self.queues, addr);
        }
        let mut panicked = joined_with_panic(self.acceptors.drain(..));
        let until = self.udp_drain.get().copied().unwrap_or_else(Instant::now);
        let mut udp = std::mem::take(&mut self.udp);
        udp.append(&mut self.spares);
        panicked += joined_by(udp, until);
        for queue in self.queues.drain(..) {
            panicked += queue.close(Some(until));
            queue.work().release();
        }
        panicked
    }

    /// TCP connections already accepted answer what they receive until idle, and are closed
    /// DRAIN_LIMIT after the listening sockets stopped being read. Returns once every one has
    /// closed.
    fn stop(&mut self, stop: &tcp::ConnectionStop, udp_addr: Option<SocketAddr>) -> usize {
        let panicked = self.stop_reading(stop, udp_addr);
        let deadline =
            self.draining_since.unwrap_or_else(Instant::now) + onetdns_core::tcp::DRAIN_LIMIT;
        while Instant::now() < deadline && stop.open() > 0 {
            std::thread::sleep(Duration::from_millis(10));
        }
        stop.abort.store(true, Ordering::SeqCst);
        while stop.open() > 0 {
            std::thread::sleep(Duration::from_millis(10));
        }
        panicked
    }
}

fn joined_with_panic(workers: impl Iterator<Item = JoinHandle<()>>) -> usize {
    workers.map(JoinHandle::join).filter(Result::is_err).count()
}

/// Joins the threads that end by `until` and leaves the rest to end on their own.
fn joined_by(threads: Vec<JoinHandle<()>>, until: Instant) -> usize {
    while Instant::now() < until && !threads.iter().all(JoinHandle::is_finished) {
        std::thread::sleep(Duration::from_millis(10));
    }
    joined_with_panic(threads.into_iter().filter(JoinHandle::is_finished))
}

/// Where the UDP workers must be woken to stop: on Windows they read without a timeout.
fn woken_udp(udp_addr: Option<SocketAddr>) -> Option<SocketAddr> {
    udp_addr.filter(|_| onetdns_core::udp::shared_read_timeout(Duration::ZERO).is_none())
}

fn udp_readers(queues: &[Arc<udp::Fallbacks>]) -> usize {
    queues.iter().map(|queue| queue.work().readers()).sum()
}

/// Wakes the workers reading the UDP sockets until none does; one resolving without the socket
/// needs no wake-up.
fn wake_udp_workers(queues: &[Arc<udp::Fallbacks>], addr: SocketAddr) {
    if onetdns_core::udp::wake_readers(addr, || udp_readers(queues)).is_err() {
        onetdns_core::error!(event = "server.udp_wake_failed", %addr, "Could not open the socket used to wake UDP workers; shutdown waits until each worker receives its next query");
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
#[path = "../tests/unit/testing.rs"]
mod testing;

#[cfg(test)]
#[path = "../tests/unit/root.rs"]
mod tests;
