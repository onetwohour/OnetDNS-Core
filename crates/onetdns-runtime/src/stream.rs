//! Client connections over TCP, served by a few loops instead of a thread each.

use std::io;
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant};

use onetdns_core::admission::ConnectionLimiter;

use crate::{sys, Handler};

mod connection;
mod event_loop;
mod fallback;
mod inbox;
mod plain;

pub use connection::{Asked, Queries};
use event_loop::Setup;
use inbox::{Event, Inbox, Listen};
pub use plain::PlainDns;

/// How long a client has to send a message from its first byte, and to take the largest one.
pub const MESSAGE_DEADLINE: Duration = Duration::from_secs(10);

pub trait Service: Send + Sync + 'static {
    /// None closes the connection at once; the service records why.
    fn open(&self, peer: SocketAddr) -> Option<Box<dyn Session>>;
}

pub trait Session {
    /// Input it leaves unused comes again, ahead of what arrives next.
    fn receive(&mut self, input: &[u8], queries: &mut Queries<'_>, out: &mut Vec<u8>) -> Received;

    fn answer(&mut self, stream: u32, wire: &[u8], out: &mut Vec<u8>);

    /// When the message that has begun to arrive must be whole.
    fn deadline(&self) -> Option<Instant>;
}

pub struct Received {
    pub used: usize,
    pub next: Next,
}

/// What a session needs before it goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    Input,
    /// Room in the lane for the query its input starts with.
    Room,
    /// To have its output taken.
    Output,
    /// Nothing. The connection closes once the queries asked on it have ended.
    End,
}

#[derive(Debug, Clone)]
pub struct StreamConfig {
    /// Zero derives the count from the cores.
    pub loops: usize,

    pub pin_cores: bool,

    /// Shared with every other TCP listener of the process.
    pub connections: Arc<ConnectionLimiter>,
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            loops: 0,
            pin_cores: true,
            connections: Arc::default(),
        }
    }
}

/// The loops end once no handle is left and their last connection has closed.
#[derive(Clone)]
pub struct Streams(Arc<Loops>);

struct Loops(Arc<[Arc<Inbox>]>);

impl Drop for Loops {
    fn drop(&mut self) {
        for inbox in self.0.iter() {
            inbox.post(Event::End);
        }
    }
}

/// Every connection and event of the listener holds one, so `_open` goes with the last.
#[repr(align(128))]
struct Listener {
    service: Box<dyn Service>,
    stopped: OnceLock<Instant>,
    _open: Sender<()>,
}

impl Streams {
    pub fn start(handler: Arc<dyn Handler>, config: &StreamConfig) -> io::Result<Self> {
        let loops = sys::worker_count(config.loops);
        let inboxes = (0..loops).map(|_| Inbox::new().map(Arc::new));
        let inboxes: Arc<[_]> = inboxes.collect::<io::Result<_>>()?;
        // Dropped on an error, which ends the loops started before it.
        let streams = Self(Arc::new(Loops(inboxes.clone())));
        let (started, outcomes) = mpsc::channel();
        for at in 0..loops {
            let setup = Setup {
                at,
                inboxes: inboxes.clone(),
                handler: handler.clone(),
                connections: config.connections.clone(),
            };
            let (pin, started) = (config.pin_cores, started.clone());
            let builder = std::thread::Builder::new().name(format!("onetdns-tcp-{at}"));
            builder.spawn(move || {
                if pin {
                    sys::pin_to_core(at);
                }
                event_loop::run(&setup, started);
            })?;
        }
        drop(started);
        every_loop_did(loops, &outcomes)?;
        Ok(streams)
    }

    /// With fewer sockets than loops, those that read one deal its connections out to all.
    pub fn listen(
        &self,
        sockets: Vec<TcpListener>,
        service: impl Service,
    ) -> io::Result<StreamListener> {
        let loops = &self.0 .0;
        let first = sockets.first();
        let addr = first.map(TcpListener::local_addr);
        let addr = addr.unwrap_or_else(|| Err(io::Error::other("no TCP socket to serve")))?;
        for socket in &sockets {
            socket.set_nonblocking(true)?;
        }
        let (open, ended) = mpsc::channel();
        let (reading, read) = mpsc::channel();
        let (outcome, outcomes) = mpsc::channel();
        let listener = Arc::new(Listener {
            service: Box::new(service),
            stopped: OnceLock::new(),
            _open: open,
        });
        let deal = sockets.len() < loops.len();
        let mut served = StreamListener {
            addr,
            sockets: Vec::with_capacity(sockets.len()),
            listener: Some(listener.clone()),
            read,
            open: ended,
            streams: self.clone(),
        };
        for (at, socket) in sockets.into_iter().enumerate() {
            let socket = Arc::new(socket);
            served.sockets.push(Arc::downgrade(&socket));
            loops[at % loops.len()].post(Event::Listen(Listen {
                socket,
                listener: listener.clone(),
                reading: reading.clone(),
                deal,
                outcome: outcome.clone(),
            }));
        }
        drop((reading, outcome));
        every_loop_did(served.sockets.len(), &outcomes)?;
        Ok(served)
    }
}

fn every_loop_did(count: usize, outcomes: &Receiver<io::Result<()>>) -> io::Result<()> {
    let done = outcomes.iter().collect::<io::Result<Vec<()>>>()?;
    if done.len() < count {
        return Err(io::Error::other("a stream loop has ended"));
    }
    Ok(())
}

/// Once it stops, the connections it accepted answer what they receive until idle, for at most
/// DRAIN_LIMIT.
pub struct StreamListener {
    addr: SocketAddr,
    /// Owned by the loops, so none stays open that nobody reads.
    sockets: Vec<Weak<TcpListener>>,
    /// None once it has been told to stop.
    listener: Option<Arc<Listener>>,
    /// Disconnected once no loop reads the sockets.
    read: Receiver<()>,
    /// Disconnected once every connection has closed.
    open: Receiver<()>,
    streams: Streams,
}

impl StreamListener {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Duplicates, which stay open after this listener stops.
    pub fn sockets(&self) -> io::Result<Vec<TcpListener>> {
        let open = self.sockets.iter().filter_map(Weak::upgrade);
        open.map(|socket| socket.try_clone()).collect()
    }

    /// Does not wait, so the waits of listeners stopped together overlap.
    pub fn signal_stop(&mut self) {
        let Some(listener) = self.listener.take() else {
            return;
        };
        listener.stopped.get_or_init(Instant::now);
        for inbox in self.streams.0 .0.iter() {
            inbox.post(Event::Stop(listener.clone()));
        }
    }

    /// Returns once no loop reads the sockets.
    pub fn stop_reading(&mut self) {
        self.signal_stop();
        // Nothing is ever sent, so this returns when the last loop lets go.
        let _ = self.read.recv();
    }

    pub fn drained(&self) -> bool {
        matches!(self.open.try_recv(), Err(TryRecvError::Disconnected))
    }

    /// Stops and returns once every connection has closed.
    pub fn drain(&mut self) {
        self.stop_reading();
        let _ = self.open.recv();
    }
}

impl Drop for StreamListener {
    fn drop(&mut self) {
        self.stop_reading();
    }
}

/// Why a connection was closed right after accept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpDrop {
    ConnectionLimit,
    SocketOptions,
    UntrustedProxy,
    ProxyHeader,
}

static TCP_DROPS: [AtomicU64; TcpDrop::ALL.len()] =
    [const { AtomicU64::new(0) }; TcpDrop::ALL.len()];

impl TcpDrop {
    pub const ALL: [Self; 4] = [
        Self::ConnectionLimit,
        Self::SocketOptions,
        Self::UntrustedProxy,
        Self::ProxyHeader,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::ConnectionLimit => "connection_limit",
            Self::SocketOptions => "socket_options",
            Self::UntrustedProxy => "untrusted_proxy",
            Self::ProxyHeader => "proxy_header",
        }
    }

    pub fn count(self) -> u64 {
        TCP_DROPS[self as usize].load(Ordering::Relaxed)
    }

    /// Logged by the count of each reason, so a flood of one cannot hide the first of another.
    fn note(self, peer: SocketAddr, detail: &str) {
        let count = TCP_DROPS[self as usize].fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_power_of_two() {
            onetdns_core::warn!(event = "tcp.connection_dropped", reason = self.name(), peer = %peer, count = count, detail = detail, "Connection dropped right after accept");
        }
    }
}

fn record_accept_error(stage: &'static str, error: &io::Error) {
    static ERRORS: AtomicU64 = AtomicU64::new(0);
    let count = ERRORS.fetch_add(1, Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        onetdns_core::warn!(event = "tcp.accept_failed", stage = stage, %error, count = count, "Could not accept a DNS/TCP connection");
    }
}

#[cfg(test)]
#[path = "../tests/unit/stream.rs"]
mod tests;
