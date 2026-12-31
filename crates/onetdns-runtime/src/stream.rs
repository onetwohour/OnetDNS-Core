use std::fmt::Display;
use std::io::{self, ErrorKind};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant};

use onetdns_core::admission::ConnectionLimiter;
use onetdns_core::tcp::DRAIN_LIMIT;
use onetdns_core::workers::waiting_bytes;

use crate::{observe, sys, Handler};

mod batch;
mod connection;
mod datagram;
mod event_loop;
mod fallback;
mod inbox;
mod messages;
mod networks;
mod plain;
mod source;

pub use connection::{Asked, Queries};
#[cfg(any(test, feature = "test-session"))]
pub use connection::{TestQueries, TestSession};
pub use datagram::{DatagramService, DatagramSession, Ending, Greeting, Route};
use event_loop::Setup;
pub use inbox::Promise;
use inbox::{Event, Inbox, Listen, ListenSocket};
pub use messages::{refusal, Messages};
pub use onetdns_core::pace::MESSAGE_DEADLINE;
pub use plain::PlainDns;

pub const QUERY_BYTES: usize = waiting_bytes::<fallback::Task>();

pub trait Service: Send + Sync + 'static {
    fn name(&self) -> &'static str;

    fn idle_timeout(&self) -> Duration;

    fn open(&self, peer: SocketAddr) -> Option<Box<dyn Session>>;
}

pub trait Session {
    /// Input it leaves unused comes again, ahead of what arrives next.
    fn receive(
        &mut self,
        input: &mut [u8],
        queries: &mut Queries<'_>,
        out: &mut Vec<u8>,
    ) -> Received;

    /// None when what it needs has not changed.
    fn answer(&mut self, stream: u32, wire: &[u8], out: &mut Vec<u8>) -> Option<Next>;

    fn deadline(&self) -> Option<Instant>;

    fn held(&self) -> usize {
        0
    }

    /// The connection closes once it is idle.
    fn stop(&mut self, _out: &mut Vec<u8>) {}

    /// `out` goes only as far as the socket takes it at once.
    fn close(&mut self, _cut: Option<ErrorKind>, _out: &mut Vec<u8>) {}
}

pub struct Received {
    pub used: usize,
    pub next: Next,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    Input,
    Room,
    Handshake,
    Output,
    End,
}

#[derive(Clone)]
pub struct StreamConfig {
    /// Zero derives the count from the cores.
    pub loops: usize,

    pub pin_cores: bool,

    pub connections: Arc<ConnectionLimiter>,
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            loops: 0,
            pin_cores: true,
            connections: ConnectionLimiter::of_process().clone(),
        }
    }
}

#[derive(Clone)]
pub struct Streams(Arc<Loops>);

struct Loops {
    inboxes: Arc<[Arc<Inbox>]>,
    /// Listeners with fewer sockets than loops would otherwise all be read by the same.
    first: AtomicUsize,
}

impl Drop for Loops {
    fn drop(&mut self) {
        for inbox in self.inboxes.iter() {
            inbox.post(Event::End);
        }
    }
}

/// Every connection and event of the listener holds one.
#[repr(align(128))]
struct Listener {
    name: &'static str,
    idle: Duration,
    stopped: OnceLock<Instant>,
    _open: Sender<()>,
}

impl Listener {
    fn new(name: &'static str, idle: Duration, open: Sender<()>) -> Self {
        Self {
            name,
            idle,
            stopped: OnceLock::new(),
            _open: open,
        }
    }

    fn record(&self, stage: &'static str, peer: Option<SocketAddr>, detail: impl Display) {
        observe::record_error(self.name, stage, peer, detail);
    }

    fn is_stopped(&self) -> bool {
        self.stopped.get().is_some()
    }

    fn drained_by(&self) -> Option<Instant> {
        self.stopped.get().map(|stopped| *stopped + DRAIN_LIMIT)
    }
}

impl Streams {
    pub fn start(handler: Arc<dyn Handler>, config: &StreamConfig) -> io::Result<Self> {
        let loops = sys::worker_count(config.loops);
        let inboxes = (0..loops).map(|_| Inbox::new().map(Arc::new));
        let inboxes: Arc<[_]> = inboxes.collect::<io::Result<_>>()?;
        let streams = Self(Arc::new(Loops {
            inboxes: inboxes.clone(),
            first: AtomicUsize::new(0),
        }));
        let (started, outcomes) = mpsc::channel();
        for at in 0..loops {
            let setup = Setup {
                at,
                inboxes: inboxes.clone(),
                handler: handler.clone(),
                connections: config.connections.clone(),
            };
            let (pin, started) = (config.pin_cores, started.clone());
            let builder = std::thread::Builder::new().name(format!("onetdns-loop-{at}"));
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

    pub fn wake(&self) {
        for inbox in self.0.inboxes.iter() {
            inbox.waker.wake();
        }
    }

    /// With fewer sockets than loops, those that read one deal its connections out.
    pub fn listen(
        &self,
        sockets: Vec<TcpListener>,
        service: impl Service,
    ) -> io::Result<StreamListener> {
        let first = sockets.first();
        let addr = first.map(TcpListener::local_addr);
        let addr = addr.unwrap_or_else(|| Err(io::Error::other("no TCP socket to serve")))?;
        for socket in &sockets {
            onetdns_core::listen::prepare(socket)?;
        }
        let deal = sockets.len() < self.0.inboxes.len();
        let service: Arc<dyn Service> = Arc::new(service);
        let of = (service.name(), service.idle_timeout());
        self.serve(sockets, addr, of, 0, |socket, _| ListenSocket::Tcp {
            socket,
            service: service.clone(),
            deal,
        })
    }

    pub fn listen_udp(
        &self,
        sockets: Vec<UdpSocket>,
        service: impl DatagramService,
    ) -> io::Result<StreamListener<UdpSocket>> {
        let first = sockets.first();
        let addr = first.map(UdpSocket::local_addr);
        let addr = addr.unwrap_or_else(|| Err(io::Error::other("no UDP socket to serve")))?;
        let service: Arc<dyn DatagramService> = Arc::new(service);
        let of = (service.name(), Duration::MAX);
        let from = self.0.first.fetch_add(sockets.len(), Ordering::Relaxed);
        self.serve(sockets, addr, of, from, |socket, at| ListenSocket::Udp {
            socket,
            service: service.clone(),
            at,
        })
    }

    fn serve<S>(
        &self,
        sockets: Vec<S>,
        addr: SocketAddr,
        (name, idle): (&'static str, Duration),
        from: usize,
        make: impl Fn(Arc<S>, usize) -> ListenSocket,
    ) -> io::Result<StreamListener<S>> {
        let loops = &self.0.inboxes;
        let (open, ended) = mpsc::channel();
        let (reading, read) = mpsc::channel();
        let (outcome, outcomes) = mpsc::channel();
        let listener = Arc::new(Listener::new(name, idle, open));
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
            loops[from.wrapping_add(at) % loops.len()].post(Event::Listen(Listen {
                socket: make(socket, at),
                listener: listener.clone(),
                reading: reading.clone(),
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

pub struct StreamListener<S = TcpListener> {
    addr: SocketAddr,
    sockets: Vec<Weak<S>>,
    listener: Option<Arc<Listener>>,
    /// Disconnected once no loop reads the sockets.
    read: Receiver<()>,
    /// Disconnected once every connection has closed.
    open: Receiver<()>,
    streams: Streams,
}

impl StreamListener {
    pub fn sockets(&self) -> io::Result<Vec<TcpListener>> {
        self.duplicates(TcpListener::try_clone)
    }
}

impl StreamListener<UdpSocket> {
    pub fn sockets(&self) -> io::Result<Vec<UdpSocket>> {
        self.duplicates(UdpSocket::try_clone)
    }
}

impl<S> StreamListener<S> {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn duplicates(&self, duplicate: impl Fn(&S) -> io::Result<S>) -> io::Result<Vec<S>> {
        let open = self.sockets.iter().filter_map(Weak::upgrade);
        open.map(|socket| duplicate(&socket)).collect()
    }

    /// Does not wait, so the waits of listeners stopped together overlap.
    pub fn signal_stop(&mut self) {
        let Some(listener) = self.listener.take() else {
            return;
        };
        listener.stopped.get_or_init(Instant::now);
        for inbox in self.streams.0.inboxes.iter() {
            inbox.post(Event::Stop(listener.clone()));
        }
    }

    pub fn stop_reading(&mut self) {
        self.signal_stop();
        // Nothing is ever sent, so this returns when the last loop lets go.
        let _ = self.read.recv();
    }

    pub fn drained(&self) -> bool {
        self.open.try_recv() == Err(TryRecvError::Disconnected)
    }

    /// After DRAIN_LIMIT at the latest: what waits here may be the job that answers one.
    pub fn drain(&mut self) {
        self.stop_reading();
        let _ = self.open.recv_timeout(DRAIN_LIMIT);
    }
}

impl<S> Drop for StreamListener<S> {
    fn drop(&mut self) {
        self.stop_reading();
    }
}

#[cfg(test)]
#[path = "../tests/unit/stream.rs"]
mod tests;
