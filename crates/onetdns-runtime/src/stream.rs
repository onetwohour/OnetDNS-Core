//! Client connections over TCP, served by a few loops instead of a thread each.

use std::fmt::Display;
use std::io::{self, ErrorKind};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant};

use onetdns_core::admission::{ConnectionGuard, ConnectionLimiter};
use onetdns_core::tcp::DRAIN_LIMIT;

use crate::{observe, sys, Handler, Transport};

mod connection;
mod event_loop;
mod fallback;
mod inbox;
mod messages;
mod networks;
mod plain;

#[cfg(feature = "test-session")]
pub use connection::TestSession;
pub use connection::{Asked, Queries};
use event_loop::Setup;
pub use inbox::Promise;
use inbox::{Event, Inbox, Listen};
pub use messages::Messages;
pub use plain::PlainDns;

/// How long a client has to send a message from its first byte, and to take the largest one.
pub const MESSAGE_DEADLINE: Duration = Duration::from_secs(10);

pub trait Service: Send + Sync + 'static {
    /// What its connections are counted under.
    fn transport(&self) -> Transport;

    /// How long a connection waits for its next query when the handler sets no idle timeout.
    fn idle_timeout(&self) -> Duration;

    /// None closes the connection at once; the service records why.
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

    /// An empty `wire` is no answer, though the connection may go on. False when it can carry no
    /// more.
    fn answer(&mut self, stream: u32, wire: &[u8], out: &mut Vec<u8>) -> bool;

    /// When the message that has begun to arrive must be whole.
    fn deadline(&self) -> Option<Instant>;

    /// The memory it holds for what the client has sent, in bytes.
    fn held(&self) -> usize {
        0
    }

    /// The listener has stopped, so `out` may tell the client to go elsewhere. The connection
    /// closes once it is idle.
    fn stop(&mut self, _out: &mut Vec<u8>) {}

    /// Takes the connection after `Next::Leave`.
    fn leave(self: Box<Self>, _left: Left) {}

    /// Leaves in `out` what goes ahead of the close, sent only as far as the socket takes it at
    /// once. `cut` is why the client's input ended before this side meant it to.
    fn close(&mut self, _cut: Option<ErrorKind>, _out: &mut Vec<u8>) {}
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
    /// Its turn for the handshake its input goes on with.
    Handshake,
    /// To have its output taken.
    Output,
    /// To leave the loop with its socket.
    Leave,
    /// Nothing. The connection closes once the queries asked on it have ended.
    End,
}

/// A connection that has left its loop. The socket does not block.
pub struct Left {
    pub stream: TcpStream,
    /// Input the session left unused.
    pub unread: Vec<u8>,
    pub place: Place,
}

/// Counts the connection as open. Drop it once the socket has closed.
pub struct Place {
    _guard: ConnectionGuard,
    /// The listener has stopped, so the connection is to close when idle.
    pub stopping: Arc<AtomicBool>,
    /// The connection is to close at once.
    pub cut: Arc<AtomicBool>,
    _left: Sender<()>,
}

impl Place {
    fn new(guard: ConnectionGuard, listener: &Listener) -> Self {
        Self {
            _guard: guard,
            stopping: listener.stopping.clone(),
            cut: listener.cut.clone(),
            _left: listener.left.clone(),
        }
    }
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
    idle: Duration,
    stopped: OnceLock<Instant>,
    /// What connections that left the loops watch.
    stopping: Arc<AtomicBool>,
    cut: Arc<AtomicBool>,
    left: Sender<()>,
    _open: Sender<()>,
}

impl Listener {
    fn new(service: Box<dyn Service>, open: Sender<()>, left: Sender<()>) -> Self {
        Self {
            idle: service.idle_timeout(),
            service,
            stopped: OnceLock::new(),
            stopping: Arc::default(),
            cut: Arc::default(),
            left,
            _open: open,
        }
    }

    fn record(&self, stage: &'static str, peer: Option<SocketAddr>, detail: impl Display) {
        observe::record_error(self.service.transport().name(), stage, peer, detail);
    }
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
            onetdns_core::listen::prepare(socket)?;
        }
        let (open, ended) = mpsc::channel();
        let (left, gone) = mpsc::channel();
        let (reading, read) = mpsc::channel();
        let (outcome, outcomes) = mpsc::channel();
        let listener = Arc::new(Listener::new(Box::new(service), open, left));
        let deal = sockets.len() < loops.len();
        let mut served = StreamListener {
            addr,
            sockets: Vec::with_capacity(sockets.len()),
            cut: listener.cut.clone(),
            listener: Some(listener.clone()),
            read,
            open: ended,
            left: gone,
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
    cut: Arc<AtomicBool>,
    /// Disconnected once no loop reads the sockets.
    read: Receiver<()>,
    /// Disconnected once every connection of the loops has closed.
    open: Receiver<()>,
    /// Disconnected once those that left the loops have closed as well.
    left: Receiver<()>,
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
        listener.stopping.store(true, Ordering::Relaxed);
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
        let closed = |ended: &Receiver<()>| ended.try_recv() == Err(TryRecvError::Disconnected);
        closed(&self.open) && closed(&self.left)
    }

    /// Stops and returns once every connection has closed. One that left the loops may be what
    /// called this, so it is not waited for past DRAIN_LIMIT.
    pub fn drain(&mut self) {
        let by = Instant::now() + DRAIN_LIMIT;
        self.stop_reading();
        let _ = self.open.recv();
        let _ = self
            .left
            .recv_timeout(by.saturating_duration_since(Instant::now()));
        self.cut.store(true, Ordering::Relaxed);
    }
}

impl Drop for StreamListener {
    fn drop(&mut self) {
        self.stop_reading();
    }
}

#[cfg(test)]
#[path = "../tests/unit/stream.rs"]
mod tests;
