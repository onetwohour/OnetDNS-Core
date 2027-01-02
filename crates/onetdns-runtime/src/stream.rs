use std::fmt::Display;
use std::io::{self, ErrorKind};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use onetdns_core::admission::ConnectionLimiter;
use onetdns_core::tcp::DRAIN_LIMIT;
use onetdns_core::MutexExt;

use crate::{observe, sys, Handler};

mod answers;
mod batch;
mod connection;
mod crew;
mod datagram;
mod event_loop;
mod inbox;
mod intake;
mod messages;
mod networks;
mod plain;
mod queries;
mod round;
mod source;
mod spare;

pub use answers::Promise;
#[cfg(any(test, feature = "test-session"))]
pub use connection::{answer_with, Answering, EachQuery, TestQueries, TestSession};
use crew::Crew;
pub use datagram::{DatagramService, DatagramSession, Ending, Greeting, Route};
use event_loop::Setup;
use inbox::{Event, Inbox, Listen, ListenSocket};
use intake::AnyQueryService;
pub use intake::{recv_batch_counters, Opened, QueryService};
pub use messages::{refusal, Messages};
pub use onetdns_core::pace::MESSAGE_DEADLINE;
pub use plain::{PlainDns, PlainUdp, MAX_UDP_REQUEST};
pub use queries::{Asked, Queries};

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

    /// What it holds besides and pays for itself, out of the budget of the connections.
    fn paid(&self) -> usize {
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

const UDP_BATCH: usize = 32;

#[derive(Clone)]
pub struct StreamConfig {
    pub name: &'static str,

    /// Zero derives the count from the cores.
    pub loops: usize,

    pub pin_cores: bool,

    /// The most bytes one connection may bring in a round, and one call may read.
    pub input: usize,

    pub connections: Arc<ConnectionLimiter>,
}

impl StreamConfig {
    pub fn of_plain_udp() -> Self {
        Self {
            name: "onetdns-udp",
            input: UDP_BATCH * PlainUdp.place_bytes(),
            ..Self::default()
        }
    }
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            name: "onetdns-loop",
            loops: 0,
            pin_cores: true,
            input: 16 << 10,
            connections: onetdns_core::quota::clients().clone(),
        }
    }
}

#[derive(Clone)]
pub struct Streams(Arc<Loops>);

struct Loops {
    inboxes: Arc<[Arc<Inbox>]>,
    /// Listeners with fewer sockets than loops would otherwise all be read by the same.
    first: AtomicUsize,
    running: Mutex<Receiver<()>>,
}

impl Loops {
    fn tell(&self, event: impl Fn() -> Event) {
        for inbox in self.inboxes.iter() {
            inbox.post(event());
        }
    }
}

impl Drop for Loops {
    fn drop(&mut self) {
        self.tell(|| Event::End);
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

    fn record_unanswered(&self, queries: usize) {
        if queries > 0 {
            self.record(
                "drain",
                None,
                format_args!("{queries} queries had no answer by the end"),
            );
        }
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
        let (running, ended) = mpsc::channel();
        let streams = Self(Arc::new(Loops {
            inboxes: inboxes.clone(),
            first: AtomicUsize::new(0),
            running: Mutex::new(ended),
        }));
        let (started, outcomes) = mpsc::channel();
        for at in 0..loops {
            let setup = Setup {
                at,
                input: config.input,
                inboxes: inboxes.clone(),
                handler: handler.clone(),
                connections: config.connections.clone(),
            };
            let (pin, started, running) = (config.pin_cores, started.clone(), running.clone());
            let builder = std::thread::Builder::new().name(format!("{}-{at}", config.name));
            builder.spawn(move || {
                if pin {
                    sys::pin_to_core(at);
                }
                event_loop::run(&setup, started);
                drop(setup);
                drop(running);
            })?;
        }
        drop(started);
        every_loop_did(loops, &outcomes)?;
        Ok(streams)
    }

    pub fn end(&self, drained_by: Instant) {
        self.0.tell(|| Event::End);
        let running = self.0.running.lock_recover();
        let left = drained_by.saturating_duration_since(Instant::now());
        if running.recv_timeout(left) == Err(RecvTimeoutError::Timeout) {
            self.0.tell(|| Event::Cut);
            let _ = running.recv();
        }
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
        for socket in &sockets {
            onetdns_core::listen::prepare(socket)?;
        }
        let spread = Spread {
            addr: first_addr(&sockets, TcpListener::local_addr)?,
            from: 0,
            count: sockets.len(),
        };
        let deal = sockets.len() < self.0.inboxes.len();
        let service: Arc<dyn Service> = Arc::new(service);
        let of = (service.name(), service.idle_timeout());
        self.serve(sockets, spread, of, |socket, _| ListenSocket::Tcp {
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
        let spread = self.spread(&sockets, sockets.len())?;
        let service: Arc<dyn DatagramService> = Arc::new(service);
        let of = (service.name(), Duration::MAX);
        self.serve(sockets, spread, of, |socket, at| ListenSocket::Udp {
            socket,
            service: service.clone(),
            at,
        })
    }

    pub fn listen_queries(
        &self,
        sockets: Vec<UdpSocket>,
        service: impl QueryService,
    ) -> io::Result<StreamListener<UdpSocket>> {
        let count = sockets.len().max(self.0.inboxes.len());
        let spread = self.spread(&sockets, count)?;
        let crews = (0..sockets.len()).map(|at| {
            let size = (at..count).step_by(sockets.len()).len();
            (size > 1).then(|| Arc::new(Crew::new(size)))
        });
        let crews: Vec<_> = crews.collect();
        let of = (service.transport().name(), Duration::MAX);
        let service: Arc<dyn AnyQueryService> = Arc::new(service);
        self.serve(sockets, spread, of, |socket, at| ListenSocket::Queries {
            socket,
            service: service.clone(),
            crew: crews[at % crews.len()].clone(),
        })
    }

    fn spread(&self, sockets: &[UdpSocket], count: usize) -> io::Result<Spread> {
        let addr = first_addr(sockets, UdpSocket::local_addr)?;
        #[cfg(windows)]
        for socket in sockets {
            socket.set_nonblocking(true)?;
        }
        Ok(Spread {
            addr,
            from: self.0.first.fetch_add(sockets.len(), Ordering::Relaxed),
            count,
        })
    }

    fn serve<S>(
        &self,
        sockets: Vec<S>,
        Spread { addr, from, count }: Spread,
        (name, idle): (&'static str, Duration),
        make: impl Fn(Arc<S>, usize) -> ListenSocket,
    ) -> io::Result<StreamListener<S>> {
        let loops = &self.0.inboxes;
        let (open, ended) = mpsc::channel();
        let (reading, read) = mpsc::channel();
        let (outcome, outcomes) = mpsc::channel();
        let listener = Arc::new(Listener::new(name, idle, open));
        let sockets: Vec<_> = sockets.into_iter().map(Arc::new).collect();
        let served = StreamListener {
            addr,
            sockets: sockets.iter().map(Arc::downgrade).collect(),
            listener: Some(listener.clone()),
            read,
            open: ended,
            streams: self.clone(),
        };
        for at in 0..count {
            let listen = Listen {
                socket: make(sockets[at % sockets.len()].clone(), at),
                listener: listener.clone(),
                reading: reading.clone(),
                parked: at >= sockets.len(),
            };
            let of = from.wrapping_add(at) % loops.len();
            loops[of].post(Event::Listen(listen, outcome.clone()));
        }
        drop((sockets, reading, outcome));
        every_loop_did(count, &outcomes)?;
        Ok(served)
    }
}

struct Spread {
    addr: SocketAddr,
    from: usize,
    count: usize,
}

fn first_addr<S>(
    sockets: &[S],
    addr: impl Fn(&S) -> io::Result<SocketAddr>,
) -> io::Result<SocketAddr> {
    let first = sockets.first().map(addr);
    first.unwrap_or_else(|| Err(io::Error::other("no socket to serve")))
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
        self.streams.0.tell(|| Event::Stop(listener.clone()));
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
