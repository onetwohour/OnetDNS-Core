use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, OnceLock, PoisonError, RwLock, RwLockReadGuard};
use std::time::{Duration, Instant};

use onetdns_core::workers::{Pool, Refused, Work};
use onetdns_core::{Counter, Uptime};
use onetdns_proto::{Message, Writer};

use crate::{Datagram, Handler, Now, RequestCtx, Transport, SERVER_UDP_MAX};

mod batch;
#[cfg(unix)]
mod lane;
mod server;

pub use batch::recv_batch_counters;
use batch::{send_or_record, Batch};
pub use server::{UdpConfig, UdpServer};

/// RFC 6891's suggested EDNS size.
pub const MAX_UDP_REQUEST: usize = 4096;

const FULL_UDP_BATCH: usize = 32;

const SHARED_UDP_BATCH: usize = 16;

/// One worker that grabs a big batch starves the others on its socket.
fn batch_size_for(workers: usize, cpus: usize) -> usize {
    if workers > cpus.max(1) {
        SHARED_UDP_BATCH
    } else {
        FULL_UDP_BATCH
    }
}

fn worker_batch_size(workers: usize) -> usize {
    let cpus = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1);
    batch_size_for(workers, cpus)
}

enum Role {
    Read,
    #[cfg(unix)]
    Drive(lane::Post),
    /// A second lane on the socket would only wake for every datagram.
    #[cfg(unix)]
    Spare,
}

/// Each reader has a queue of its own, so readers share no lock.
fn roles<H: Handler>(
    socks: Vec<UdpSocket>,
    sockets: usize,
    reactor: bool,
    poll: Duration,
    handler: &Arc<H>,
    drain_until: &Arc<OnceLock<Instant>>,
) -> io::Result<(Vec<Role>, Vec<Arc<Fallbacks>>)> {
    let reactor = cfg!(unix) && reactor;
    let readers = if reactor { sockets } else { socks.len() };
    let share = readers.div_ceil(sockets);
    #[cfg(unix)]
    let role = |(i, sock)| match (reactor, i < sockets) {
        (false, _) => Ok(Role::Read),
        (true, true) => lane::Post::new(sock, poll).map(Role::Drive),
        (true, false) => Ok(Role::Spare),
    };
    #[cfg(not(unix))]
    let role = |(_, _): (usize, &UdpSocket)| {
        let _ = poll;
        io::Result::Ok(Role::Read)
    };
    let roles = socks.iter().enumerate().map(role);
    let roles = roles.collect::<io::Result<_>>()?;
    let queues = socks
        .into_iter()
        .take(readers)
        .map(|sock| fallbacks(sock, share, handler.clone(), drain_until))
        .collect::<io::Result<_>>()?;
    Ok((roles, queues))
}

/// Asked again and again, as a new config may turn the reactor on or off.
fn worker<H: Handler>(
    handler: Arc<H>,
    shutdown: Arc<AtomicBool>,
    batch_size: usize,
    role: Role,
    fallbacks: Arc<Fallbacks>,
) {
    let reader = Reader {
        handler: handler.as_ref(),
        shutdown: &shutdown,
        fallbacks: &fallbacks,
        batch_size,
    };
    match role {
        Role::Read => while reader.read(|| false) {},
        #[cfg(unix)]
        Role::Drive(post) => lane::worker(&reader, post),
        #[cfg(unix)]
        Role::Spare => {
            while reader.read(|| handler.reactor_active()) {
                let mut writer = fallbacks.work().local();
                fallbacks.serve(&mut writer, || {
                    !shutdown.load(Ordering::Relaxed) && handler.reactor_active()
                });
            }
        }
    }
}

struct Reader<'a, H> {
    handler: &'a H,
    shutdown: &'a AtomicBool,
    fallbacks: &'a Arc<Fallbacks>,
    batch_size: usize,
}

impl<H: Handler> Reader<'_, H> {
    /// Unix wakes on the receive timeout, Windows on a datagram from the stopping server.
    fn read(&self, leave: impl Fn() -> bool) -> bool {
        let spares = self.fallbacks.work();
        let open = spares.read_with(self.shutdown, |sock| {
            let mut batch = Batch::new(self.batch_size);
            while !self.shutdown.load(Ordering::Relaxed) && !leave() && !spares.owes() {
                if batch.wait(sock) == 0 {
                    continue;
                }
                self.handler.begin_round();
                let now = Now::read();
                batch.answer(sock, |packet, src, writer| {
                    answer_or_hold(self.handler, packet, src, now, writer, self.fallbacks)
                });
                self.handler.end_round();
            }
        });
        serve_owed(self.fallbacks);
        open
    }
}

/// Without a handle on the socket, so a stop can take it back meanwhile.
fn serve_owed(fallbacks: &Fallbacks) {
    if fallbacks.work().owed.swap(false, Ordering::Relaxed) {
        let mut writer = fallbacks.work().local();
        fallbacks.serve(&mut writer, || false);
    }
}

static FALLBACKS_DROPPED: LazyLock<Counter> = LazyLock::new(Counter::default);

pub fn fallbacks_dropped() -> u64 {
    FALLBACKS_DROPPED.total()
}

type Fallbacks = Pool<Spares>;

struct Spares {
    /// A spare still resolving must not keep the port at the drain deadline.
    sock: RwLock<Option<UdpSocket>>,
    handler: Arc<dyn Handler>,
    drain_until: Arc<OnceLock<Instant>>,
    owed: AtomicBool,
    /// A stop wakes them where a receive has no timeout.
    readers: AtomicUsize,
}

impl Spares {
    fn new(
        sock: UdpSocket,
        handler: Arc<dyn Handler>,
        drain_until: Arc<OnceLock<Instant>>,
    ) -> Self {
        Self {
            sock: RwLock::new(Some(sock)),
            handler,
            drain_until,
            owed: AtomicBool::new(false),
            readers: AtomicUsize::new(0),
        }
    }

    fn socket(&self) -> RwLockReadGuard<'_, Option<UdpSocket>> {
        self.sock.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn owes(&self) -> bool {
        self.owed.load(Ordering::Relaxed)
    }

    fn read_with(&self, shutdown: &AtomicBool, read: impl FnOnce(&UdpSocket)) -> bool {
        let sock = self.socket();
        self.readers.fetch_add(1, Ordering::SeqCst);
        // Only after counting itself, so a stop that counted no reader is one this sees.
        let open = sock.as_ref().filter(|_| !shutdown.load(Ordering::SeqCst));
        if let Some(sock) = open {
            read(sock);
        }
        self.readers.fetch_sub(1, Ordering::SeqCst);
        open.is_some()
    }

    fn readers(&self) -> usize {
        self.readers.load(Ordering::SeqCst)
    }

    fn release(&self) {
        drop(
            self.sock
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
    }

    fn drained(&self) -> bool {
        self.drain_until
            .get()
            .is_some_and(|until| Instant::now() >= *until)
    }
}

struct Held {
    packet: Box<[u8]>,
    src: SocketAddr,
    received: Instant,
}

impl Held {
    fn bytes(packet: usize) -> usize {
        packet + std::mem::size_of::<Self>()
    }
}

impl Work for Spares {
    type Job = Held;
    type Local = Writer;

    fn local(&self) -> Writer {
        Writer::with_limit(SERVER_UDP_MAX)
    }

    fn run(&self, writer: &mut Writer, query: Held) {
        let Held {
            packet,
            src,
            received,
        } = query;
        let now = Now {
            instant: received,
            uptime: Uptime::now(),
        };
        self.handler.begin_round();
        if self.drained() || process_datagram(&*self.handler, &packet, src, now, writer) {
            let sock = self.socket();
            match sock.as_ref().filter(|_| !self.drained()) {
                Some(sock) => send_or_record(sock, &writer.buf, src),
                None => {
                    FALLBACKS_DROPPED.add(1);
                }
            }
        }
        self.handler.end_round();
    }
}

/// What the kernel would have spent had they stayed unread.
fn fallbacks(
    sock: UdpSocket,
    share: usize,
    handler: Arc<dyn Handler>,
    drain_until: &Arc<OnceLock<Instant>>,
) -> io::Result<Arc<Fallbacks>> {
    let capacity = onetdns_core::udp::receive_buffer(&sock)? / share;
    let spares = Spares::new(sock, handler, drain_until.clone());
    #[cfg(test)]
    if tests::WITHOUT_SPARES.get() {
        return Ok(Pool::without_extras("onetdns-udp-spare", spares, capacity));
    }
    Ok(Pool::new("onetdns-udp-spare", spares, capacity))
}

fn hold(fallbacks: &Arc<Fallbacks>, bytes: usize, make: impl FnOnce() -> Held) {
    let held = match fallbacks.submit_with(bytes, make) {
        Err(Refused::Unserved(make)) => fallbacks
            .hold_with(bytes, make)
            .map(|()| fallbacks.work().owed.store(true, Ordering::Relaxed)),
        held => held,
    };
    if held.is_err() {
        FALLBACKS_DROPPED.add(1);
    }
}

fn answer_or_hold<H: Handler>(
    handler: &H,
    packet: &[u8],
    src: SocketAddr,
    now: Now,
    writer: &mut Writer,
    fallbacks: &Arc<Fallbacks>,
) -> bool {
    on_query(packet, src, writer, |ctx, writer| {
        match handler.handle_wire_local(packet, ctx, writer, now) {
            crate::WireDisposition::Respond => return !writer.buf.is_empty(),
            crate::WireDisposition::Drop => return false,
            crate::WireDisposition::Fallback => {}
        }
        hold(fallbacks, Held::bytes(packet.len()), || Held {
            packet: packet.into(),
            src,
            received: now.instant,
        });
        false
    })
}

/// Answering responses could make two servers answer each other forever.
fn on_query(
    packet: &[u8],
    src: SocketAddr,
    writer: &mut Writer,
    answer: impl FnOnce(&RequestCtx<'_>, &mut Writer) -> bool,
) -> bool {
    writer.clear();
    if packet.len() > MAX_UDP_REQUEST || packet.len() < 12 || packet[2] & 0x80 != 0 {
        return false;
    }
    let ctx = RequestCtx {
        src,
        transport: Transport::Do53Udp,
        raw: Some(packet),
        auth_identity: None,
    };
    onetdns_core::isolation::catch_request(|| answer(&ctx, writer)) == Ok(true)
}

pub fn process_datagram<H: Handler + ?Sized>(
    handler: &H,
    packet: &[u8],
    src: SocketAddr,
    now: Now,
    writer: &mut Writer,
) -> bool {
    on_query(packet, src, writer, |ctx, writer| {
        match handler.handle_wire(packet, ctx, writer, now) {
            crate::WireDisposition::Respond => return !writer.buf.is_empty(),
            crate::WireDisposition::Drop => return false,
            crate::WireDisposition::Fallback => {}
        }
        let Ok(request) = Message::parse(packet) else {
            let Some(response) = handler.handle_unparsable(packet, ctx) else {
                return false;
            };
            return response.try_encode_into(writer).is_ok() && !writer.buf.is_empty();
        };
        let mut out = Datagram::new(&request, writer);
        handler.respond(&request, ctx, now.instant, &mut out)
    })
}

#[cfg(test)]
#[path = "../tests/unit/udp.rs"]
mod tests;
