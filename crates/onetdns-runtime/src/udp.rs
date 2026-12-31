use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, OnceLock, PoisonError, RwLock, RwLockReadGuard};
use std::time::Instant;

use onetdns_core::udp::Receivers;
use onetdns_core::workers::{Pool, Refused, Work};
use onetdns_core::{Counter, Uptime};
use onetdns_proto::{Message, Writer};

use crate::{Datagram, Handler, Now, RequestCtx, Transport, SERVER_UDP_MAX};

mod batch;
#[cfg(unix)]
mod lane;
mod server;

pub use batch::recv_batch_counters;
use batch::send_or_record;
#[cfg(not(unix))]
use batch::Batch;
pub use server::{UdpConfig, UdpServer};

/// RFC 6891's suggested EDNS size.
pub const MAX_UDP_REQUEST: usize = 4096;

const FULL_UDP_BATCH: usize = 32;

const SHARED_UDP_BATCH: usize = 16;

/// One reader that grabs a big batch starves the others on its socket.
fn batch_size_for(readers: usize, cpus: usize) -> usize {
    if readers > cpus.max(1) {
        SHARED_UDP_BATCH
    } else {
        FULL_UDP_BATCH
    }
}

fn batch_size(readers: usize) -> usize {
    let cpus = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1);
    batch_size_for(readers, cpus)
}

#[derive(Default)]
struct Shared {
    receivers: Receivers,
    drain_until: OnceLock<Instant>,
}

/// A lane drives its socket alone: a second would only wake for every datagram.
#[cfg(unix)]
fn readers(sockets: usize, _workers: usize) -> usize {
    sockets
}

/// Every socket gets a reader, or its datagrams would wait forever.
#[cfg(not(unix))]
fn readers(sockets: usize, workers: usize) -> usize {
    crate::sys::worker_count(workers).max(sockets)
}

struct Reader<'a, H> {
    handler: &'a H,
    shutdown: &'a AtomicBool,
    fallbacks: &'a Arc<Fallbacks>,
    batch_size: usize,
}

#[cfg(not(unix))]
impl<H: Handler> Reader<'_, H> {
    fn read(&self) -> bool {
        let spares = self.fallbacks.work();
        let open = spares.read_with(self.shutdown, |sock| {
            let mut batch = Batch::new(self.batch_size);
            while !self.shutdown.load(Ordering::Relaxed) && !spares.owes() {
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
        fallbacks.serve(&mut writer);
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
    shared: Arc<Shared>,
    owed: AtomicBool,
}

impl Spares {
    fn new(sock: UdpSocket, handler: Arc<dyn Handler>, shared: Arc<Shared>) -> Self {
        Self {
            sock: RwLock::new(Some(sock)),
            handler,
            shared,
            owed: AtomicBool::new(false),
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
        let _receiving = self.shared.receivers.enter();
        let open = sock.as_ref().filter(|_| !shutdown.load(Ordering::SeqCst));
        if let Some(sock) = open {
            read(sock);
        }
        open.is_some()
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
        self.shared
            .drain_until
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

/// One for each reader, or all of them would share its lock.
fn fallbacks(
    sock: UdpSocket,
    share: usize,
    handler: Arc<dyn Handler>,
    shared: Arc<Shared>,
) -> io::Result<Arc<Fallbacks>> {
    let capacity = onetdns_core::udp::receive_buffer(&sock)? / share;
    let spares = Spares::new(sock, handler, shared);
    #[cfg(test)]
    if tests::WITHOUT_SPARES.get() {
        return Ok(Pool::without_extras("onetdns-udp-spare", spares, capacity));
    }
    Ok(Pool::new("onetdns-udp-spare", spares, capacity))
}

fn hold(fallbacks: &Arc<Fallbacks>, packet: &[u8], src: SocketAddr, received: Instant) {
    let bytes = Held::bytes(packet.len());
    let make = || Held {
        packet: packet.into(),
        src,
        received,
    };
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

#[cfg(not(unix))]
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
        hold(fallbacks, packet, src, now.instant);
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
