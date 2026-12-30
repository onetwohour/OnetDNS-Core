//! Do53 UDP workers. A reader answers what waits on no upstream and leaves the rest to spares, or
//! to the lane it drives, so its socket never goes unread. The synchronous paths resolve through
//! `process_datagram`, so the order of the pre-parse fast paths cannot drift between them.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, OnceLock, PoisonError, RwLock, RwLockReadGuard};
use std::time::{Duration, Instant};

use onetdns_core::workers::{Pool, Refused, Work};
use onetdns_core::{Counter, Uptime};
use onetdns_proto::{Edns, Message, Writer};

use crate::{Handler, Now, RequestCtx, Transmit, Transport};

mod batch;
#[cfg(unix)]
mod lane;

pub use batch::recv_batch_counters;
use batch::{send_or_record, Batch};

/// Largest UDP response this server sends, whatever size the client offers.
pub const SERVER_UDP_MAX: usize = onetdns_proto::UNFRAGMENTED_UDP_PAYLOAD as usize;

/// RFC 1035 limit for queries without EDNS. A larger answer must be truncated with TC set; a path
/// that ignores this sends answers the client cannot receive.
pub const NON_EDNS_UDP_MAX: usize = 512;

/// The EDNS UDP size RFC 6891 suggests advertising. Larger datagrams are dropped unparsed, so this
/// server never advertises a larger one.
pub const MAX_UDP_REQUEST: usize = 4096;

const FULL_UDP_BATCH: usize = 32;

const SHARED_UDP_BATCH: usize = 16;

/// Smaller batches when workers share a socket: one worker grabbing a big batch starves the others
/// reading it and piles latency on one side.
fn batch_size_for(workers: usize, cpus: usize) -> usize {
    if workers > cpus.max(1) {
        SHARED_UDP_BATCH
    } else {
        FULL_UDP_BATCH
    }
}

pub(crate) fn worker_batch_size(workers: usize) -> usize {
    let cpus = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1);
    batch_size_for(workers, cpus)
}

/// What a UDP worker does. Only Unix has lanes.
pub(crate) enum Role {
    /// Reads the socket, and leaves what waits on an upstream to spares.
    Read,
    /// While the handler resolves through the reactor, drives the lane of the socket; otherwise
    /// reads.
    #[cfg(unix)]
    Drive(lane::Post),
    /// While the handler resolves through the reactor, resolves what the lane of the socket leaves
    /// to the synchronous path; otherwise reads. A second lane on the socket would only wake for
    /// every datagram.
    #[cfg(unix)]
    Spare,
}

impl Role {
    pub(crate) fn is_spare(&self) -> bool {
        #[cfg(unix)]
        {
            matches!(self, Role::Spare)
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
}

/// One role for each handle in `socks`, dealt round-robin over the `sockets` distinct sockets as
/// `sys::fan_out_udp` deals them, and the queues worker `i` takes as `queues[i % queues.len()]`.
/// While a reactor runs only the first worker on a socket reads it, and the others are its spares;
/// otherwise every worker reads. Each reader holds into a queue of its own, so readers share no
/// lock, and the queues of a socket split its receive buffer. The queues keep the handles their
/// workers read through and close the rest.
pub(crate) fn roles<H: Handler>(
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

/// Serves until the server stops. A worker of a reactor server changes what it does whenever the
/// handler's answer changes, as it does when the config is replaced: asked once at thread start, it
/// would keep queries away from a reactor enabled later. A spare with nothing to resolve waits
/// without a period: the lane's worker wakes it when the lane ends, and so does the server's stop.
///
/// Every worker reads through its queue's handle on the socket, and resolves what it held for
/// itself only after letting go of it, so the stop takes the socket back at the drain deadline
/// from any worker still resolving.
pub(crate) fn worker<H: Handler>(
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
    /// Reads the socket until `leave` returns true or the worker held a query for itself, which it
    /// then resolves. False once the server has stopped.
    ///
    /// Asks between batches: Unix wakes on the socket's receive timeout, Windows on the datagram a
    /// stopping server sends.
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

/// Resolves what a worker held for itself while no spare could take it, without a handle on the
/// socket, so a stop leaves it at the drain deadline as it leaves a spare.
fn serve_owed(fallbacks: &Fallbacks) {
    if fallbacks.work().owed.swap(false, Ordering::Relaxed) {
        let mut writer = fallbacks.work().local();
        fallbacks.serve(&mut writer, || false);
    }
}

static FALLBACKS_DROPPED: LazyLock<Counter> = LazyLock::new(Counter::default);

/// UDP queries dropped because the queue they waited in was full, for a spare of their reader or
/// for room in its lane, or because the drain deadline at shutdown passed while they waited or were
/// resolved.
pub fn fallbacks_dropped() -> u64 {
    FALLBACKS_DROPPED.total()
}

/// The queries a reader leaves to the synchronous path until a spare takes them. The synchronous
/// path may wait on an upstream, and a reader that waited along would leave its socket unread. The
/// spares are the socket's other workers while its reactor runs, threads the pool starts while none
/// is free, and the reader itself, once it has let go of the socket, while the pool can start none.
pub(crate) type Fallbacks = Pool<Spares>;

/// What the spares of a reader do with the queries it held: resolve each as the synchronous loop
/// does, and answer through the reader's socket.
pub(crate) struct Spares {
    /// Taken back at the drain deadline: a spare still resolving then must not keep the port, or a
    /// listener opened on it next could not bind it or would share its datagrams with it.
    sock: RwLock<Option<UdpSocket>>,
    handler: Arc<dyn Handler>,
    /// Set by the server's stop, the same for every queue; what is held or answered past it is
    /// dropped.
    drain_until: Arc<OnceLock<Instant>>,
    /// Queries wait that were held while no thread served the queue, for a worker to resolve.
    owed: AtomicBool,
    /// The workers reading the socket, which a stop wakes where a receive has no timeout.
    readers: AtomicUsize,
}

impl Spares {
    pub(crate) fn new(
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

    /// Runs `read` on the socket unless the stop has begun or taken the handle back, when this
    /// returns false. Counted among the readers meanwhile.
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

    pub(crate) fn readers(&self) -> usize {
        self.readers.load(Ordering::SeqCst)
    }

    /// Closes this queue's handle on the socket, once the spares that will still answer are done.
    pub(crate) fn release(&self) {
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

pub(crate) struct Held {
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

    /// Resolves a held query as the synchronous loop does. One the drain deadline passes, before or
    /// while it is resolved, is dropped.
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

/// The queue of a reader of `sock`, one of `share` that split the socket's receive buffer: the
/// memory the kernel would have spent on the datagrams it holds had they stayed unread, so a full
/// queue drops what arrives as a full buffer would.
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

/// Holds the query of `bytes` that `make` builds for a spare. With no spare to take it, holds it
/// for this worker, which resolves it once it has let go of the socket ([`serve_owed`]).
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

/// Answers what waits on no upstream and holds the rest for a spare: resolving it here would leave
/// the socket unread while it waits. True when `writer` holds a response to send.
fn answer_or_hold<H: Handler>(
    handler: &H,
    packet: &[u8],
    src: SocketAddr,
    now: Now,
    writer: &mut Writer,
    fallbacks: &Arc<Fallbacks>,
) -> bool {
    on_query(packet, src, writer, |ctx, writer| {
        match handler.handle_udp_wire_local(packet, ctx, writer, now) {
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

/// Hands `answer` a datagram that can be a query. One with the response bit set is dropped, or two
/// servers could answer each other's responses forever. A panic from crafted input ends only its
/// query. Returns true when `writer` holds a response to send.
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

/// Resolves a datagram on this thread. The wire fast path runs before parsing: sending cache hits
/// without parsing is why it exists. Returns true when `writer` holds a response to send.
pub fn process_datagram<H: Handler + ?Sized>(
    handler: &H,
    packet: &[u8],
    src: SocketAddr,
    now: Now,
    writer: &mut Writer,
) -> bool {
    on_query(packet, src, writer, |ctx, writer| {
        match handler.handle_udp_wire(packet, ctx, writer, now) {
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

/// A response that goes out as one datagram, cut to fit its limit.
pub struct Datagram<'a> {
    request: &'a Message,
    writer: &'a mut Writer,
    limit: usize,
}

impl<'a> Datagram<'a> {
    /// Within the size the request negotiated.
    pub fn new(request: &'a Message, writer: &'a mut Writer) -> Self {
        Self::within(request, writer, max_udp(request))
    }

    /// Within `limit`: DNSCrypt limits by the query packet length, not the negotiated EDNS size.
    pub fn within(request: &'a Message, writer: &'a mut Writer, limit: usize) -> Self {
        Datagram {
            request,
            writer,
            limit,
        }
    }
}

impl Transmit for Datagram<'_> {
    fn send(&mut self, response: &Message) -> Option<&[u8]> {
        Some(encode_within(
            self.request,
            response,
            self.writer,
            self.limit,
        ))
    }
}

/// Steps down a ladder: full, truncated with TC, without the additional section, without the
/// question. The last resort is a minimal SERVFAIL, so encoding always succeeds. Public because the
/// wire fast path reuses the same ladder; different truncation rules would give the same query
/// different response sizes by path. Returns `writer.buf`, never larger than the negotiated limit.
pub fn encode_limited<'w>(
    request: &Message,
    response: &Message,
    writer: &'w mut Writer,
) -> &'w [u8] {
    encode_within(request, response, writer, max_udp(request))
}

/// `encode_limited` within `limit` rather than the size the request negotiated: DNSCrypt limits an
/// answer by its query packet.
pub fn encode_within<'w>(
    request: &Message,
    response: &Message,
    writer: &'w mut Writer,
    limit: usize,
) -> &'w [u8] {
    if !encode_response(response, writer) || writer.buf.len() > limit {
        encode_cut(request, response, writer, limit);
    }
    debug_assert!(writer.buf.len() <= limit);
    &writer.buf
}

/// The rungs below the full response.
fn encode_cut(request: &Message, response: &Message, writer: &mut Writer, limit: usize) {
    let mut response = truncated(request, response);
    if encode_response(&response, writer) && writer.buf.len() <= limit {
        return;
    }

    response.additionals.clear();
    if encode_response(&response, writer) && writer.buf.len() <= limit {
        return;
    }

    response.questions.clear();
    if !encode_response(&response, writer) {
        let encoded = encode_response(
            &crate::encoding_failure_response(request, &response),
            writer,
        );
        debug_assert!(encoded, "The fixed minimal SERVFAIL must always encode");
    }
}

fn encode_response(response: &Message, writer: &mut Writer) -> bool {
    writer.clear();
    response.try_encode_into(writer).is_ok()
}

/// The size a Do53 request negotiated: 512 without EDNS. A larger size the client advertises is
/// capped at the server limit: large responses fragment and get lost on the path, and raise the
/// amplification factor.
pub fn max_udp(req: &Message) -> usize {
    req.opt()
        .and_then(Edns::from_record)
        .map(|e| usize::from(e.udp_payload.max(NON_EDNS_UDP_MAX as u16)).min(SERVER_UDP_MAX))
        .unwrap_or(NON_EDNS_UDP_MAX)
}

/// Sets TC so the client retries over TCP. Header flags and rcode come from the original response:
/// truncation is a size issue, not a different verdict, so the retry must not see another outcome.
fn truncated(req: &Message, original: &Message) -> Message {
    let mut m = Message::default();
    m.header.id = req.header.id;
    m.header.response = true;
    m.header.opcode = req.header.opcode;
    m.header.authoritative = original.header.authoritative;
    m.header.recursion_desired = req.header.recursion_desired;
    m.header.recursion_available = original.header.recursion_available;
    m.header.authentic_data = original.header.authentic_data;
    m.header.checking_disabled = req.header.checking_disabled;
    m.header.rcode = original.header.rcode;
    m.header.truncated = true;
    m.questions = req.questions.clone();
    if let Some(opt) = original.opt() {
        m.additionals.push(opt.clone());
    }
    m
}

#[cfg(test)]
#[path = "../tests/unit/udp.rs"]
mod tests;
