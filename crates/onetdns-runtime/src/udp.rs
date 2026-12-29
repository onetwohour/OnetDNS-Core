//! Do53 UDP workers. Readers answer cache hits and hold the rest for spares, so a query that waits
//! on an upstream never leaves its socket unread. On Linux recvmmsg and sendmmsg move several
//! datagrams per system call; other platforms use a single-datagram loop. Every path resolves
//! through `process_datagram`, so the order of the pre-parse fast paths cannot drift between them.

#[cfg(not(target_os = "linux"))]
use std::io::ErrorKind;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, PoisonError, RwLock, RwLockReadGuard};
#[cfg(not(target_os = "linux"))]
use std::time::Duration;
use std::time::Instant;

use onetdns_core::workers::{Pool, Refused, Work};
use onetdns_proto::{Edns, Message, Writer};

use crate::{Handler, Now, RequestCtx, Transmit, Transport};

/// Only samples are logged to avoid log floods; the total accumulates here.
static SEND_ERRORS: AtomicU64 = AtomicU64::new(0);

static RECV_BATCHES: AtomicU64 = AtomicU64::new(0);

static RECV_DATAGRAMS: AtomicU64 = AtomicU64::new(0);

/// MSG_WAITFORONE wakes on a single datagram, so whether batches actually grow under load can only
/// be measured; an average near 1 means batching saves no system calls. Two additions per batch,
/// not per datagram, cost nothing on the hot path.
#[cfg(target_os = "linux")]
fn note_recv_batch(datagrams: u64) {
    RECV_BATCHES.fetch_add(1, Ordering::Relaxed);
    RECV_DATAGRAMS.fetch_add(datagrams, Ordering::Relaxed);
}

pub fn recv_batch_counters() -> (u64, u64) {
    (
        RECV_BATCHES.load(Ordering::Relaxed),
        RECV_DATAGRAMS.load(Ordering::Relaxed),
    )
}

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

/// What a UDP worker does while its handler resolves through the reactor. Only Unix has one.
pub enum Reactor {
    /// Every query takes the synchronous loop.
    Off,
    /// Runs the reactor loop over its socket.
    #[cfg(unix)]
    Drive,
    /// Resolves the queries the reactor of its socket leaves to the synchronous path. A second
    /// reactor loop over the socket would only wake for every datagram.
    #[cfg(unix)]
    Spare,
}

impl Reactor {
    pub(crate) fn is_spare(&self) -> bool {
        #[cfg(unix)]
        {
            matches!(self, Reactor::Spare)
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
    handler: &Arc<H>,
    drain_until: &Arc<OnceLock<Instant>>,
) -> std::io::Result<(Vec<Reactor>, Vec<Arc<Fallbacks>>)> {
    let reactor = cfg!(unix) && reactor;
    let workers = socks.len();
    let readers = if reactor { sockets } else { workers };
    let share = readers.div_ceil(sockets);
    let queues = socks
        .into_iter()
        .take(readers)
        .map(|sock| fallbacks(sock, share, handler.clone(), drain_until))
        .collect::<std::io::Result<_>>()?;
    #[cfg(unix)]
    let role = |i| match (reactor, i < sockets) {
        (false, _) => Reactor::Off,
        (true, true) => Reactor::Drive,
        (true, false) => Reactor::Spare,
    };
    #[cfg(not(unix))]
    let role = |_| Reactor::Off;
    Ok(((0..workers).map(role).collect(), queues))
}

/// In a reactor server the worker switches loops whenever the handler's answer changes. That
/// answer changes when the config is replaced, so reading it once at thread start would keep
/// queries away from a reactor enabled later. A spare with nothing to resolve waits without a
/// period: the reactor loop wakes it when it stops, and so does the server's stop.
///
/// Every worker reads through its queue's handle on the socket, and resolves what it held for
/// itself only after letting go of it, so the stop takes the socket back at the drain deadline
/// from any worker still resolving.
pub fn worker<H: Handler>(
    handler: Arc<H>,
    shutdown: Arc<AtomicBool>,
    batch_size: usize,
    reactor: Reactor,
    fallbacks: Arc<Fallbacks>,
) {
    let handler = handler.as_ref();
    let spares = fallbacks.work();
    #[cfg(unix)]
    if !matches!(reactor, Reactor::Off) {
        while !shutdown.load(Ordering::Relaxed) {
            let open = if !handler.reactor_active() {
                spares.read_with(&shutdown, |sock| {
                    read(sock, handler, &shutdown, batch_size, &fallbacks, || {
                        handler.reactor_active()
                    });
                })
            } else if matches!(reactor, Reactor::Drive) {
                let open = spares.read_with(&shutdown, |sock| {
                    reactor_worker(sock, handler, &shutdown, &fallbacks);
                });
                // So the spares see at once that the reactor loop stopped.
                fallbacks.wake();
                open
            } else {
                let mut writer = spares.local();
                fallbacks.serve(&mut writer, || {
                    !shutdown.load(Ordering::Relaxed) && handler.reactor_active()
                });
                true
            };
            if !open {
                return;
            }
            serve_owed(&fallbacks);
        }
        return;
    }
    let _ = reactor;
    while spares.read_with(&shutdown, |sock| {
        read(sock, handler, &shutdown, batch_size, &fallbacks, || false);
    }) {
        serve_owed(&fallbacks);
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

static FALLBACKS_DROPPED: AtomicU64 = AtomicU64::new(0);

/// UDP queries dropped because every spare of their reader was busy and its queue was full, or
/// because the drain deadline at shutdown passed while they waited for a spare or were resolved.
pub fn fallbacks_dropped() -> u64 {
    FALLBACKS_DROPPED.load(Ordering::Relaxed)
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

    /// When what the socket still holds at shutdown stops being answered.
    #[cfg(unix)]
    fn drain_deadline(&self) -> Instant {
        self.drain_until
            .get()
            .copied()
            .unwrap_or_else(|| Instant::now() + onetdns_core::udp::DRAIN_LIMIT)
    }

    fn drained(&self) -> bool {
        self.drain_until
            .get()
            .is_some_and(|until| Instant::now() >= *until)
    }

    /// Resolves a held query as the synchronous loop does. True when `writer` holds an answer to
    /// send; one the drain deadline passes, before or while it is resolved, is dropped.
    fn answer<H: Handler + ?Sized>(
        &self,
        handler: &H,
        packet: &[u8],
        src: std::net::SocketAddr,
        now: Now,
        writer: &mut Writer,
    ) -> bool {
        if !self.drained() && !process_datagram(handler, packet, src, now, writer) {
            return false;
        }
        if self.drained() {
            FALLBACKS_DROPPED.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        true
    }
}

pub(crate) struct Fallback {
    packet: Box<[u8]>,
    src: std::net::SocketAddr,
}

impl Fallback {
    fn bytes(packet: usize) -> usize {
        packet + std::mem::size_of::<Self>()
    }
}

impl Work for Spares {
    type Job = Fallback;
    type Local = Writer;

    fn local(&self) -> Writer {
        Writer::with_limit(SERVER_UDP_MAX)
    }

    fn run(&self, writer: &mut Writer, query: Fallback) {
        let handler = self.handler.as_ref();
        handler.begin_round();
        if self.answer(handler, &query.packet, query.src, Now::read(), writer) {
            let sock = self.socket();
            match sock.as_ref().filter(|_| !self.drained()) {
                Some(sock) => send_or_record(sock, &writer.buf, query.src),
                None => {
                    FALLBACKS_DROPPED.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        handler.end_round();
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
) -> std::io::Result<Arc<Fallbacks>> {
    let capacity = onetdns_core::udp::receive_buffer(&sock)? / share;
    let spares = Spares::new(sock, handler, drain_until.clone());
    #[cfg(test)]
    if tests::WITHOUT_SPARES.get() {
        return Ok(Pool::without_extras("onetdns-udp-spare", spares, capacity));
    }
    Ok(Pool::new("onetdns-udp-spare", spares, capacity))
}

/// Reads the socket until `leave` returns true, or a query waits that the worker held for itself.
fn read<H: Handler>(
    sock: &UdpSocket,
    handler: &H,
    shutdown: &AtomicBool,
    batch_size: usize,
    fallbacks: &Arc<Fallbacks>,
    leave: impl Fn() -> bool,
) {
    let leave = || leave() || fallbacks.work().owed.load(Ordering::Relaxed);
    #[cfg(target_os = "linux")]
    batch::worker(sock, handler, shutdown, batch_size, fallbacks, leave);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = batch_size;
        single_worker(sock, handler, shutdown, fallbacks, leave);
    }
}

/// One datagram a reader received. Contains a panic as `process_datagram` does. True when `writer`
/// holds a response to send.
fn read_datagram<H: Handler>(
    handler: &H,
    packet: &[u8],
    src: std::net::SocketAddr,
    now: Now,
    writer: &mut Writer,
    fallbacks: &Arc<Fallbacks>,
) -> bool {
    writer.clear();
    if packet.len() > MAX_UDP_REQUEST || packet.len() < 12 || packet[2] & 0x80 != 0 {
        return false;
    }
    let handled = onetdns_core::isolation::catch_request(|| {
        let ctx = RequestCtx {
            src,
            transport: Transport::Do53Udp,
            raw: Some(packet),
            auth_identity: None,
        };
        answer_or_hold(handler, packet, &ctx, now, writer, fallbacks)
    });
    handled == Ok(true)
}

/// Answers what waits on no upstream and holds the rest for a spare: resolving it here would leave
/// the socket unread while it waits. With no spare to take it, holds it for this worker, which
/// resolves it once it has let go of the socket ([`serve_owed`]).
fn answer_or_hold<H: Handler>(
    handler: &H,
    packet: &[u8],
    ctx: &RequestCtx<'_>,
    now: Now,
    writer: &mut Writer,
    fallbacks: &Arc<Fallbacks>,
) -> bool {
    writer.clear();
    match handler.handle_udp_wire_local(packet, ctx, writer, now) {
        crate::WireDisposition::Respond => return !writer.buf.is_empty(),
        crate::WireDisposition::Drop => return false,
        crate::WireDisposition::Fallback => {}
    }
    let bytes = Fallback::bytes(packet.len());
    let held = match fallbacks.submit_with(bytes, || Fallback {
        packet: packet.into(),
        src: ctx.src,
    }) {
        Err(Refused::Unserved(query)) => fallbacks
            .hold_with(bytes, query)
            .map(|()| fallbacks.work().owed.store(true, Ordering::Relaxed)),
        held => held,
    };
    if held.is_err() {
        FALLBACKS_DROPPED.fetch_add(1, Ordering::Relaxed);
    }
    false
}

#[cfg(not(target_os = "linux"))]
const RECV_ERROR_PAUSE: Duration = Duration::from_millis(10);

/// Checks the shutdown flag and `leave` after every receive. Unix wakes up on the receive timeout;
/// Windows wakes on the datagram the server sends at shutdown.
#[cfg(not(target_os = "linux"))]
fn single_worker<H: Handler>(
    sock: &UdpSocket,
    handler: &H,
    shutdown: &AtomicBool,
    fallbacks: &Arc<Fallbacks>,
    leave: impl Fn() -> bool,
) {
    let mut recv = [0u8; MAX_UDP_REQUEST + 1];
    let mut writer = Writer::with_limit(SERVER_UDP_MAX);

    while !shutdown.load(Ordering::Relaxed) && !leave() {
        let (n, src) = match sock.recv_from(&mut recv) {
            Ok(v) => v,

            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,

            Err(error) => {
                record_recv_error(&error);
                // An ICMP report about an earlier answer ends with that call; any other error may
                // repeat on every call, as on a socket closed under the loop, so pause first.
                if !matches!(
                    error.kind(),
                    ErrorKind::ConnectionReset | ErrorKind::ConnectionRefused
                ) {
                    std::thread::sleep(RECV_ERROR_PAUSE);
                }
                continue;
            }
        };
        if n > MAX_UDP_REQUEST {
            continue;
        }

        handler.begin_round();
        if read_datagram(
            handler,
            &recv[..n],
            src,
            Now::read(),
            &mut writer,
            fallbacks,
        ) {
            if let Err(error) = sock.send_to(&writer.buf, src) {
                record_send_error(src, writer.buf.len(), &error);
            }
        }
        handler.end_round();
    }
}

/// The wire fast path runs before parsing: sending cache hits without parsing is why it exists.
/// Packets with the response bit set are dropped at once, or two servers could answer each other's
/// responses forever. Each packet runs inside a fault isolation boundary, so a panic from crafted
/// input does not kill the worker. Returns true when `writer` holds a response to send.
pub fn process_datagram<H: Handler + ?Sized>(
    handler: &H,
    packet: &[u8],
    src: std::net::SocketAddr,
    now: Now,
    writer: &mut Writer,
) -> bool {
    writer.clear();
    if packet.len() > MAX_UDP_REQUEST {
        return false;
    }
    let handled = onetdns_core::isolation::catch_request(|| {
        if packet.len() < 12 || packet[2] & 0x80 != 0 {
            return false;
        }

        let ctx = RequestCtx {
            src,
            transport: Transport::Do53Udp,
            raw: Some(packet),
            auth_identity: None,
        };

        match handler.handle_udp_wire(packet, &ctx, writer, now) {
            crate::WireDisposition::Respond => return !writer.buf.is_empty(),
            crate::WireDisposition::Drop => return false,
            crate::WireDisposition::Fallback => {}
        }

        let request = match Message::parse(packet) {
            Ok(m) => m,
            Err(_) => {
                let Some(response) = handler.handle_unparsable(packet, &ctx) else {
                    return false;
                };
                return response.try_encode_into(writer).is_ok() && !writer.buf.is_empty();
            }
        };
        handler.respond(&request, &ctx, &mut Datagram::new(&request, writer))
    });
    handled == Ok(true)
}

/// Polls the listener and the upstream exchanges in progress in one loop. A new query is answered
/// at once on a cache hit and otherwise submitted, and the loop moves on; unlike the blocking
/// worker, the thread never stalls on upstream. A query the reactor cannot take goes to
/// `fallbacks`. Returns when the handler turns the reactor off.
///
/// At most 64 queries are accepted per round, or polling of submitted exchanges would keep
/// slipping. While the reactor has no free slot the listener is not polled: the queries left
/// queued would end every poll at once, and the loop would spin on a core other workers share.
///
/// Receives and sends do not block, but the socket itself stays blocking: its mode is shared by
/// every handle to it, including the synchronous workers and a process the socket was handed to.
#[cfg(unix)]
fn reactor_worker<H: Handler>(
    sock: &UdpSocket,
    handler: &H,
    shutdown: &AtomicBool,
    fallbacks: &Arc<Fallbacks>,
) {
    use std::os::fd::AsRawFd;
    let listener_fd = sock.as_raw_fd();
    let mut recv = [0u8; MAX_UDP_REQUEST + 1];
    let mut writer = Writer::with_limit(SERVER_UDP_MAX);
    let mut fds: Vec<libc::pollfd> = Vec::new();
    let mut map: Vec<usize> = Vec::new();
    let mut outq: Vec<(std::net::SocketAddr, Vec<u8>)> = Vec::new();

    while !shutdown.load(Ordering::Relaxed) {
        if !handler.reactor_active() || fallbacks.work().owed.load(Ordering::Relaxed) {
            return;
        }
        fds.clear();
        map.clear();
        // poll skips a negative descriptor.
        fds.push(libc::pollfd {
            fd: if handler.reactor_has_capacity() {
                listener_fd
            } else {
                -1
            },
            events: libc::POLLIN,
            revents: 0,
        });
        handler.reactor_collect(&mut fds, &mut map);

        let now = Instant::now();

        let timeout = handler.reactor_deadline_ms(now).clamp(1, 500);
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
        let now = Now::read();

        handler.begin_round();
        if rc > 0 && fds[0].revents & libc::POLLIN != 0 {
            for _ in 0..64 {
                if !handler.reactor_has_capacity() {
                    break;
                }
                let (n, src) = match recv_from_now(sock, &mut recv) {
                    Ok(v) => v,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) => {
                        record_recv_error(&error);
                        break;
                    }
                };
                if n > MAX_UDP_REQUEST {
                    continue;
                }
                let packet = &recv[..n];

                if packet.len() < 12 || packet[2] & 0x80 != 0 {
                    continue;
                }
                if reactor_datagram(handler, packet, src, now, &mut writer, fallbacks) {
                    send_or_record(sock, &writer.buf, src);
                }
            }
        }

        let ready = (rc > 0).then_some((&fds[..], 1, &map[..]));
        reactor_advance(handler, ready, now.instant, &mut outq);
        for (dst, wire) in outq.drain(..) {
            send_or_record(sock, &wire, dst);
        }
        handler.end_round();
    }

    let drain_until = fallbacks.work().drain_deadline();
    while handler.reactor_busy() && Instant::now() < drain_until {
        fds.clear();
        map.clear();
        handler.reactor_collect(&mut fds, &mut map);
        let now = Instant::now();
        let remaining = (drain_until - now).as_millis() as i32;
        let timeout = handler
            .reactor_deadline_ms(now)
            .clamp(1, 50)
            .min(remaining.max(1));
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
        let ready = (rc > 0).then_some((&fds[..], 0, &map[..]));
        reactor_advance(handler, ready, Instant::now(), &mut outq);
        for (dst, wire) in outq.drain(..) {
            send_or_record(sock, &wire, dst);
        }
    }
}

/// Completes the exchanges the poll found ready when `ready` carries its results, then runs retries
/// and timeouts. Upstream replies are outside input, so a panic one raises ends only this pass.
#[cfg(unix)]
fn reactor_advance<H: Handler>(
    handler: &H,
    ready: Option<(&[libc::pollfd], usize, &[usize])>,
    now: Instant,
    out: &mut Vec<(std::net::SocketAddr, Vec<u8>)>,
) {
    let _ = onetdns_core::isolation::catch_request(|| {
        if let Some((fds, base, map)) = ready {
            handler.reactor_pump(fds, base, map, now, out);
        }
        handler.reactor_tick(now, out);
    });
}

/// One datagram of the reactor loop: answered from the cache, handed to the reactor, or answered or
/// held as any reader does. Contains a panic as `process_datagram` does, since one loop serves the
/// whole socket. True when `writer` holds a response to send.
#[cfg(unix)]
fn reactor_datagram<H: Handler>(
    handler: &H,
    packet: &[u8],
    src: std::net::SocketAddr,
    now: Now,
    writer: &mut Writer,
    fallbacks: &Arc<Fallbacks>,
) -> bool {
    let handled = onetdns_core::isolation::catch_request(|| {
        let ctx = RequestCtx {
            src,
            transport: Transport::Do53Udp,
            raw: Some(packet),
            auth_identity: None,
        };
        writer.clear();
        match handler.handle_udp_wire_hit(packet, &ctx, writer, now) {
            crate::WireDisposition::Respond => return !writer.buf.is_empty(),
            crate::WireDisposition::Drop => return false,
            crate::WireDisposition::Fallback => {}
        }
        writer.clear();
        match handler.reactor_submit(packet, &ctx, writer, now.instant) {
            crate::ReactorDisposition::Respond => !writer.buf.is_empty(),
            crate::ReactorDisposition::Drop | crate::ReactorDisposition::Submitted => false,
            crate::ReactorDisposition::Fallback => {
                answer_or_hold(handler, packet, &ctx, now, writer, fallbacks)
            }
        }
    });
    handled == Ok(true)
}

#[cfg(unix)]
fn decode_sockaddr(storage: &libc::sockaddr_storage) -> Option<std::net::SocketAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    match libc::c_int::from(storage.ss_family) {
        libc::AF_INET => {
            // SAFETY: ss_family says the storage holds a sockaddr_in.
            let v4 = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
            Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr))),
                u16::from_be(v4.sin_port),
            ))
        }
        libc::AF_INET6 => {
            // SAFETY: ss_family says the storage holds a sockaddr_in6.
            let v6 = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
            Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                Ipv6Addr::from(v6.sin6_addr.s6_addr),
                u16::from_be(v6.sin6_port),
                v6.sin6_flowinfo,
                v6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

/// Logs only every power-of-two failure: an unreachable client sending many queries would otherwise
/// turn logging into load.
fn record_send_error(src: std::net::SocketAddr, bytes: usize, error: &std::io::Error) {
    let count = SEND_ERRORS.fetch_add(1, Ordering::Relaxed) + 1;

    if count.is_power_of_two() {
        onetdns_core::warn!(
            event = "dns.udp_response_send_failed",
            client = %src,
            bytes,
            %error,
            count,
            "Could not send UDP DNS response"
        );
    }
}

/// Waits for room in a full send buffer: an answer dropped there costs the client a timeout.
fn send_or_record(sock: &UdpSocket, wire: &[u8], dst: std::net::SocketAddr) {
    if let Err(error) = sock.send_to(wire, dst) {
        record_send_error(dst, wire.len(), &error);
    }
}

/// `recv_from` that fails with `WouldBlock` instead of waiting, without making the socket
/// non-blocking.
#[cfg(unix)]
fn recv_from_now(
    sock: &UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, std::net::SocketAddr)> {
    use std::os::fd::AsRawFd;
    // SAFETY: all-zero bytes are a valid sockaddr_storage.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: `buf` and `storage` outlive the call and their sizes are passed with them.
    let n = unsafe {
        libc::recvfrom(
            sock.as_raw_fd(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            libc::MSG_DONTWAIT,
            (&mut storage as *mut libc::sockaddr_storage).cast(),
            &mut len,
        )
    };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let src = decode_sockaddr(&storage)
        .ok_or_else(|| std::io::Error::other("datagram from an address that is not IP"))?;
    Ok((n as usize, src))
}

/// A socket broken for good would leave this loop spinning; logging every power-of-two failure
/// reports that without the log becoming load.
fn record_recv_error(error: &std::io::Error) {
    use std::io::ErrorKind;
    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {
        return;
    }
    static RECV_ERRORS: AtomicU64 = AtomicU64::new(0);
    let count = RECV_ERRORS.fetch_add(1, Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        onetdns_core::warn!(event = "dns.udp_recv_failed", %error, count, "Failed to receive UDP query");
    }
}

/// recvmmsg and sendmmsg handle several datagrams per system call. System calls per query dominate
/// throughput, so the gain grows with load. Buffers and header arrays are allocated once outside
/// the loop and reused; rebuilding them per batch would spend the gain on allocation.
#[cfg(target_os = "linux")]
mod batch {
    use super::*;
    use std::net::UdpSocket;
    use std::os::unix::io::AsRawFd;
    use std::sync::atomic::{AtomicBool, Ordering};

    const RECV_BUF: usize = MAX_UDP_REQUEST;

    /// Checks the shutdown flag and `leave` after every batch is sent. MSG_WAITFORONE wakes on a
    /// single datagram, so latency does not grow when idle while batches grow under load.
    #[expect(clippy::too_many_lines)]
    pub(super) fn worker<H: Handler>(
        sock: &UdpSocket,
        handler: &H,
        shutdown: &AtomicBool,
        batch_size: usize,
        fallbacks: &Arc<Fallbacks>,
        leave: impl Fn() -> bool,
    ) {
        debug_assert!(matches!(batch_size, SHARED_UDP_BATCH | FULL_UDP_BATCH));
        let fd = sock.as_raw_fd();
        let mut recv_bufs: Vec<Vec<u8>> = (0..batch_size).map(|_| vec![0u8; RECV_BUF]).collect();
        let mut names: Vec<libc::sockaddr_storage> = (0..batch_size)
            .map(|_| unsafe { std::mem::zeroed() })
            .collect();
        let mut recv_iovs: Vec<libc::iovec> = recv_bufs
            .iter_mut()
            .map(|buf| libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            })
            .collect();
        let mut recv_hdrs: Vec<libc::mmsghdr> = (0..batch_size)
            .map(|slot| {
                let mut hdr: libc::mmsghdr = unsafe { std::mem::zeroed() };
                hdr.msg_hdr.msg_name = (&mut names[slot] as *mut libc::sockaddr_storage).cast();
                hdr.msg_hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as u32;
                hdr.msg_hdr.msg_iov = &mut recv_iovs[slot];
                hdr.msg_hdr.msg_iovlen = 1;
                hdr
            })
            .collect();
        let mut writers: Vec<Writer> = (0..batch_size)
            .map(|_| Writer::with_limit(SERVER_UDP_MAX))
            .collect();
        let mut send_iovs: Vec<libc::iovec> = (0..batch_size)
            .map(|_| libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            })
            .collect();
        let mut send_hdrs: Vec<libc::mmsghdr> = (0..batch_size)
            .map(|_| unsafe { std::mem::zeroed() })
            .collect();
        while !shutdown.load(Ordering::Relaxed) && !leave() {
            for hdr in &mut recv_hdrs {
                hdr.msg_hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as u32;
                hdr.msg_hdr.msg_flags = 0;
            }
            // SAFETY: the headers point at buffers and address storage that live for the whole
            // loop, and the slot count never exceeds the array length.
            let received = unsafe {
                libc::recvmmsg(
                    fd,
                    recv_hdrs.as_mut_ptr(),
                    batch_size as libc::c_uint,
                    libc::MSG_WAITFORONE as _,
                    std::ptr::null_mut(),
                )
            };
            if received <= 0 {
                continue;
            }
            super::note_recv_batch(received as u64);

            let mut out = 0usize;

            handler.begin_round();
            let batch_now = Now::read();
            for slot in 0..received as usize {
                if received_message_is_truncated(recv_hdrs[slot].msg_hdr.msg_flags) {
                    continue;
                }
                let len = (recv_hdrs[slot].msg_len as usize).min(RECV_BUF);
                let Some(src) = decode_sockaddr(&names[slot]) else {
                    continue;
                };
                let writer = &mut writers[out];
                let packet = &recv_bufs[slot][..len];
                if !read_datagram(handler, packet, src, batch_now, writer, fallbacks) {
                    continue;
                }
                send_iovs[out].iov_base = writer.buf.as_mut_ptr().cast();
                send_iovs[out].iov_len = writer.buf.len();
                send_hdrs[out].msg_hdr.msg_name =
                    (&mut names[slot] as *mut libc::sockaddr_storage).cast();
                send_hdrs[out].msg_hdr.msg_namelen = recv_hdrs[slot].msg_hdr.msg_namelen;
                send_hdrs[out].msg_hdr.msg_iov = &mut send_iovs[out];
                send_hdrs[out].msg_hdr.msg_iovlen = 1;
                out += 1;
            }

            let mut sent = 0usize;
            while sent < out {
                // SAFETY: the first `out` headers point at live writer buffers and names.
                let r = unsafe {
                    libc::sendmmsg(
                        fd,
                        send_hdrs[sent..].as_mut_ptr(),
                        (out - sent) as libc::c_uint,
                        0,
                    )
                };
                if r > 0 {
                    sent += r as usize;
                    continue;
                }
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }

                // SAFETY: msg_name was set to a live entry of `names` above.
                let storage = unsafe {
                    &*(send_hdrs[sent].msg_hdr.msg_name as *const libc::sockaddr_storage)
                };
                if let Some(dst) = decode_sockaddr(storage) {
                    record_send_error(dst, send_iovs[sent].iov_len, &error);
                }
                sent += 1;
            }
            handler.end_round();
        }
    }

    /// A truncated query must not be answered: parsed without its tail, it would be a query the
    /// client never sent.
    pub(super) fn received_message_is_truncated(flags: libc::c_int) -> bool {
        flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
    }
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
mod tests;
