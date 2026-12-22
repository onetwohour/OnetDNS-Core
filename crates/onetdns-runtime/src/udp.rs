//! Do53 UDP workers. On Linux recvmmsg and sendmmsg move several datagrams per system call; other
//! platforms use a single-datagram loop. Both share `process_datagram`, so the order of the
//! pre-parse fast paths cannot drift between them.

#[cfg(not(target_os = "linux"))]
use std::io::ErrorKind;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
#[cfg(unix)]
use std::time::Instant;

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
    Drive(Arc<Fallbacks>),
    /// Resolves the queries the reactor of its socket leaves to the synchronous path. A second
    /// reactor loop over the socket would only wake for every datagram.
    #[cfg(unix)]
    Spare(Arc<Fallbacks>),
}

/// One role for each handle in `socks`, dealt round-robin over the `sockets` distinct sockets as
/// `sys::fan_out_udp` deals them. The first worker on a socket drives its reactor and the others
/// are its spares.
pub(crate) fn roles(
    socks: &[UdpSocket],
    sockets: usize,
    reactor: bool,
) -> std::io::Result<Vec<Reactor>> {
    #[cfg(unix)]
    if reactor {
        let mut queues = Vec::with_capacity(sockets);
        for (first, sock) in socks.iter().take(sockets).enumerate() {
            let spares = (socks.len() - first - 1) / sockets;
            queues.push(Arc::new(Fallbacks::new(spares, receive_buffer(sock)?)));
        }
        let role = |i: usize| {
            let queue = queues[i % sockets].clone();
            if i < sockets {
                Reactor::Drive(queue)
            } else {
                Reactor::Spare(queue)
            }
        };
        return Ok((0..socks.len()).map(role).collect());
    }
    let _ = (sockets, reactor);
    Ok(socks.iter().map(|_| Reactor::Off).collect())
}

/// In a reactor server the worker switches loops whenever the handler's answer changes. That
/// answer changes when the config is replaced, so reading it once at thread start would keep
/// queries away from a reactor enabled later. A spare with nothing to resolve asks again every
/// `poll_interval`, as the synchronous loop does while idle.
pub fn worker<H: Handler>(
    sock: UdpSocket,
    handler: Arc<H>,
    shutdown: Arc<AtomicBool>,
    batch_size: usize,
    reactor: Reactor,
    poll_interval: std::time::Duration,
) {
    #[cfg(unix)]
    if let Reactor::Drive(fallbacks) | Reactor::Spare(fallbacks) = &reactor {
        let drives = matches!(reactor, Reactor::Drive(_));
        let handler = handler.as_ref();
        while !shutdown.load(Ordering::Relaxed) {
            if !handler.reactor_active() {
                blocking_worker(&sock, handler, &shutdown, batch_size, || {
                    handler.reactor_active()
                });
            } else if drives {
                reactor_worker(&sock, handler, &shutdown, fallbacks);
                fallbacks.wake_spares();
                // A spare that saw the reactor stop may have left before the loop's last round.
                let no_wait = std::time::Duration::ZERO;
                resolve_fallbacks(&sock, handler, &shutdown, fallbacks, no_wait, || true);
            } else {
                resolve_fallbacks(&sock, handler, &shutdown, fallbacks, poll_interval, || {
                    !handler.reactor_active()
                });
            }
        }
        return;
    }
    let _ = (reactor, poll_interval);
    blocking_worker(&sock, handler.as_ref(), &shutdown, batch_size, || false);
}

static FALLBACKS_DROPPED: AtomicU64 = AtomicU64::new(0);

/// UDP queries dropped because the queue of their socket's synchronous path was full.
pub fn fallbacks_dropped() -> u64 {
    FALLBACKS_DROPPED.load(Ordering::Relaxed)
}

/// The queries a socket's reactor leaves to the synchronous path, waiting for one of the socket's
/// spare workers. The synchronous path may wait on an upstream, and the reactor loop is the only
/// reader of its socket.
#[cfg(unix)]
pub struct Fallbacks {
    held: std::sync::Mutex<Held>,
    arrived: std::sync::Condvar,
    spares: usize,
}

#[cfg(unix)]
struct Held {
    queries: std::collections::VecDeque<Fallback>,
    bytes: usize,
    /// The socket's receive buffer: the memory the kernel would have spent on these datagrams had
    /// the reactor left them unread. Like a full receive buffer, a full queue drops what arrives.
    capacity: usize,
}

#[cfg(unix)]
struct Fallback {
    packet: Box<[u8]>,
    src: std::net::SocketAddr,
}

#[cfg(unix)]
impl Fallback {
    fn bytes(packet: usize) -> usize {
        packet + std::mem::size_of::<Self>()
    }
}

#[cfg(unix)]
impl Fallbacks {
    fn new(spares: usize, capacity: usize) -> Self {
        Fallbacks {
            held: std::sync::Mutex::new(Held {
                queries: std::collections::VecDeque::new(),
                bytes: 0,
                capacity,
            }),
            arrived: std::sync::Condvar::new(),
            spares,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Holds the query for a spare, or drops it when the queue is full. False when the socket has
    /// no spare, so the reactor loop resolves the query itself.
    fn hold(&self, packet: &[u8], src: std::net::SocketAddr) -> bool {
        if self.spares == 0 {
            return false;
        }
        let bytes = Fallback::bytes(packet.len());
        let mut held = self.lock();
        if held.bytes + bytes > held.capacity {
            FALLBACKS_DROPPED.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        held.bytes += bytes;
        held.queries.push_back(Fallback {
            packet: packet.into(),
            src,
        });
        drop(held);
        self.arrived.notify_one();
        true
    }

    /// The oldest query held, after waiting up to `wait` for one.
    fn take(&self, wait: std::time::Duration) -> Option<Fallback> {
        let mut held = self.lock();
        if held.queries.is_empty() && !wait.is_zero() {
            held = self
                .arrived
                .wait_timeout(held, wait)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        let query = held.queries.pop_front()?;
        held.bytes -= Fallback::bytes(query.packet.len());
        Some(query)
    }

    /// So the spares see at once that the reactor loop stopped.
    fn wake_spares(&self) {
        self.arrived.notify_all();
    }
}

/// The receive buffer the kernel gives the socket.
#[cfg(unix)]
fn receive_buffer(sock: &UdpSocket) -> std::io::Result<usize> {
    use std::os::fd::AsRawFd;
    let mut size: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `size` and `len` outlive the call, and `len` holds the size of `size`.
    let rc = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&mut size as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(usize::try_from(size).unwrap_or(0))
}

/// Resolves held queries, one round each as the synchronous loop has, waiting up to `wait` for
/// each, until none is held and `leave` returns true. At shutdown it stops within the drain budget
/// the reactor loop has.
#[cfg(unix)]
fn resolve_fallbacks<H: Handler>(
    sock: &UdpSocket,
    handler: &H,
    shutdown: &AtomicBool,
    fallbacks: &Fallbacks,
    wait: std::time::Duration,
    leave: impl Fn() -> bool,
) {
    let mut writer = Writer::with_limit(SERVER_UDP_MAX);
    let mut drain_until = None;
    loop {
        if shutdown.load(Ordering::Relaxed) {
            let until = *drain_until.get_or_insert_with(|| Instant::now() + REACTOR_DRAIN_BUDGET);
            if Instant::now() >= until {
                return;
            }
        }
        let Some(query) = fallbacks.take(wait) else {
            if shutdown.load(Ordering::Relaxed) || leave() {
                return;
            }
            continue;
        };
        handler.begin_round();
        if process_datagram(handler, &query.packet, query.src, Now::read(), &mut writer) {
            send_or_record(sock, &writer.buf, query.src);
        }
        handler.end_round();
    }
}

/// Returns when `leave` returns true.
fn blocking_worker<H: Handler>(
    sock: &UdpSocket,
    handler: &H,
    shutdown: &AtomicBool,
    batch_size: usize,
    leave: impl Fn() -> bool,
) {
    #[cfg(target_os = "linux")]
    batch::worker(sock, handler, shutdown, batch_size, leave);
    #[cfg(not(target_os = "linux"))]
    single_worker(sock, handler, shutdown, batch_size, leave);
}

#[cfg(not(target_os = "linux"))]
const RECV_ERROR_PAUSE: std::time::Duration = std::time::Duration::from_millis(10);

/// Checks the shutdown flag and `leave` after every receive. Unix wakes up on the receive timeout;
/// Windows wakes on the datagram the server sends at shutdown.
#[cfg(not(target_os = "linux"))]
fn single_worker<H: Handler>(
    sock: &UdpSocket,
    handler: &H,
    shutdown: &AtomicBool,
    _batch_size: usize,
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
        if process_datagram(handler, &recv[..n], src, Now::read(), &mut writer) {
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
pub fn process_datagram<H: Handler>(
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

/// Longest wait at shutdown for exchanges in progress to finish.
#[cfg(unix)]
const REACTOR_DRAIN_BUDGET: std::time::Duration = std::time::Duration::from_millis(1000);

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
    fallbacks: &Fallbacks,
) {
    use std::os::fd::AsRawFd;
    let listener_fd = sock.as_raw_fd();
    let mut recv = [0u8; MAX_UDP_REQUEST + 1];
    let mut writer = Writer::with_limit(SERVER_UDP_MAX);
    let mut fds: Vec<libc::pollfd> = Vec::new();
    let mut map: Vec<usize> = Vec::new();
    let mut outq: Vec<(std::net::SocketAddr, Vec<u8>)> = Vec::new();

    while !shutdown.load(Ordering::Relaxed) {
        if !handler.reactor_active() {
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

    let drain_until = Instant::now() + REACTOR_DRAIN_BUDGET;

    let mut idle_passes = 0u32;
    while Instant::now() < drain_until {
        fds.clear();
        map.clear();
        handler.reactor_collect(&mut fds, &mut map);
        let now = Instant::now();
        let remaining = (drain_until - now).as_millis() as i32;
        let polled = if fds.is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(1));
            false
        } else {
            let timeout = handler
                .reactor_deadline_ms(now)
                .clamp(1, 50)
                .min(remaining.max(1));
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
            rc > 0
        };
        let ready = polled.then_some((&fds[..], 0, &map[..]));
        reactor_advance(handler, ready, Instant::now(), &mut outq);
        let produced = !outq.is_empty();
        for (dst, wire) in outq.drain(..) {
            send_or_record(sock, &wire, dst);
        }
        if fds.is_empty() && !produced {
            idle_passes += 1;
            if idle_passes >= 50 {
                break;
            }
        } else {
            idle_passes = 0;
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

/// One datagram of the reactor loop: answered from the cache, handed to the reactor, or left to
/// the synchronous path. Contains a panic as `process_datagram` does, since one loop serves the
/// whole socket. True when `writer` holds a response to send.
#[cfg(unix)]
fn reactor_datagram<H: Handler>(
    handler: &H,
    packet: &[u8],
    src: std::net::SocketAddr,
    now: Now,
    writer: &mut Writer,
    fallbacks: &Fallbacks,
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
                !fallbacks.hold(packet, src) && process_datagram(handler, packet, src, now, writer)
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

#[cfg(unix)]
/// So the reactor path shares the same counters.
fn send_or_record(sock: &UdpSocket, wire: &[u8], dst: std::net::SocketAddr) {
    if let Err(error) = send_to_now(sock, wire, dst) {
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

/// `send_to` that fails with `WouldBlock` instead of waiting, without making the socket
/// non-blocking.
#[cfg(unix)]
fn send_to_now(sock: &UdpSocket, wire: &[u8], dst: std::net::SocketAddr) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let (storage, len) = encode_sockaddr(dst);
    // SAFETY: `wire` and `storage` outlive the call and their sizes are passed with them.
    let n = unsafe {
        libc::sendto(
            sock.as_raw_fd(),
            wire.as_ptr().cast(),
            wire.len(),
            libc::MSG_DONTWAIT,
            (&storage as *const libc::sockaddr_storage).cast(),
            len,
        )
    };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
fn encode_sockaddr(addr: std::net::SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: all-zero bytes are a valid sockaddr_storage.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match addr {
        std::net::SocketAddr::V4(v4) => {
            // SAFETY: sockaddr_storage is large enough and aligned for any socket address.
            let sin = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in) };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = v4.port().to_be();
            sin.sin_addr = libc::in_addr {
                s_addr: u32::from(*v4.ip()).to_be(),
            };
            let len = std::mem::size_of::<libc::sockaddr_in>();
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                sin.sin_len = len as u8;
            }
            (storage, len as libc::socklen_t)
        }
        std::net::SocketAddr::V6(v6) => {
            // SAFETY: sockaddr_storage is large enough and aligned for any socket address.
            let sin6 = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in6) };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_flowinfo = v6.flowinfo();
            sin6.sin6_addr = libc::in6_addr {
                s6_addr: v6.ip().octets(),
            };
            sin6.sin6_scope_id = v6.scope_id();
            let len = std::mem::size_of::<libc::sockaddr_in6>();
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                sin6.sin6_len = len as u8;
            }
            (storage, len as libc::socklen_t)
        }
    }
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
                if !process_datagram(handler, &recv_bufs[slot][..len], src, batch_now, writer) {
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

fn encode_within<'w>(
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

/// 512 without EDNS. A larger size the client advertises is capped at the server limit: large
/// responses fragment and get lost on the path, and raise the amplification factor.
fn max_udp(req: &Message) -> usize {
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
