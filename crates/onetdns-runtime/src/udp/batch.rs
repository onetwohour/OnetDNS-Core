//! Datagrams on their way from a socket to its worker and back. On Linux recvmmsg and sendmmsg move
//! several per system call, so the calls per query fall as the load grows; elsewhere each datagram
//! takes its own.

use std::io::{self, ErrorKind};
use std::net::{SocketAddr, UdpSocket};
use std::sync::LazyLock;
use std::time::Duration;

use onetdns_core::Counter;
use onetdns_proto::Writer;

use super::{MAX_UDP_REQUEST, SERVER_UDP_MAX};

/// One byte more than a query may take, so a longer datagram shows that it is.
const SLOT: usize = MAX_UDP_REQUEST + 1;

static RECV_BATCHES: LazyLock<Counter> = LazyLock::new(Counter::default);

static RECV_DATAGRAMS: LazyLock<Counter> = LazyLock::new(Counter::default);

/// The batches received on Linux and the datagrams in them. An average near 1 means batching saves
/// no system calls.
pub fn recv_batch_counters() -> (u64, u64) {
    (RECV_BATCHES.total(), RECV_DATAGRAMS.total())
}

/// The buffers and headers a worker reuses from one batch to the next.
#[cfg(target_os = "linux")]
pub(super) struct Batch {
    /// `SLOT` bytes for each of `incoming`.
    packets: Vec<u8>,
    sources: Vec<libc::sockaddr_storage>,
    incoming: Vec<libc::mmsghdr>,
    /// Only `incoming` reads it.
    _incoming_parts: Vec<libc::iovec>,
    writers: Vec<Writer>,
    outgoing: Vec<libc::mmsghdr>,
    outgoing_parts: Vec<libc::iovec>,
    received: usize,
}

#[cfg(target_os = "linux")]
impl Batch {
    const SOCKADDR_BYTES: libc::socklen_t =
        std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;

    pub(super) fn new(size: usize) -> Self {
        // SAFETY: all-zero bytes are valid for each of these C structs.
        let (source, header, part) = unsafe {
            (
                std::mem::zeroed::<libc::sockaddr_storage>(),
                std::mem::zeroed::<libc::mmsghdr>(),
                std::mem::zeroed::<libc::iovec>(),
            )
        };
        let mut batch = Self {
            packets: vec![0; size * SLOT],
            sources: vec![source; size],
            incoming: vec![header; size],
            _incoming_parts: vec![part; size],
            writers: (0..size)
                .map(|_| Writer::with_limit(SERVER_UDP_MAX))
                .collect(),
            outgoing: vec![header; size],
            outgoing_parts: vec![part; size],
            received: 0,
        };
        let slots = batch.packets.chunks_exact_mut(SLOT);
        for (index, slot) in slots.enumerate() {
            let part = &mut batch._incoming_parts[index];
            part.iov_base = slot.as_mut_ptr().cast();
            part.iov_len = slot.len();
            let header = &mut batch.incoming[index].msg_hdr;
            header.msg_name = std::ptr::from_mut(&mut batch.sources[index]).cast();
            header.msg_namelen = Self::SOCKADDR_BYTES;
            header.msg_iov = part;
            header.msg_iovlen = 1;
            let header = &mut batch.outgoing[index].msg_hdr;
            header.msg_iov = &mut batch.outgoing_parts[index];
            header.msg_iovlen = 1;
        }
        batch
    }

    /// Waits for a datagram as long as the socket's receive timeout lets it, and takes those that
    /// came with it. Returns how many.
    pub(super) fn wait(&mut self, sock: &UdpSocket) -> usize {
        self.receive(sock, libc::MSG_WAITFORONE)
    }

    /// Takes what has come without waiting. The socket stays blocking: its mode is shared by every
    /// handle to it, including the synchronous readers' and that of a process it was handed to.
    pub(super) fn take(&mut self, sock: &UdpSocket) -> usize {
        self.receive(sock, libc::MSG_DONTWAIT)
    }

    fn receive(&mut self, sock: &UdpSocket, flags: libc::c_int) -> usize {
        use std::os::fd::AsRawFd;
        for header in &mut self.incoming[..self.received] {
            header.msg_hdr.msg_namelen = Self::SOCKADDR_BYTES;
        }
        self.received = 0;
        // SAFETY: the headers point into vectors of `self`, which never grow, and the count is
        // theirs.
        let received = unsafe {
            libc::recvmmsg(
                sock.as_raw_fd(),
                self.incoming.as_mut_ptr(),
                self.incoming.len() as libc::c_uint,
                flags as _,
                std::ptr::null_mut(),
            )
        };
        let Ok(received) = usize::try_from(received) else {
            recv_failed(&io::Error::last_os_error());
            return 0;
        };
        RECV_BATCHES.add(1);
        RECV_DATAGRAMS.add(received as u64);
        self.received = received;
        received
    }

    /// Hands each datagram taken to `answer`, and sends its source what `answer` left in the writer
    /// where it returns true.
    pub(super) fn answer(
        &mut self,
        sock: &UdpSocket,
        mut answer: impl FnMut(&[u8], SocketAddr, &mut Writer) -> bool,
    ) {
        let mut answers = 0;
        for index in 0..self.received {
            let Some(src) = decode_sockaddr(&self.sources[index]) else {
                continue;
            };
            let incoming = &self.incoming[index];
            let packet = &self.packets[index * SLOT..][..incoming.msg_len as usize];
            let writer = &mut self.writers[answers];
            if !answer(packet, src, writer) {
                continue;
            }
            let part = &mut self.outgoing_parts[answers];
            part.iov_base = writer.buf.as_mut_ptr().cast();
            part.iov_len = writer.buf.len();
            let header = &mut self.outgoing[answers].msg_hdr;
            header.msg_name = std::ptr::from_mut(&mut self.sources[index]).cast();
            header.msg_namelen = incoming.msg_hdr.msg_namelen;
            answers += 1;
        }
        self.send(sock, answers);
    }

    fn send(&mut self, sock: &UdpSocket, answers: usize) {
        use std::os::fd::AsRawFd;
        let mut sent = 0;
        while sent < answers {
            let rest = &mut self.outgoing[sent..answers];
            // SAFETY: `answer` just pointed these headers at a source and a writer of `self`.
            let count = unsafe {
                libc::sendmmsg(
                    sock.as_raw_fd(),
                    rest.as_mut_ptr(),
                    rest.len() as libc::c_uint,
                    0,
                )
            };
            if let Ok(count) = usize::try_from(count) {
                sent += count;
                continue;
            }
            let error = io::Error::last_os_error();
            if error.kind() == ErrorKind::Interrupted {
                continue;
            }
            // SAFETY: `answer` pointed the name at a source of `self`.
            let dst = decode_sockaddr(unsafe { &*rest[0].msg_hdr.msg_name.cast() });
            if let Some(dst) = dst {
                record_send_error(dst, self.outgoing_parts[sent].iov_len, &error);
            }
            sent += 1;
        }
    }
}

/// The buffers a worker reuses from one batch to the next.
#[cfg(not(target_os = "linux"))]
pub(super) struct Batch {
    /// `SLOT` bytes for each datagram.
    packets: Vec<u8>,
    received: Vec<(usize, SocketAddr)>,
    writer: Writer,
}

#[cfg(not(target_os = "linux"))]
impl Batch {
    pub(super) fn new(size: usize) -> Self {
        Self {
            packets: vec![0; size * SLOT],
            received: Vec::with_capacity(size),
            writer: Writer::with_limit(SERVER_UDP_MAX),
        }
    }

    /// Waits for a datagram as long as the socket's receive timeout lets it. Returns how many came.
    /// A stopping server wakes a Windows socket, which has no timeout, with a datagram of its own.
    pub(super) fn wait(&mut self, sock: &UdpSocket) -> usize {
        self.received.clear();
        match sock.recv_from(&mut self.packets[..SLOT]) {
            Ok(datagram) => self.received.push(datagram),
            Err(error) => recv_failed(&error),
        }
        self.received.len()
    }

    /// Takes what has come without waiting. The socket stays blocking: its mode is shared by every
    /// handle to it, including the synchronous readers' and that of a process it was handed to.
    #[cfg(unix)]
    pub(super) fn take(&mut self, sock: &UdpSocket) -> usize {
        self.received.clear();
        for slot in self.packets.chunks_exact_mut(SLOT) {
            match recv_from_now(sock, slot) {
                Ok(datagram) => self.received.push(datagram),
                Err(error) => {
                    recv_failed(&error);
                    break;
                }
            }
        }
        self.received.len()
    }

    /// Hands each datagram taken to `answer`, and sends its source what `answer` left in the writer
    /// where it returns true.
    pub(super) fn answer(
        &mut self,
        sock: &UdpSocket,
        mut answer: impl FnMut(&[u8], SocketAddr, &mut Writer) -> bool,
    ) {
        for (slot, &(len, src)) in self.packets.chunks_exact(SLOT).zip(&self.received) {
            if answer(&slot[..len], src, &mut self.writer) {
                send_or_record(sock, &self.writer.buf, src);
            }
        }
    }
}

#[cfg(unix)]
fn decode_sockaddr(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV6};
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
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(v6.sin6_addr.s6_addr),
                u16::from_be(v6.sin6_port),
                v6.sin6_flowinfo,
                v6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

/// `recv_from` that fails with `WouldBlock` instead of waiting on a blocking socket.
#[cfg(all(unix, not(target_os = "linux")))]
fn recv_from_now(sock: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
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
        return Err(io::Error::last_os_error());
    }
    let src = decode_sockaddr(&storage)
        .ok_or_else(|| io::Error::other("datagram from an address that is not IP"))?;
    Ok((n as usize, src))
}

const RECV_ERROR_PAUSE: Duration = Duration::from_millis(10);

/// Logs a receive that failed rather than ended without a datagram. An ICMP report about an
/// earlier answer ends with that call; any other error may repeat on every call, as on a socket
/// closed under the loop, so this pauses.
pub(super) fn recv_failed(error: &io::Error) {
    if matches!(
        error.kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
    ) || dropped_whole(error)
    {
        return;
    }
    static FAILURES: LazyLock<Counter> = LazyLock::new(Counter::default);
    if let Some(count) = FAILURES.sampled() {
        onetdns_core::warn!(event = "dns.udp_recv_failed", %error, count, "Failed to receive UDP query");
    }
    if !matches!(
        error.kind(),
        ErrorKind::ConnectionReset | ErrorKind::ConnectionRefused
    ) {
        std::thread::sleep(RECV_ERROR_PAUSE);
    }
}

/// Windows fails the receive of a datagram longer than the buffer, where others cut it, with
/// WSAEMSGSIZE.
fn dropped_whole(error: &io::Error) -> bool {
    cfg!(windows) && error.raw_os_error() == Some(10_040)
}

/// Waits for room in a full send buffer: an answer dropped there costs the client a timeout.
pub(super) fn send_or_record(sock: &UdpSocket, wire: &[u8], dst: SocketAddr) {
    if let Err(error) = sock.send_to(wire, dst) {
        record_send_error(dst, wire.len(), &error);
    }
}

/// An unreachable client sending many queries repeats this, so only some are logged.
fn record_send_error(dst: SocketAddr, bytes: usize, error: &io::Error) {
    static FAILURES: LazyLock<Counter> = LazyLock::new(Counter::default);
    if let Some(count) = FAILURES.sampled() {
        onetdns_core::warn!(
            event = "dns.udp_response_send_failed",
            client = %dst,
            bytes,
            %error,
            count,
            "Could not send UDP DNS response"
        );
    }
}

#[cfg(test)]
#[path = "../../tests/unit/udp/batch.rs"]
mod tests;
