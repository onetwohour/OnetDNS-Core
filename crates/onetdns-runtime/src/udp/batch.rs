use std::io::{self, ErrorKind};
use std::net::{SocketAddr, UdpSocket};
use std::sync::LazyLock;
use std::time::Duration;

#[cfg(target_os = "linux")]
use onetdns_core::posix::address;
use onetdns_core::Counter;
use onetdns_proto::Writer;

use super::{MAX_UDP_REQUEST, SERVER_UDP_MAX};
#[cfg(all(unix, not(target_os = "linux")))]
use crate::sys::recv_from_now;
#[cfg(target_os = "linux")]
use crate::sys::{recv_many, send_many};

/// One byte more than a query may take, so a longer datagram shows that it is.
const SLOT: usize = MAX_UDP_REQUEST + 1;

static RECV_BATCHES: LazyLock<Counter> = LazyLock::new(Counter::default);

static RECV_DATAGRAMS: LazyLock<Counter> = LazyLock::new(Counter::default);

pub fn recv_batch_counters() -> (u64, u64) {
    (RECV_BATCHES.total(), RECV_DATAGRAMS.total())
}

#[cfg(target_os = "linux")]
pub(super) struct Batch {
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

    pub(super) fn wait(&mut self, sock: &UdpSocket) -> usize {
        self.receive(sock, libc::MSG_WAITFORONE)
    }

    /// The socket stays blocking: its mode is shared by every handle to it.
    pub(super) fn take(&mut self, sock: &UdpSocket) -> usize {
        self.receive(sock, libc::MSG_DONTWAIT)
    }

    fn receive(&mut self, sock: &UdpSocket, flags: libc::c_int) -> usize {
        for header in &mut self.incoming[..self.received] {
            header.msg_hdr.msg_namelen = Self::SOCKADDR_BYTES;
        }
        self.received = 0;
        // SAFETY: the headers point into vectors of `self`, which never grow.
        match unsafe { recv_many(sock, &mut self.incoming, flags) } {
            Ok(received) => {
                RECV_BATCHES.add(1);
                RECV_DATAGRAMS.add(received as u64);
                self.received = received;
            }
            Err(error) => recv_failed(&error),
        }
        self.received
    }

    pub(super) fn answer(
        &mut self,
        sock: &UdpSocket,
        mut answer: impl FnMut(&[u8], SocketAddr, &mut Writer) -> bool,
    ) {
        let mut answers = 0;
        for index in 0..self.received {
            let Some(src) = address(&self.sources[index]) else {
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
        // SAFETY: each of these headers was just pointed at a source and a writer of `self`.
        unsafe { send_many(sock, &mut self.outgoing[..answers], record_send_error) };
    }
}

#[cfg(not(target_os = "linux"))]
pub(super) struct Batch {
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

    /// A Windows socket has no timeout; a stopping server sends it a datagram.
    pub(super) fn wait(&mut self, sock: &UdpSocket) -> usize {
        self.received.clear();
        match sock.recv_from(&mut self.packets[..SLOT]) {
            Ok(datagram) => self.received.push(datagram),
            Err(error) => recv_failed(&error),
        }
        self.received.len()
    }

    /// The socket stays blocking: its mode is shared by every handle to it.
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

const RECV_ERROR_PAUSE: Duration = Duration::from_millis(10);

/// An error other than an ICMP report may repeat on every call, so this pauses.
pub(super) fn recv_failed(error: &io::Error) {
    if matches!(
        error.kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
    ) || onetdns_core::udp::dropped_whole(error)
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

/// An answer dropped for a full send buffer costs the client a timeout.
pub(super) fn send_or_record(sock: &UdpSocket, wire: &[u8], dst: SocketAddr) {
    if let Err(error) = sock.send_to(wire, dst) {
        record_send_error(dst, wire.len(), &error);
    }
}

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
