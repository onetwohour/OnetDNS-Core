//! The datagrams a loop takes from a UDP socket at once, and those it sends at the end of a round.
//! On Linux each batch takes one system call.

use std::io::{self, ErrorKind};
use std::net::{SocketAddr, UdpSocket};
use std::ops::Range;
use std::rc::Rc;

use super::source::Endpoint;
#[cfg(not(target_os = "linux"))]
use crate::sys::recv_from_now;

#[derive(Default)]
pub(super) struct Incoming {
    /// Where in the buffer each datagram is, and who sent it.
    pub taken: Vec<(Range<usize>, SocketAddr)>,
    #[cfg(target_os = "linux")]
    headers: Headers,
}

impl Incoming {
    /// Takes what has come without waiting, `longest` bytes of `buffer` for each datagram. An error
    /// is one that would come again.
    #[cfg(target_os = "linux")]
    pub(super) fn receive(
        &mut self,
        socket: &UdpSocket,
        buffer: &mut [u8],
        longest: usize,
    ) -> io::Result<()> {
        self.taken.clear();
        // SAFETY: all-zero bytes are a valid sockaddr_storage.
        let unnamed = unsafe { std::mem::zeroed::<libc::sockaddr_storage>() };
        let name = (unnamed, size_of_val(&unnamed) as libc::socklen_t);
        let places = buffer.chunks_exact_mut(longest);
        let headers = self
            .headers
            .describe(places.map(|place| (place.as_mut_ptr(), longest, name)));
        // SAFETY: each header has a name of its own and `longest` bytes of `buffer`.
        let received = unsafe { crate::sys::recv_many(socket, headers, libc::MSG_DONTWAIT) };
        let count = match received {
            Ok(count) => count,
            Err(error) if error.kind() == ErrorKind::WouldBlock => 0,
            Err(error) => return Err(error),
        };
        let received = self.headers.headers.iter().zip(&self.headers.names);
        for (at, (header, name)) in received.take(count).enumerate() {
            if let Some(client) = onetdns_core::posix::address(name) {
                let start = at * longest;
                let range = start..start + header.msg_len as usize;
                self.taken.push((range, client));
            }
        }
        Ok(())
    }

    /// Takes what has come without waiting, `longest` bytes of `buffer` for each datagram. An error
    /// is one that would come again.
    #[cfg(not(target_os = "linux"))]
    pub(super) fn receive(
        &mut self,
        socket: &UdpSocket,
        buffer: &mut [u8],
        longest: usize,
    ) -> io::Result<()> {
        self.taken.clear();
        for (at, place) in buffer.chunks_exact_mut(longest).enumerate() {
            match recv_from_now(socket, place) {
                Ok((len, client)) => {
                    let start = at * longest;
                    self.taken.push((start..start + len, client));
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                // Windows drops a datagram too long for its place and says so.
                Err(error) if onetdns_core::udp::dropped_whole(&error) => {}
                Err(error) if self.taken.is_empty() => return Err(error),
                Err(_) => break,
            }
        }
        Ok(())
    }
}

/// Datagrams of one endpoint, sent when another has some, when they fill a batch, and at the end of
/// the round.
#[derive(Default)]
pub(super) struct Outgoing {
    endpoint: Option<Rc<Endpoint>>,
    /// The first `count` are yet to be sent. The others lend their buffers.
    datagrams: Vec<(Vec<u8>, SocketAddr)>,
    count: usize,
    #[cfg(target_os = "linux")]
    headers: Headers,
}

impl Outgoing {
    /// An empty buffer for a datagram from `endpoint`, which `push` then sends.
    pub(super) fn next(&mut self, endpoint: &Rc<Endpoint>) -> &mut Vec<u8> {
        let same = |of: &Rc<Endpoint>| Rc::ptr_eq(of, endpoint);
        if self.count == endpoint.batch() || !self.endpoint.as_ref().is_some_and(same) {
            self.flush();
            self.endpoint = Some(endpoint.clone());
        }
        if self.count == self.datagrams.len() {
            let nobody = SocketAddr::from(([0; 4], 0));
            self.datagrams.push((Vec::new(), nobody));
        }
        let buffer = &mut self.datagrams[self.count].0;
        buffer.clear();
        buffer
    }

    pub(super) fn push(&mut self, client: SocketAddr) {
        self.datagrams[self.count].1 = client;
        self.count += 1;
    }

    /// Lets go of the endpoint, too.
    pub(super) fn flush(&mut self) {
        let Some(endpoint) = self.endpoint.take() else {
            return;
        };
        let datagrams = &mut self.datagrams[..std::mem::take(&mut self.count)];
        let failed = |client, _, error: &io::Error| {
            endpoint
                .listener
                .record("send_datagram", Some(client), error);
        };
        #[cfg(target_os = "linux")]
        {
            let described = datagrams.iter_mut().map(|(datagram, client)| {
                let name = onetdns_core::posix::sockaddr(*client);
                (datagram.as_mut_ptr(), datagram.len(), name)
            });
            let headers = self.headers.describe(described);
            // SAFETY: each header has the name of a client and one part, a datagram.
            unsafe { crate::sys::send_many(&endpoint.socket, headers, failed) };
        }
        #[cfg(not(target_os = "linux"))]
        for (datagram, client) in datagrams {
            if let Err(error) = endpoint.socket.send_to(datagram, *client) {
                failed(*client, datagram.len(), &error);
            }
        }
    }
}

/// What the system calls for many datagrams take, kept for the next.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct Headers {
    names: Vec<libc::sockaddr_storage>,
    parts: Vec<libc::iovec>,
    headers: Vec<libc::mmsghdr>,
}

#[cfg(target_os = "linux")]
type Described = (*mut u8, usize, (libc::sockaddr_storage, libc::socklen_t));

#[cfg(target_os = "linux")]
impl Headers {
    /// A header for each datagram, given its bytes, how many they are and its name.
    fn describe(&mut self, datagrams: impl Iterator<Item = Described>) -> &mut [libc::mmsghdr] {
        self.names.clear();
        self.parts.clear();
        self.headers.clear();
        for (bytes, len, (name, name_len)) in datagrams {
            self.names.push(name);
            self.parts.push(libc::iovec {
                iov_base: bytes.cast(),
                iov_len: len,
            });
            // SAFETY: all-zero bytes are a valid mmsghdr.
            let mut header: libc::mmsghdr = unsafe { std::mem::zeroed() };
            header.msg_hdr.msg_namelen = name_len;
            header.msg_hdr.msg_iovlen = 1;
            self.headers.push(header);
        }
        // Only now that they no longer grow do the names and parts stay where they are.
        let described = self.names.iter_mut().zip(&mut self.parts);
        for (header, (name, part)) in self.headers.iter_mut().zip(described) {
            header.msg_hdr.msg_name = std::ptr::from_mut(name).cast();
            header.msg_hdr.msg_iov = part;
        }
        &mut self.headers
    }
}

#[cfg(test)]
#[path = "../../tests/unit/stream/batch.rs"]
mod tests;
