use std::io::{self, ErrorKind};
use std::net::{SocketAddr, UdpSocket};
use std::ops::Range;
use std::rc::Rc;
use std::sync::Arc;

use super::Listener;

#[cfg(not(target_os = "linux"))]
use crate::sys::{recv_from_now, send_datagram};

#[derive(Default)]
pub(super) struct Incoming {
    pub taken: Vec<(Range<usize>, SocketAddr)>,
    #[cfg(target_os = "linux")]
    headers: Headers,
    /// The places `headers` point at: where they start, how long each is, and how many.
    #[cfg(target_os = "linux")]
    places: (usize, usize, usize),
    #[cfg(target_os = "linux")]
    named: usize,
}

impl Incoming {
    /// An error is one that would come again.
    #[cfg(target_os = "linux")]
    pub(super) fn receive(
        &mut self,
        socket: &UdpSocket,
        buffer: &mut [u8],
        longest: usize,
    ) -> io::Result<()> {
        const NAME_LEN: libc::socklen_t = size_of::<libc::sockaddr_storage>() as libc::socklen_t;

        self.taken.clear();
        let places = (buffer.as_ptr() as usize, longest, buffer.len() / longest);
        self.headers.make_room(places.2);
        let headers = &mut self.headers.headers;
        if self.places != places {
            self.places = places;
            for (header, place) in headers.iter_mut().zip(buffer.chunks_exact_mut(longest)) {
                header.msg_hdr.msg_namelen = NAME_LEN;
                // SAFETY: each header has a part of its own.
                let part = unsafe { &mut *header.msg_hdr.msg_iov };
                part.iov_base = place.as_mut_ptr().cast();
                part.iov_len = longest;
            }
        } else {
            for header in &mut headers[..self.named] {
                header.msg_hdr.msg_namelen = NAME_LEN;
            }
        }
        self.named = 0;
        // SAFETY: each header has a name of its own and `longest` bytes of `buffer`.
        let received = unsafe { crate::sys::recv_many(socket, &mut headers[..places.2]) };
        let count = match received {
            Ok(count) => count,
            Err(error) if error.kind() == ErrorKind::WouldBlock => 0,
            Err(error) => return Err(error),
        };
        self.named = count;
        let received = headers.iter().zip(&self.headers.names);
        for (at, (header, name)) in received.take(count).enumerate() {
            if let Some(client) = onetdns_core::posix::address(name) {
                let start = at * longest;
                let range = start..start + header.msg_len as usize;
                self.taken.push((range, client));
            }
        }
        Ok(())
    }

    /// An error is one that would come again.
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

#[derive(Default)]
pub(super) struct Outgoing {
    outlet: Option<Rc<Outlet>>,
    /// The first `count` are yet to be sent; the others lend their buffers.
    datagrams: Vec<(Vec<u8>, SocketAddr)>,
    count: usize,
    #[cfg(target_os = "linux")]
    headers: Headers,
}

impl Outgoing {
    pub(super) fn next(&mut self, outlet: &Rc<Outlet>) -> &mut Vec<u8> {
        let same = |of: &Rc<Outlet>| Rc::ptr_eq(of, outlet);
        if self.count == outlet.batch || !self.outlet.as_ref().is_some_and(same) {
            self.flush();
            self.outlet = Some(outlet.clone());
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

    pub(super) fn flush(&mut self) {
        let Some(outlet) = self.outlet.take() else {
            return;
        };
        let datagrams = &mut self.datagrams[..std::mem::take(&mut self.count)];
        let failed = |client, _, error: &io::Error| {
            outlet.listener.record("send_datagram", Some(client), error);
        };
        #[cfg(target_os = "linux")]
        {
            let count = datagrams.len();
            self.headers.make_room(count);
            let Headers { names, headers, .. } = &mut self.headers;
            let headers = &mut headers[..count];
            let described = headers.iter_mut().zip(names).zip(datagrams);
            for ((header, name), (datagram, client)) in described {
                let name_len = onetdns_core::posix::write_sockaddr(*client, name);
                header.msg_hdr.msg_namelen = name_len;
                // SAFETY: each header has a part of its own.
                let part = unsafe { &mut *header.msg_hdr.msg_iov };
                part.iov_base = datagram.as_mut_ptr().cast();
                part.iov_len = datagram.len();
            }
            // SAFETY: each header has the name of a client and one part, a datagram.
            unsafe { crate::sys::send_many(&outlet.socket, headers, failed) };
        }
        #[cfg(not(target_os = "linux"))]
        for (datagram, client) in datagrams {
            if let Err(error) = send_datagram(&outlet.socket, datagram, *client) {
                failed(*client, datagram.len(), &error);
            }
        }
    }
}

/// Each header points at the name and the part with its number.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct Headers {
    names: Vec<libc::sockaddr_storage>,
    parts: Vec<libc::iovec>,
    headers: Vec<libc::mmsghdr>,
}

#[cfg(target_os = "linux")]
impl Headers {
    fn make_room(&mut self, count: usize) {
        if count <= self.headers.len() {
            return;
        }
        // SAFETY: all-zero bytes are valid for each of these C structs.
        unsafe {
            self.names.resize_with(count, || std::mem::zeroed());
            self.parts.resize_with(count, || std::mem::zeroed());
            self.headers.resize_with(count, || std::mem::zeroed());
        }
        let pointed = self.names.iter_mut().zip(&mut self.parts);
        for (header, (name, part)) in self.headers.iter_mut().zip(pointed) {
            header.msg_hdr.msg_name = std::ptr::from_mut(name).cast();
            header.msg_hdr.msg_iov = part;
            header.msg_hdr.msg_iovlen = 1;
        }
    }
}

pub(super) struct Outlet {
    pub socket: Arc<UdpSocket>,
    pub listener: Arc<Listener>,
    pub batch: usize,
}

#[cfg(test)]
#[path = "../../tests/unit/stream/batch.rs"]
mod tests;
