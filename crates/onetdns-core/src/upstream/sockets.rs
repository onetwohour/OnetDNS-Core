use std::collections::VecDeque;
use std::io::{self, ErrorKind};
use std::net::{SocketAddr, UdpSocket};
use std::ops::Deref;

use super::{left, Socket};
use crate::memory::queue_room;
use crate::poll::{handle, Handle, Interest, Poller, Watch};

pub struct Udp {
    watch: Watch,
    socket: Socket<UdpSocket>,
    source: SocketAddr,
}

impl Udp {
    fn is_drained(&self) -> bool {
        let read = self.recv(&mut []);
        read.is_err_and(|error| error.kind() == ErrorKind::WouldBlock)
    }
}

impl Deref for Udp {
    type Target = UdpSocket;

    fn deref(&self) -> &UdpSocket {
        &self.socket
    }
}

/// Spares save the calls that open and watch a socket.
pub struct UdpSockets<'a> {
    pub poller: &'a Poller,
    /// For IPv4 and IPv6, the one used last at the back.
    spares: [VecDeque<Udp>; 2],
}

impl<'a> UdpSockets<'a> {
    pub fn new(poller: &'a Poller) -> Self {
        Self {
            poller,
            spares: Default::default(),
        }
    }

    pub fn open(&mut self, source: SocketAddr, tag: u32) -> io::Result<Udp> {
        let spares = &mut self.spares[usize::from(source.is_ipv6())];
        let mut taken = std::iter::from_fn(|| spares.pop_back());
        let mut udp = match taken.find(|udp| udp.source == source && udp.is_drained()) {
            Some(spare) => spare,
            None => {
                let socket = super::udp(source)?;
                socket.set_nonblocking(true)?;
                Udp {
                    watch: Watch::default(),
                    socket,
                    source,
                }
            }
        };
        let (watch, socket) = (&mut udp.watch, &*udp.socket);
        watch.follow(self.poller, socket, Interest::Read, tag)?;
        Ok(udp)
    }

    /// Gives up its port: whoever saw it could forge the answer to a later query.
    pub fn close(&mut self, udp: Udp) {
        if crate::udp::leave_port(&udp) {
            self.spares[usize::from(udp.source.is_ipv6())].push_back(udp);
            self.keep(usize::MAX);
        }
    }

    /// What a spare holds came to its last port.
    pub fn close_spare(&mut self, socket: Handle) {
        for spares in &mut self.spares {
            let at = spares.iter().rposition(|udp| handle(&**udp) == socket);
            if let Some(at) = at {
                spares.remove(at);
            }
        }
    }

    pub fn fit(&mut self, in_use: usize) {
        let held = in_use + self.spares.iter().map(VecDeque::len).sum::<usize>();
        self.keep(queue_room(in_use, held).map_or(usize::MAX, |room| room - in_use));
    }

    /// Nor may they outnumber the places left.
    fn keep(&mut self, most: usize) {
        let [v4, v6] = &mut self.spares;
        for _ in most.min(left())..v4.len() + v6.len() {
            let more = if v4.len() > v6.len() {
                &mut *v4
            } else {
                &mut *v6
            };
            more.pop_front();
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/upstream/sockets.rs"]
mod tests;
