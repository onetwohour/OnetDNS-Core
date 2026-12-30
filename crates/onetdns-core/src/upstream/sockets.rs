//! UDP sockets for the exchanges of one thread, each on a port of its own.

use std::collections::VecDeque;
use std::io::{self, ErrorKind};
use std::net::{SocketAddr, UdpSocket};
use std::ops::Deref;

use super::{limit, Socket, OPEN};
use crate::memory::queue_room;
use crate::poll::{handle, Handle, Interest, Poller, Watch};

/// A UDP socket on a random port, watched by a poller. Its reads do not block.
pub struct Udp {
    /// Before the socket, so the poller lets go of it first.
    watch: Watch,
    socket: Socket<UdpSocket>,
    source: SocketAddr,
}

impl Udp {
    /// Whether nothing is left of what came to the port it had before.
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

/// Opens the sockets of its owner's exchanges. Where a socket can change its port, those done with
/// stay open for the next exchange, which spares it the calls that open and watch one.
pub struct UdpSockets<'a> {
    pub poller: &'a Poller,
    /// For IPv4 and IPv6, the one used last at the back. Each keeps the tag it had.
    spares: [VecDeque<Udp>; 2],
}

impl<'a> UdpSockets<'a> {
    pub fn new(poller: &'a Poller) -> Self {
        Self {
            poller,
            spares: Default::default(),
        }
    }

    /// A socket that leaves from `source` and is watched with `tag`. Fails as `udp` does.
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

    /// Ends the exchange on `udp`, and gives up its port: whoever saw that could forge the answer
    /// to a later query from it.
    pub fn close(&mut self, udp: Udp) {
        if crate::udp::leave_port(&udp) {
            self.spares[usize::from(udp.source.is_ipv6())].push_back(udp);
            self.keep(usize::MAX);
        }
    }

    /// For a socket found ready that no exchange waits on. What a spare holds came to its last
    /// port, so the spare is closed.
    pub fn close_spare(&mut self, socket: Handle) {
        for spares in &mut self.spares {
            let at = spares.iter().rposition(|udp| handle(&**udp) == socket);
            if let Some(at) = at {
                spares.remove(at);
            }
        }
    }

    /// Closes the spares too many for an owner with `in_use` sockets, by the rule queues shrink by.
    pub fn fit(&mut self, in_use: usize) {
        let held = in_use + self.spares.iter().map(VecDeque::len).sum::<usize>();
        self.keep(queue_room(in_use, held).map_or(usize::MAX, |room| room - in_use));
    }

    /// Closes the oldest spares past `most`. Nor may they outnumber the places left: one that held
    /// the last place would keep its own thread from opening a connection.
    fn keep(&mut self, most: usize) {
        let [v4, v6] = &mut self.spares;
        for _ in most.min(OPEN.left(limit()))..v4.len() + v6.len() {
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
