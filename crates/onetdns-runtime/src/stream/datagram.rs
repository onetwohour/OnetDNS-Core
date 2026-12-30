//! What a protocol over UDP gives the loops: connections told apart by what their datagrams carry.

use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use super::{Next, Queries};
use crate::Transport;

/// The name the server gave a connection, which every datagram for it carries.
pub type Route = u64;

pub trait DatagramService: Send + Sync + 'static {
    /// What its connections are counted under.
    fn transport(&self) -> Transport;

    /// How long a datagram it takes may be. Longer ones come cut short, or not at all.
    fn datagram_bytes(&self) -> usize;

    /// Whether datagrams from `source` get no answer of any kind.
    fn ignores(&self, source: IpAddr) -> bool;

    fn route(&self, datagram: &[u8]) -> Option<Route>;

    /// For a datagram of no open connection. `socket` is the place of the socket it came to among
    /// those of the listener.
    fn greet(
        &self,
        socket: usize,
        datagram: &[u8],
        client: SocketAddr,
        reply: &mut Vec<u8>,
    ) -> Greeting;

    /// The connection `greet` gave `route` and `ticket`. The first datagram comes next, and may
    /// make it hold `room` bytes.
    fn open(
        &self,
        route: Route,
        ticket: Vec<u8>,
        client: SocketAddr,
        room: usize,
        now: Instant,
    ) -> Box<dyn DatagramSession>;
}

pub enum Greeting {
    Ignore,
    Reply,
    /// `ticket` is what the service needs to know again when it opens the connection.
    Open {
        route: Route,
        ticket: Vec<u8>,
    },
}

/// What waits needs a turn: `Next::Room` or `Next::Handshake`. Anything else is `Next::Input`.
pub trait DatagramSession {
    fn receive(&mut self, datagram: &mut [u8], queries: &mut Queries<'_>) -> Next;

    /// Goes on with what waited for its turn.
    fn resume(&mut self, queries: &mut Queries<'_>) -> Next;

    /// An empty `wire` ends the query without an answer.
    fn answer(&mut self, stream: u32, wire: &[u8]);

    /// How many bytes more it may come to hold, so that it lets the client send no more than that.
    fn allow(&mut self, room: usize);

    /// Puts the next datagram in the empty `out`. False when there is none to send now.
    fn transmit(&mut self, now: Instant, out: &mut Vec<u8>) -> bool;

    /// When `on_timeout` must run. None once the connection is over.
    fn due(&self) -> Option<Instant>;

    /// Leaves `due` later than `now`, once what it has to send is sent.
    fn on_timeout(&mut self, now: Instant);

    /// The memory it holds past what every connection may, in bytes.
    fn held(&self) -> usize;

    /// Whether the client has everything it was sent.
    fn is_delivered(&self) -> bool;

    /// The listener has stopped, so the client may be told to go elsewhere. The connection closes
    /// once it is idle.
    fn stop(&mut self, now: Instant);

    /// Does nothing to a connection that has closed.
    fn close(&mut self, why: Ending, now: Instant);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    Stopped,
    /// There is no memory or no place for the connection.
    Overload,
}

#[cfg(test)]
#[path = "../../tests/unit/stream/datagram.rs"]
mod tests;
