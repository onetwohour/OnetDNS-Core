use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use super::queries::Queries;
use super::Next;

pub type Route = u64;

pub trait DatagramService: Send + Sync + 'static {
    fn name(&self) -> &'static str;

    /// Longer ones come cut short, or not at all.
    fn datagram_bytes(&self) -> usize;

    fn ignores(&self, source: IpAddr) -> bool;

    fn routes(&self, datagram: &[u8], client: SocketAddr) -> [Option<Route>; 2];

    fn greet(
        &self,
        socket: usize,
        datagram: &[u8],
        client: SocketAddr,
        full: bool,
        reply: &mut Vec<u8>,
    ) -> Greeting;

    fn open(
        &self,
        socket: usize,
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
    Open { route: Route, ticket: Vec<u8> },
}

pub trait DatagramSession {
    fn receive(&mut self, datagram: &mut [u8], queries: &mut Queries<'_>) -> Next;

    fn resume(&mut self, queries: &mut Queries<'_>) -> Next;

    fn answer(&mut self, stream: u32, wire: &[u8]);

    fn allow(&mut self, room: usize);

    fn transmit(&mut self, now: Instant, out: &mut Vec<u8>) -> bool;

    fn due(&self) -> Option<Instant>;

    /// Must leave `due` later than `now`.
    fn on_timeout(&mut self, now: Instant);

    fn held(&self) -> usize;

    fn is_delivered(&self) -> bool;

    fn stop(&mut self, now: Instant);

    fn close(&mut self, why: Ending, now: Instant);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    Stopped,
    Overload,
}

#[cfg(test)]
#[path = "../../tests/unit/stream/datagram.rs"]
mod tests;
