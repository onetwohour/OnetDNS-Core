mod encode;
pub mod observe;
pub mod proxy;
pub mod stream;
mod sys;

pub use encode::{answer_limit, encode_for, NON_EDNS_UDP_MAX, SERVER_UDP_MAX};
pub use stream::{recv_batch_counters, MAX_UDP_REQUEST};
pub use sys::{bind_tcp, bind_udp, worker_count};

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use onetdns_core::poll::{Poller, Ready};
use onetdns_proto::wire::{Writer, MAX_DNS_WIRE_LEN};

pub use onetdns_proto::Message;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Do53Udp,
    Do53Tcp,
    DoT,
    DoH,
    DoH3,
    DoQ,
    DnsCryptUdp,
    DnsCryptTcp,
}

impl Transport {
    pub fn is_plain_do53(self) -> bool {
        matches!(self, Transport::Do53Udp | Transport::Do53Tcp)
    }

    pub fn is_encrypted(self) -> bool {
        !self.is_plain_do53()
    }

    /// A transfer does not fit one UDP response, and DoH and DoQ take one answer a query.
    pub fn supports_xfr(self) -> bool {
        matches!(self, Transport::Do53Tcp | Transport::DoT)
    }

    pub fn longest_stream_answer(self) -> usize {
        match self {
            // 48 bytes go to the envelope, and padding fills up a multiple of 64.
            Transport::DnsCryptTcp => (MAX_DNS_WIRE_LEN - 48) / 64 * 64 - 1,
            _ => MAX_DNS_WIRE_LEN,
        }
    }

    pub fn name(self) -> &'static str {
        onetdns_core::Transport::from(self).name()
    }
}

impl From<Transport> for onetdns_core::Transport {
    fn from(transport: Transport) -> Self {
        match transport {
            Transport::Do53Udp => Self::Do53Udp,
            Transport::Do53Tcp => Self::Do53Tcp,
            Transport::DoT => Self::DoT,
            Transport::DoH => Self::DoH,
            Transport::DoH3 => Self::DoH3,
            Transport::DoQ => Self::DoQ,
            Transport::DnsCryptUdp | Transport::DnsCryptTcp => Self::DnsCrypt,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RequestCtx<'a> {
    /// The PROXY protocol replaces it with the client's.
    pub src: SocketAddr,
    pub transport: Transport,

    pub raw: Option<&'a [u8]>,

    pub auth_identity: Option<&'a str>,
}

impl RequestCtx<'_> {
    pub fn new(src: SocketAddr, transport: Transport) -> Self {
        RequestCtx {
            src,
            transport,
            raw: None,
            auth_identity: None,
        }
    }
}

/// `uptime` ages cached answers, as it alone counts the time the system slept.
#[derive(Debug, Clone, Copy)]
pub struct Now {
    pub instant: Instant,
    pub uptime: onetdns_core::Uptime,
}

impl Now {
    pub fn read() -> Self {
        Now {
            instant: Instant::now(),
            uptime: onetdns_core::Uptime::now(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tag {
    slot: u32,
    /// Tells the connection from others that had its slot.
    generation: u32,
    stream: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct Asker {
    pub src: SocketAddr,
    pub transport: Transport,
    pub tag: Tag,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaneDisposition {
    /// With nothing written, the client gets no answer.
    Respond,

    Submitted,

    Full,

    Transfer,
}

#[derive(Debug, Clone, Copy)]
pub enum RelayTo<'a> {
    Target { host: &'a str, path: &'a str },
    GatewayOf { relay: &'a [u8] },
}

#[derive(Debug, Clone, Copy)]
pub struct Relay<'a> {
    pub to: RelayTo<'a>,
    pub message: &'a [u8],
}

/// Its sockets' tags leave `onetdns_core::poll::WAITER` clear.
pub trait Lane {
    /// Work the responses do not need waits until `end_round`.
    fn begin_round(&mut self) {}

    fn end_round(&mut self) {}

    /// RFC 7828: the timeout advertised is the one the connection keeps.
    fn stream_idle_timeout(&mut self) -> Option<Duration> {
        None
    }

    fn submit(
        &mut self,
        _packet: &[u8],
        _ctx: &RequestCtx<'_>,
        _tag: Tag,
        _received: Instant,
        _now: Now,
        _out: &mut Writer,
    ) -> LaneDisposition {
        LaneDisposition::Respond
    }

    /// The answer is an HTTP/1 response.
    fn relay(
        &mut self,
        _relay: Relay<'_>,
        _ctx: &RequestCtx<'_>,
        _tag: Tag,
        _now: Now,
        _out: &mut Writer,
    ) -> LaneDisposition {
        LaneDisposition::Respond
    }

    fn has_room(&mut self) -> bool {
        true
    }

    fn next_wake(&self) -> Option<Instant> {
        None
    }

    fn advance(
        &mut self,
        _ready: &[Ready],
        _now: Instant,
        _out: &mut Writer,
        _sink: &mut dyn LaneSink,
    ) {
    }
}

/// Every query a lane took comes back once, even after a panic: its connection waits.
pub trait LaneSink {
    fn answer(&mut self, asker: &Asker, wire: &mut Vec<u8>);
}

impl Lane for () {}

pub trait Handler: Send + Sync + 'static {
    fn lane<'a>(&'a self, _poller: &'a Poller) -> Box<dyn Lane + 'a> {
        Box::new(())
    }

    /// On a thread of its own, so `emit` may wait for a slow client. False when cut short.
    fn transfer(
        &self,
        _packet: &[u8],
        _ctx: &RequestCtx<'_>,
        _received: Instant,
        _out: &mut Writer,
        _emit: &mut dyn FnMut(&[u8]) -> bool,
    ) -> bool {
        false
    }
}

#[cfg(test)]
#[path = "../tests/unit/testing/mod.rs"]
mod testing;

#[cfg(test)]
#[path = "../tests/unit/root.rs"]
mod tests;
