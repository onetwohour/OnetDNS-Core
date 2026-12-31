mod encode;
pub mod observe;
pub mod proxy;
pub mod stream;
mod sys;
mod udp;

pub use encode::{
    encode_for, encode_limited, max_udp, Datagram, DNSCRYPT_TCP_MAX, NON_EDNS_UDP_MAX,
    SERVER_UDP_MAX,
};
pub use sys::{bind_tcp, bind_udp, worker_count};
pub use udp::{
    fallbacks_dropped, process_datagram, recv_batch_counters, UdpConfig, UdpServer, MAX_UDP_REQUEST,
};

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use onetdns_core::poll::{Poller, Ready};
use onetdns_proto::Writer;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireDisposition {
    Fallback,

    Respond,

    Drop,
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

/// Every datagram has the same.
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
    Respond,

    Submitted,

    Full,

    Fallback,
}

/// Its sockets' tags leave `onetdns_core::poll::WAITER` clear.
pub trait Lane {
    fn submit(
        &mut self,
        _packet: &[u8],
        _ctx: &RequestCtx<'_>,
        _tag: Tag,
        _received: Instant,
        _now: Now,
        _out: &mut Writer,
    ) -> LaneDisposition {
        LaneDisposition::Fallback
    }

    fn has_room(&mut self) -> bool {
        true
    }

    /// Connections kept idle do not count, or the drain at shutdown would wait for them.
    fn busy(&self) -> bool {
        false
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
    fn answer(&mut self, asker: &Asker, wire: &[u8]);

    fn hold(&mut self, asker: Asker, packet: Box<[u8]>, received: Instant);
}

impl Lane for () {}

pub trait Transmit {
    fn send(&mut self, response: &Message) -> Option<&[u8]>;
}

pub trait Handler: Send + Sync + 'static {
    fn handle(&self, request: &Message, ctx: &RequestCtx<'_>) -> Option<Message>;

    fn respond(
        &self,
        request: &Message,
        ctx: &RequestCtx<'_>,
        _received: Instant,
        out: &mut dyn Transmit,
    ) -> bool {
        self.handle(request, ctx)
            .is_some_and(|response| out.send(&response).is_some())
    }

    fn handle_wire(
        &self,
        _packet: &[u8],
        _ctx: &RequestCtx<'_>,
        _out: &mut Writer,
        _now: Now,
    ) -> WireDisposition {
        WireDisposition::Fallback
    }

    fn handle_wire_local(
        &self,
        _packet: &[u8],
        _ctx: &RequestCtx<'_>,
        _out: &mut Writer,
        _now: Now,
    ) -> WireDisposition {
        WireDisposition::Fallback
    }

    fn handle_multi(&self, request: &Message, ctx: &RequestCtx<'_>) -> Option<Vec<Message>> {
        self.handle(request, ctx).map(|m| vec![m])
    }

    /// Before parsing, so the implementation checks access control and rate limits itself.
    fn handle_unparsable(&self, _packet: &[u8], _ctx: &RequestCtx<'_>) -> Option<Message> {
        None
    }

    /// Work the responses do not need waits until `end_round`.
    fn begin_round(&self) {}

    fn end_round(&self) {}

    /// Asked on every round, so it must be cheap.
    fn reactor_active(&self) -> bool {
        false
    }

    /// While `reactor_active` is false it must take no more queries.
    fn lane<'a>(&'a self, _poller: &'a Poller) -> Box<dyn Lane + 'a> {
        Box::new(())
    }

    fn handle_stream(
        &self,
        request: &Message,
        ctx: &RequestCtx<'_>,
        out: &mut dyn Transmit,
    ) -> bool {
        let Some(responses) = self.handle_multi(request, ctx) else {
            return false;
        };
        !responses.is_empty()
            && responses
                .iter()
                .all(|response| out.send(response).is_some())
    }

    fn handle_preencoded_stream(
        &self,
        _request: &Message,
        _ctx: &RequestCtx<'_>,
        _out: &mut Writer,
        _emit: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Option<bool> {
        None
    }

    /// RFC 7828: the timeout advertised is the one the connection keeps.
    fn stream_idle_timeout(&self) -> Option<Duration> {
        None
    }
}

#[cfg(test)]
#[path = "../tests/unit/testing/mod.rs"]
mod testing;

#[cfg(test)]
#[path = "../tests/unit/root.rs"]
mod tests;
