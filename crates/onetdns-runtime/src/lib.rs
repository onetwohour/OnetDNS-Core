//! Serves DNS clients over UDP and TCP on threads that each own their sockets, and defines what a
//! transport and the handler that answers its queries ask of each other.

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

/// Tells more apart than `onetdns_core::Transport`, which it converts into.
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

    /// Only stream transports: a transfer does not fit one UDP response, and DoH and DoQ framing
    /// assumes one response per query.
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

/// Transport details a handler learned from its protocol, passed to the shared pipeline.
#[derive(Debug, Clone)]
pub struct RequestCtx<'a> {
    /// Replaced by the original client address after the PROXY protocol.
    pub src: SocketAddr,
    pub transport: Transport,

    /// The wire bytes before parsing, for paths that need them.
    pub raw: Option<&'a [u8]>,

    /// The identity the transport verified: the `mtls:` one a client certificate proved, else the
    /// `token:` one of a DoH path token a client entry lists. None for a client the transport did
    /// not authenticate.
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
    /// Parse and take the normal path.
    Fallback,

    /// The output buffer holds a complete response.
    Respond,

    /// Send nothing: rate limiting or policy chose silence.
    Drop,
}

/// Both clocks, read once for the requests handled together: `instant` times the work from when
/// they were read, and `uptime` ages cached answers, since only it counts the time the system
/// slept.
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

/// Which query on which connection an answer is for. Every datagram has the same.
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
    /// The output buffer holds a complete response, or nothing when none is to be sent.
    Respond,

    /// The response comes from a later `Lane::advance`.
    Submitted,

    /// The query must go upstream, and the lane has no room for it.
    Full,

    /// Only the synchronous path can resolve it.
    Fallback,
}

/// The queries one thread keeps in flight. Its sockets are in the poller `Handler::lane` got, under
/// tags that leave `onetdns_core::poll::WAITER` clear. Each round the thread submits what it read,
/// calls `advance`, then waits. The default methods leave every query to the synchronous path.
pub trait Lane {
    /// Answers in `out` what waits on no upstream, and starts resolving the rest for `tag`. The
    /// query was read at `received`, before `now` if it waited for room.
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

    /// Whether `submit` would find room for a query that must go upstream.
    fn has_room(&mut self) -> bool {
        true
    }

    /// Whether a client still waits for its answer here or a resolution runs. The drain at shutdown
    /// lasts until neither does, whatever connections the lane keeps.
    fn busy(&self) -> bool {
        false
    }

    /// When the lane has something to do though its sockets stay quiet, such as a retry.
    fn next_wake(&self) -> Option<Instant> {
        None
    }

    /// Moves on the exchanges whose sockets are `ready` and those whose time has come, and leaves
    /// what ended with `sink`, encoded in `out`.
    fn advance(
        &mut self,
        _ready: &[Ready],
        _now: Instant,
        _out: &mut Writer,
        _sink: &mut dyn LaneSink,
    ) {
    }
}

/// Every query a lane took comes back once, even if resolving it panicked: its connection waits.
pub trait LaneSink {
    /// An empty `wire` ends the query without an answer.
    fn answer(&mut self, asker: &Asker, wire: &[u8]);

    /// Hands a query the lane could not finish to the synchronous path. `received` is when it came.
    fn hold(&mut self, asker: Asker, packet: Box<[u8]>, received: Instant);
}

impl Lane for () {}

/// How a transport puts responses on the wire.
pub trait Transmit {
    /// Encodes `response` and sends it. Returns the DNS message that went out, without the
    /// transport's framing or encryption, or None when nothing did.
    fn send(&mut self, response: &Message) -> Option<&[u8]>;
}

/// Every default method means "this optimisation is not used", so an implementation only needs
/// `handle`; the fast paths and the lane are optional overrides.
pub trait Handler: Send + Sync + 'static {
    /// `None` sends no response.
    fn handle(&self, request: &Message, ctx: &RequestCtx<'_>) -> Option<Message>;

    /// Sends the response through `out`, which tells the handler what went out. `received` is when
    /// the request was read. True when a response went out.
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

    /// Tries to answer a query without parsing it: a cache hit goes out without parsing, response
    /// assembly or name compression, patching only the transaction ID, query name case and TTLs of
    /// the stored wire.
    fn handle_wire(
        &self,
        _packet: &[u8],
        _ctx: &RequestCtx<'_>,
        _out: &mut Writer,
        _now: Now,
    ) -> WireDisposition {
        WireDisposition::Fallback
    }

    /// `handle_wire` without resolving: answers only what waits on no upstream, so a reader leaves
    /// the rest to a spare.
    fn handle_wire_local(
        &self,
        _packet: &[u8],
        _ctx: &RequestCtx<'_>,
        _out: &mut Writer,
        _now: Now,
    ) -> WireDisposition {
        WireDisposition::Fallback
    }

    /// Used by zone transfers.
    fn handle_multi(&self, request: &Message, ctx: &RequestCtx<'_>) -> Option<Vec<Message>> {
        self.handle(request, ctx).map(|m| vec![m])
    }

    /// Dropping the packet leaves the client waiting until its deadline and retrying; RFC 8906 asks
    /// for a response code even to queries we do not understand. This runs before parsing, so the
    /// normal path's access control and rate limiting have not run; implementations must check
    /// both. `packet` has at least the 12-byte header and QR 0.
    fn handle_unparsable(&self, _packet: &[u8], _ctx: &RequestCtx<'_>) -> Option<Message> {
        None
    }

    /// A worker calls this before it handles a round of queries and `end_round` once their
    /// responses are sent, so work the responses do not need, such as queuing query log entries,
    /// does not delay them.
    fn begin_round(&self) {}

    fn end_round(&self) {}

    /// Whether the UDP workers of a reactor server drive lanes now. They ask on every round and
    /// change over when the answer does, so keep it cheap.
    fn reactor_active(&self) -> bool {
        false
    }

    /// A lane for the calling thread. While `reactor_active` is false it must take no more queries:
    /// a UDP worker leaves its lane once it is not busy.
    fn lane<'a>(&'a self, _poller: &'a Poller) -> Box<dyn Lane + 'a> {
        Box::new(())
    }

    /// Streams responses one at a time through `out` for stream transports, stopping at the first
    /// that does not go out; true when every response went out.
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

    /// Sends wire that is already encoded, such as a zone transfer, without re-encoding. `None`
    /// when this path is not used; the caller then takes the normal stream path.
    fn handle_preencoded_stream(
        &self,
        _request: &Message,
        _ctx: &RequestCtx<'_>,
        _out: &mut Writer,
        _emit: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Option<bool> {
        None
    }

    /// How long a stream connection stays open waiting for its next query. A handler that
    /// advertises an EDNS TCP Keepalive timeout returns it here, since RFC 7828 has the server
    /// advertise the timeout the connection keeps. None keeps the transport's own.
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
