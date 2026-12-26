//! The connections one listener holds: open ones, and closing ones that still answer late packets.

use std::collections::{HashMap, VecDeque};
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Instant;

use onetdns_core::memory::{map_entry_bytes, queue_entry_bytes};
use onetdns_core::shrink_if_sparse;
use onetdns_core::workers::{waiting_bytes, Flow};
use onetdns_proto::wire::MAX_DNS_WIRE_LEN;
use onetdns_quic::ClosePeriod;

use super::{
    connection_survives, random_cid, send_datagram, Abandon, ConnKey, QuicService, ServerConn,
    IDLE_TIMEOUT,
};
use crate::transport::observe;
use crate::transport::quic_memory::{QuicMemoryLease, LEASE_BYTES};
use crate::transport::qworker::{QueryDone, QueryJob};

/// A closed connection stays in the table until its closing or draining period ends, to answer
/// late packets with the close again and to keep its connection IDs known; RFC 9000 does not let a
/// server that keeps accepting cut the period short. Only the period's state is kept, so the
/// closed connection does not hold its memory budget meanwhile.
pub(super) enum ConnState<C> {
    /// Boxed, so the slots of closing connections and the table's spare slots stay small.
    Open(Box<C>),
    Closing(ClosePeriod),
}

pub(super) struct ConnEntry<C> {
    pub(super) state: ConnState<C>,
    pub(super) peer: SocketAddr,
    pub(super) last: Instant,
    /// Tells late answers of a finished connection apart.
    pub(super) epoch: u64,
    pub(super) inflight: usize,
    /// Its queries take turns at the workers with other connections' queries.
    pub(super) flow: Flow,
    /// This connection's share of the global QUIC memory budget, which its queries in flight and
    /// their answers hold too.
    pub(super) memory: Arc<QuicMemoryLease>,
    pub(super) largest: Largest,
}

/// The capacity of the largest query and answer a connection has had, 0 until it has had one.
/// Until then, one is taken to hold as much as a DNS message can be.
#[derive(Clone, Copy, Default)]
pub(super) struct Largest {
    pub(super) query: usize,
    pub(super) answer: usize,
}

impl Largest {
    fn query_bytes(self) -> usize {
        or_most(self.query)
    }

    fn answer_bytes(self) -> usize {
        or_most(self.answer)
    }
}

fn or_most(largest: usize) -> usize {
    if largest == 0 {
        MAX_DNS_WIRE_LEN
    } else {
        largest
    }
}

fn flush<C: ServerConn>(
    conn: &mut C,
    peer: SocketAddr,
    socket: &UdpSocket,
    name: &'static str,
    stage: &'static str,
) {
    while let Some(datagram) = conn.next_datagram() {
        send_datagram(socket, &datagram, peer, name, stage);
    }
}

impl<C: ServerConn> ConnEntry<C> {
    /// What the entry holds in either state: its slot in the table and its lease.
    pub(super) const KEPT: usize = map_entry_bytes::<(ConnKey, Self)>() + LEASE_BYTES;
    /// What a connection holds once made, before it keeps any buffer: its entry and its state.
    pub(super) const OPENING: usize = Self::KEPT + size_of::<C>();
    /// What a stream of the peer's holds besides its query and answer: its state on the connection
    /// and their places in the workers' queues.
    pub(super) const STREAM: usize =
        C::PEER_STREAM_BYTES + waiting_bytes::<QueryJob>() + queue_entry_bytes::<QueryDone>();

    /// What an open connection holds: its entry, its state and the payload it keeps.
    pub(super) fn holds(conn: &C) -> usize {
        Self::OPENING + conn.retained_payload_bytes()
    }

    /// The streams the peer may have open at once in `room`, each holding [`Self::STREAM`], a query
    /// and an answer as large as `largest` allows. Room for one answer more is kept: the answer
    /// being framed holds the frames cut from it besides its data until its last frame is cut.
    pub(super) fn streams_room(room: usize, largest: Largest) -> u64 {
        let stream = Self::STREAM + largest.query_bytes() + largest.answer_bytes();
        (room.saturating_sub(largest.answer_bytes()) / stream) as u64
    }

    /// The stream data the peer may have sent that the connection has not taken: a query as large
    /// as `largest` allows on each of `open` streams, and never less than the largest request a
    /// stream may carry on top of the `unfinished` ones. The room a request holds comes back only
    /// once it is whole, so requests that each sent part of themselves could otherwise fill the
    /// window and none of them finish.
    pub(super) fn data_room(open: u64, largest: Largest, unfinished: u64) -> u64 {
        open.saturating_mul(largest.query_bytes() as u64)
            .max(unfinished.saturating_add(C::REQUEST_BYTES as u64))
    }

    /// Lets the peer have as many streams open and as much data not yet taken as the lease has
    /// room for with what the connection holds now, sends the output of an open connection with
    /// that credit in it, and charges its lease what it then holds, closing it with excessive load
    /// if that is more than its share of a full budget. False when closed; the caller then retires
    /// it.
    pub(super) fn settle<S: QuicService<Conn = C>>(
        &mut self,
        socket: &UdpSocket,
        stage: &'static str,
    ) -> bool {
        let ConnState::Open(conn) = &mut self.state else {
            return false;
        };
        let room = self.memory.room_with(Self::holds(conn));
        let open = Self::streams_room(room, self.largest);
        conn.allow_peer_streams(open);
        let unfinished = conn.untaken_stream_bytes();
        conn.allow_peer_data(Self::data_room(open, self.largest, unfinished));
        flush(&mut **conn, self.peer, socket, S::NAME, stage);
        if !self.memory.refresh(Self::holds(conn)) {
            observe::record_error(
                S::NAME,
                "memory_budget",
                Some(self.peer),
                "QUIC connection holds more than its share of the full memory budget",
            );
            S::abandon(conn, Abandon::ExcessiveLoad);
            flush(&mut **conn, self.peer, socket, S::NAME, stage);
        }
        !conn.is_closed()
    }
}

pub(super) struct ConnTable<S: QuicService> {
    pub(super) conns: HashMap<ConnKey, ConnEntry<S::Conn>>,
}

impl<S: QuicService> ConnTable<S> {
    pub(super) fn new() -> Self {
        Self {
            conns: HashMap::new(),
        }
    }

    pub(super) fn insert(&mut self, key: ConnKey, entry: ConnEntry<S::Conn>) {
        self.conns.insert(key, entry);
    }

    pub(super) fn remove(&mut self, key: ConnKey) {
        self.conns.remove(&key);
        shrink_if_sparse(&mut self.conns);
    }

    /// Keeps only the closing or draining state, or removes the connection once that is over too.
    /// The lease drops to what the entry and the period hold; if the budget refuses that, it keeps
    /// what the open connection held. Called on an open connection, it removes it.
    pub(super) fn retire(&mut self, key: ConnKey) {
        let Some(mut entry) = self.conns.remove(&key) else {
            return;
        };
        let period = match entry.state {
            ConnState::Open(conn) => conn.into_close_period(),
            ConnState::Closing(period) => Some(period),
        };
        let Some(period) = period else {
            shrink_if_sparse(&mut self.conns);
            return;
        };
        entry
            .memory
            .refresh(ConnEntry::<S::Conn>::KEPT + period.retained_bytes());
        entry.state = ConnState::Closing(period);
        self.conns.insert(key, entry);
    }

    /// Drops idle connections without notice, as RFC 9000 idle timeout does. Closing connections
    /// are dropped too once idle, so an inflated RTT cannot stretch their period and hold a slot.
    pub(super) fn evict_idle(&mut self) {
        let now = Instant::now();
        self.conns
            .retain(|_, entry| now.duration_since(entry.last) < IDLE_TIMEOUT);
        shrink_if_sparse(&mut self.conns);
    }

    /// Drops everything without notice. Used after a panic, when close frames built from the state
    /// could not be trusted.
    pub(super) fn clear(&mut self) {
        self.conns.clear();
    }

    pub(super) fn unique_cid(&self) -> ConnKey {
        loop {
            let cid = random_cid();
            if !self.conns.contains_key(&cid) {
                return cid;
            }
        }
    }

    /// `now_ms` is recorded as the send time; a stale value inflates RTT samples and fires PTO
    /// early.
    pub(super) fn apply_completions(
        &mut self,
        socket: &UdpSocket,
        done: &mut VecDeque<QueryDone>,
        now_ms: u64,
    ) {
        let mut closed = Vec::new();
        for d in done.drain(..) {
            let Some(entry) = self.conns.get_mut(&d.conn_key) else {
                continue;
            };
            if entry.epoch != d.epoch {
                continue;
            }
            entry.inflight = entry.inflight.saturating_sub(1);
            // A closed connection has nowhere to put an answer; trying would log a normal close as
            // a send failure.
            let ConnState::Open(conn) = &mut entry.state else {
                continue;
            };
            if conn.is_closed() {
                continue;
            }
            conn.set_now(now_ms);
            let sent = match d.wire {
                Some(wire) => {
                    entry.largest.answer = entry.largest.answer.max(wire.capacity());
                    S::send_answer(conn, d.stream_id, wire, d.max_age)
                }
                None => S::cancel(conn, d.stream_id),
            };
            // The answer now counts in the connection's payload, which `settle` charges.
            drop(d.charge);
            connection_survives::<S>(conn, entry.peer, sent);
            if !entry.settle::<S>(socket, "send_datagram") {
                closed.push(d.conn_key);
            }
        }
        for key in closed {
            self.retire(key);
        }
    }

    /// Runs due retransmissions and drops connections whose closing period ended.
    pub(super) fn drive_timeouts(&mut self, socket: &UdpSocket, now_ms: u64) {
        let mut closed = Vec::new();
        let mut ended = Vec::new();
        for (key, entry) in self.conns.iter_mut() {
            match &mut entry.state {
                ConnState::Open(conn) => {
                    conn.set_now(now_ms);
                    conn.on_timeout(now_ms);
                    if !entry.settle::<S>(socket, "timeout_send") {
                        closed.push(*key);
                    }
                }
                ConnState::Closing(period) => {
                    if period.is_over(now_ms) {
                        ended.push(*key);
                    }
                }
            }
        }
        for key in closed {
            self.retire(key);
        }
        for key in ended {
            self.remove(key);
        }
    }

    /// Tells every open connection's peer that new requests will not be processed, closing the
    /// connection where that cannot be said.
    pub(super) fn go_away(&mut self, socket: &UdpSocket, now_ms: u64) {
        let mut closed = Vec::new();
        for (key, entry) in self.conns.iter_mut() {
            let ConnState::Open(conn) = &mut entry.state else {
                continue;
            };
            conn.set_now(now_ms);
            if S::go_away(conn).is_err() {
                S::abandon(conn, Abandon::Shutdown);
            }
            if !entry.settle::<S>(socket, "shutdown_send") {
                closed.push(*key);
            }
        }
        for key in closed {
            self.retire(key);
        }
    }

    /// Closes the open connections with no query in flight and every answer acknowledged: one the
    /// congestion window holds back, or one in a lost packet, would go with the connection. Returns
    /// whether any stays open.
    pub(super) fn close_finished(&mut self, socket: &UdpSocket, now_ms: u64) -> bool {
        let mut closed = Vec::new();
        let mut open = false;
        for (key, entry) in self.conns.iter_mut() {
            let ConnState::Open(conn) = &mut entry.state else {
                continue;
            };
            if entry.inflight > 0 || !conn.is_delivered() {
                open = true;
                continue;
            }
            conn.set_now(now_ms);
            S::abandon(conn, Abandon::Shutdown);
            flush(&mut **conn, entry.peer, socket, S::NAME, "shutdown_send");
            closed.push(*key);
        }
        for key in closed {
            self.retire(key);
        }
        open
    }

    /// Sends a close on every open connection and drops them all without waiting out the closing
    /// period. A late packet then draws a stateless reset from the next listener instead of the
    /// close again; both tell the client the connection is gone. Without the close, clients would
    /// wait for their idle timeout.
    pub(super) fn close_all(&mut self, socket: &UdpSocket, now_ms: u64) {
        for entry in self.conns.values_mut() {
            if let ConnState::Open(conn) = &mut entry.state {
                conn.set_now(now_ms);
                S::abandon(conn, Abandon::Shutdown);
                flush(&mut **conn, entry.peer, socket, S::NAME, "shutdown_send");
            }
        }
        self.clear();
    }
}
