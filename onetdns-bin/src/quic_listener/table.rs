//! The connections one listener holds: open ones, closing ones that still answer late packets,
//! the connection IDs that lead to them, and the connection count per client.

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::time::Instant;

use onetdns_core::admission::ClientCounts;
use onetdns_core::shrink_if_sparse;
use onetdns_quic::ClosePeriod;

use super::{
    connection_survives, random_cid, Abandon, QuicService, ServerConn, IDLE_TIMEOUT,
    MAX_CONNECTIONS, MAX_CONNECTIONS_PER_IP,
};
use crate::quic_memory::QuicMemoryLease;
use crate::qworker::QueryDone;
use crate::transport_observe;

/// A closed connection stays in the table until its closing or draining period ends, to answer
/// late packets with the close again and to keep its connection IDs known; RFC 9000 does not let a
/// server that keeps accepting cut the period short. Only the period's state is kept, so the
/// closed connection does not hold its memory budget meanwhile.
pub(super) enum ConnState<C> {
    Open(C),
    Closing(ClosePeriod),
}

pub(super) struct ConnEntry<C> {
    pub(super) state: ConnState<C>,
    pub(super) peer: SocketAddr,
    pub(super) last: Instant,
    /// Tells late answers of a finished connection apart.
    pub(super) epoch: u64,
    pub(super) inflight: usize,
    /// This connection's share of the global QUIC memory budget.
    pub(super) memory: QuicMemoryLease,
}

fn flush<C: ServerConn>(
    conn: &mut C,
    peer: SocketAddr,
    socket: &UdpSocket,
    name: &'static str,
    stage: &'static str,
) {
    while let Some(datagram) = conn.next_datagram() {
        if let Err(error) = socket.send_to(&datagram, peer) {
            transport_observe::record_error(name, stage, Some(peer), error);
        }
    }
}

impl<C: ServerConn> ConnEntry<C> {
    /// Sends the output of an open connection and resizes its memory lease, closing it with
    /// excessive load if the budget refuses. False when closed; the caller then retires it.
    pub(super) fn settle<S: QuicService<Conn = C>>(
        &mut self,
        socket: &UdpSocket,
        stage: &'static str,
    ) -> bool {
        let ConnState::Open(conn) = &mut self.state else {
            return false;
        };
        flush(conn, self.peer, socket, S::NAME, stage);
        if !self.memory.refresh(conn.retained_payload_bytes()) {
            transport_observe::record_error(
                S::NAME,
                "memory_budget",
                Some(self.peer),
                "Total QUIC connection memory budget exceeded",
            );
            S::abandon(conn, Abandon::ExcessiveLoad);
            flush(conn, self.peer, socket, S::NAME, stage);
        }
        !conn.is_closed()
    }
}

/// The three maps are always updated together.
pub(super) struct ConnTable<S: QuicService> {
    pub(super) conns: HashMap<Vec<u8>, ConnEntry<S::Conn>>,
    /// Destination connection ID of a packet to the connection key.
    pub(super) aliases: HashMap<Vec<u8>, Vec<u8>>,
    pub(super) clients: ClientCounts,
}

impl<S: QuicService> ConnTable<S> {
    pub(super) fn new() -> Self {
        Self {
            conns: HashMap::new(),
            aliases: HashMap::new(),
            clients: ClientCounts::new(MAX_CONNECTIONS_PER_IP, MAX_CONNECTIONS),
        }
    }

    pub(super) fn key_for(&self, dcid: &[u8]) -> Vec<u8> {
        self.aliases
            .get(dcid)
            .cloned()
            .unwrap_or_else(|| dcid.to_vec())
    }

    pub(super) fn insert(&mut self, dcid: Vec<u8>, key: Vec<u8>, entry: ConnEntry<S::Conn>) {
        self.clients.add(entry.peer.ip());
        self.conns.insert(key.clone(), entry);
        self.aliases.insert(dcid, key);
    }

    pub(super) fn remove(&mut self, key: &[u8]) {
        if let Some(entry) = self.conns.remove(key) {
            self.clients.remove(entry.peer.ip());
        }
        self.aliases.retain(|_, primary| primary.as_slice() != key);
        self.shrink();
    }

    /// Keeps only the closing or draining state, or removes the connection once that is over too.
    /// The lease shrinks to match; if the close datagram needs more and the budget refuses, the
    /// current lease stays, which the base charge covers. Called on an open connection, it removes
    /// it.
    pub(super) fn retire(&mut self, key: &[u8]) {
        let Some(mut entry) = self.conns.remove(key) else {
            return;
        };
        let period = match entry.state {
            ConnState::Open(conn) => conn.into_close_period(),
            ConnState::Closing(period) => Some(period),
        };
        let Some(period) = period else {
            self.clients.remove(entry.peer.ip());
            self.remove(key);
            return;
        };
        entry.memory.refresh(period.retained_bytes());
        entry.state = ConnState::Closing(period);
        self.conns.insert(key.to_vec(), entry);
    }

    /// Drops idle connections without notice, as RFC 9000 idle timeout does. Closing connections
    /// are dropped too once idle, so an inflated RTT cannot stretch their period and hold a slot.
    pub(super) fn evict_idle(&mut self) {
        let now = Instant::now();
        self.conns
            .retain(|_, entry| now.duration_since(entry.last) < IDLE_TIMEOUT);
        self.aliases
            .retain(|_, primary| self.conns.contains_key(primary));
        self.clients.clear();
        for entry in self.conns.values() {
            self.clients.add(entry.peer.ip());
        }
        self.shrink();
    }

    /// Drops everything without notice. Used after a panic, when close frames built from the state
    /// could not be trusted.
    pub(super) fn clear(&mut self) {
        self.conns.clear();
        self.aliases.clear();
        self.clients.clear();
    }

    fn shrink(&mut self) {
        shrink_if_sparse(&mut self.conns);
        shrink_if_sparse(&mut self.aliases);
        self.clients.shrink();
    }

    pub(super) fn unique_cid(&self) -> Vec<u8> {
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
        done: &mut Vec<QueryDone>,
        now_ms: u64,
    ) {
        let mut closed: Vec<Vec<u8>> = Vec::new();
        for d in done.drain(..) {
            let Some(entry) = self.conns.get_mut(&d.conn_key) else {
                continue;
            };
            if entry.epoch != d.epoch {
                continue;
            }
            entry.inflight = entry.inflight.saturating_sub(1);
            let Some(wire) = d.wire else {
                continue;
            };
            // A closed connection has nowhere to put an answer; trying would log a normal close as
            // a send failure.
            let ConnState::Open(conn) = &mut entry.state else {
                continue;
            };
            if conn.is_closed() {
                continue;
            }
            conn.set_now(now_ms);
            let sent = S::send_answer(conn, d.stream_id, wire, d.max_age);
            connection_survives::<S>(conn, entry.peer, sent);
            if !entry.settle::<S>(socket, "send_datagram") {
                closed.push(d.conn_key);
            }
        }
        for key in closed {
            self.retire(&key);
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
                        closed.push(key.clone());
                    }
                }
                ConnState::Closing(period) => {
                    if period.is_over(now_ms) {
                        ended.push(key.clone());
                    }
                }
            }
        }
        for key in closed {
            self.retire(&key);
        }
        for key in ended {
            self.remove(&key);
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
                closed.push(key.clone());
            }
        }
        for key in closed {
            self.retire(&key);
        }
    }

    /// Closes the open connections with no query in flight. Returns whether any stays open.
    pub(super) fn close_finished(&mut self, socket: &UdpSocket, now_ms: u64) -> bool {
        let mut closed = Vec::new();
        let mut open = false;
        for (key, entry) in self.conns.iter_mut() {
            let ConnState::Open(conn) = &mut entry.state else {
                continue;
            };
            if entry.inflight > 0 {
                open = true;
                continue;
            }
            conn.set_now(now_ms);
            S::abandon(conn, Abandon::Shutdown);
            flush(conn, entry.peer, socket, S::NAME, "shutdown_send");
            closed.push(key.clone());
        }
        for key in closed {
            self.retire(&key);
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
                flush(conn, entry.peer, socket, S::NAME, "shutdown_send");
            }
        }
        self.clear();
    }
}
