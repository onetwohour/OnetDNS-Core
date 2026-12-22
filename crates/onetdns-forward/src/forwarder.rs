//! Forwarding a query: the strategy that picks upstreams, failing over, and racing them in
//! parallel.

mod walk;

use std::net::SocketAddr;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_proto::{Message, RecordType};
use onetdns_tls::TrustStore;

use crate::parallel::{
    acquire_parallel_slots, release_parallel_slot, submit_parallel_job, ParallelSlot,
};
use crate::source::note_response_source;
use crate::stats::{ForwardStats, UpstreamStat};
use crate::trust::system_trust;
use crate::udp::UPSTREAM_UDP_PAYLOAD;
use crate::upstream::{exchange_one, Endpoint, Transport, Upstream};
use crate::{next_id, ForwardError};
pub(crate) use walk::Walk;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Strategy {
    /// Tries in order, so the first upstream is effectively primary.
    #[default]
    Sequential,

    RoundRobin,

    /// Picks by observed latency and success rate.
    QueryStatistics,

    /// Sends to several at once and takes the fastest answer: lower latency, more upstream load.
    Parallel,
}

pub struct Forwarder {
    upstreams: Vec<Upstream>,
    /// Each upstream's [`Upstream::label`], built once since every answer notes one.
    labels: Box<[Box<str>]>,
    /// Per request.
    timeout: Duration,
    strategy: Strategy,
    rr: AtomicUsize,
    /// Upstreams tried at once under Parallel.
    parallel_limit: usize,
    /// None uses the system store.
    trust: Option<Arc<TrustStore>>,
    stats: Arc<Vec<UpstreamStat>>,
    /// The reactor can ask every upstream: each straight at its address, in plain DNS, over TLS or
    /// over QUIC.
    reactor: bool,
    /// Some upstream is asked over QUIC.
    quic: bool,
}

impl Forwarder {
    /// Plain UDP upstreams.
    pub fn new(upstreams: Vec<SocketAddr>, timeout: Duration) -> Self {
        Self::with_upstreams(upstreams.into_iter().map(Upstream::udp).collect(), timeout)
    }

    pub fn with_upstreams(upstreams: Vec<Upstream>, timeout: Duration) -> Self {
        let stats = Arc::new(
            (0..upstreams.len())
                .map(|_| UpstreamStat::default())
                .collect::<Vec<_>>(),
        );
        let quic =
            |up: &Upstream| matches!(up.transport, Transport::Doq { .. } | Transport::Doh3 { .. });
        Self {
            labels: upstreams.iter().map(|up| up.label().into()).collect(),
            reactor: upstreams.iter().all(|up| {
                matches!(up.endpoint, Endpoint::Direct(_))
                    && (matches!(
                        up.transport,
                        Transport::Udp
                            | Transport::Tcp
                            | Transport::Dot { .. }
                            | Transport::Doh { .. }
                    ) || quic(up))
            }),
            quic: upstreams.iter().any(quic),
            upstreams,
            timeout,
            strategy: Strategy::Sequential,
            rr: AtomicUsize::new(0),
            parallel_limit: 0,
            trust: None,
            stats,
        }
    }

    /// The control plane reads current stats through it.
    pub fn stats_handle(&self) -> ForwardStats {
        ForwardStats {
            labels: self.labels.iter().map(|label| label.to_string()).collect(),
            stats: self.stats.clone(),
        }
    }

    pub fn with_strategy(mut self, s: Strategy) -> Self {
        self.strategy = s;
        self
    }

    /// Higher limits load upstreams more.
    pub fn with_parallel_limit(mut self, limit: usize) -> Self {
        self.parallel_limit = limit;
        self
    }

    /// Without one, the system store is used.
    pub fn with_trust(mut self, trust: Arc<TrustStore>) -> Self {
        self.trust = Some(trust);
        self
    }

    pub fn upstreams(&self) -> &[Upstream] {
        &self.upstreams
    }

    /// The label of upstream `upstream`, an index into [`Forwarder::upstreams`].
    pub fn label(&self, upstream: usize) -> &str {
        &self.labels[upstream]
    }

    /// Whether the event-driven reactor can ask every upstream now: each straight at its address,
    /// in plain DNS, over TLS or over QUIC, and no QUIC connection needs its certificate checked
    /// for revocation. The check may wait on the network, so the reactor runs it only for DoT and
    /// DoH, on the thread that makes the connection.
    pub fn reactor_can_ask(&self) -> bool {
        self.reactor && !(self.quic && crate::trust::checks_revocation())
    }

    /// How long one query may take across all its upstreams.
    #[cfg(unix)]
    pub(crate) fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Upstreams asked at once: under Parallel all of them or `parallel_limit`, otherwise one.
    pub(crate) fn batch(&self) -> usize {
        match self.strategy {
            Strategy::Parallel if self.parallel_limit != 0 => {
                self.parallel_limit.min(self.upstreams.len()).max(1)
            }
            Strategy::Parallel => self.upstreams.len(),
            _ => 1,
        }
    }

    fn trust(&self) -> Arc<TrustStore> {
        self.trust.clone().unwrap_or_else(|| system_trust().clone())
    }

    /// Borrowed, so a caller per query does not write the shared count.
    pub(crate) fn trust_store(&self) -> &TrustStore {
        self.trust.as_deref().unwrap_or_else(|| system_trust())
    }

    /// Picks a fresh outgoing transaction ID and restores the original on the response: reusing the
    /// client's ID upstream would make it predictable and spoofing easier. Clears AD: relaying an
    /// authenticity flag this server did not check would make clients take the answer as validated.
    pub fn resolve(&self, request: &Message) -> Result<Message, ForwardError> {
        if self.upstreams.is_empty() {
            return Err(ForwardError::NoUpstream);
        }
        let query = UpstreamQuery::of(request)?;
        let walk = Walk::start(self);
        let (answer, upstream) = if self.strategy == Strategy::Parallel {
            self.resolve_parallel(request, &query, walk)
        } else {
            self.resolve_in_turn(request, &query, walk)
        }?;
        note_response_source(&self.labels[upstream]);
        Ok(answer)
    }

    /// Only final answers count as success. Counting referrals or empty answers would keep an
    /// upstream that cannot answer at the top.
    pub(crate) fn record_upstream_result(&self, index: usize, elapsed: Duration, success: bool) {
        self.stats[index].record(elapsed, success);
    }

    /// Asks one upstream at a time.
    fn resolve_in_turn(
        &self,
        request: &Message,
        query: &UpstreamQuery,
        mut walk: Walk,
    ) -> Result<(Message, usize), ForwardError> {
        let trust = self.trust_store();
        while let Some((positions, timeout)) = walk.take(1, 1) {
            let upstream = walk.upstream(positions.start);
            if let Some(answer) = self.ask(&mut walk, upstream, request, query, timeout, trust) {
                return Ok((answer, upstream));
            }
        }
        walk.finish()
    }

    /// Asks `upstream` on this thread; Some with the final answer.
    fn ask(
        &self,
        walk: &mut Walk,
        upstream: usize,
        request: &Message,
        query: &UpstreamQuery,
        timeout: Duration,
        trust: &TrustStore,
    ) -> Option<Message> {
        let started = Instant::now();
        let result = exchange_one(
            &self.upstreams[upstream],
            &query.wire,
            query.id,
            request,
            timeout,
            trust,
        );
        walk.settle(self, upstream, started.elapsed(), result, request)
    }

    /// Asks a batch at a time on pool threads. A final answer ends the walk even when it arrives
    /// after a faster one that was not final: a fast "don't know" must not become the answer.
    fn resolve_parallel(
        &self,
        request: &Message,
        query: &UpstreamQuery,
        mut walk: Walk,
    ) -> Result<(Message, usize), ForwardError> {
        use std::sync::mpsc;

        let batch = self.batch();
        let trust = self.trust();
        let wire_id = query.id;
        let shared_wire: Arc<[u8]> = Arc::from(query.wire.as_slice());
        let shared_request = Arc::new(request.clone());

        while walk.left() > 0 {
            let granted = acquire_parallel_slots(batch.min(walk.left()));
            if granted == 0 {
                // No pool thread is free, so this thread asks one upstream itself.
                let Some((positions, timeout)) = walk.take(1, 1) else {
                    break;
                };
                let upstream = walk.upstream(positions.start);
                match self.ask(&mut walk, upstream, request, query, timeout, &trust) {
                    Some(answer) => return Ok((answer, upstream)),
                    None => continue,
                }
            }
            let Some((positions, timeout)) = walk.take(granted, batch) else {
                (0..granted).for_each(|_| release_parallel_slot());
                break;
            };
            let batch_deadline = crate::deadline::deadline_after(timeout);
            type JobResult = (usize, Duration, Result<Message, ForwardError>);
            let (tx, rx) = mpsc::channel::<JobResult>();
            let mut submitted = 0usize;
            let mut synchronous = Vec::new();
            for position in positions.clone() {
                let index = walk.upstream(position);
                let job_upstream = self.upstreams[index].clone();
                let job_wire = shared_wire.clone();
                let job_request = shared_request.clone();
                let job_trust = trust.clone();
                let tx = tx.clone();
                if submit_parallel_job(move || {
                    let _guard = ParallelSlot;
                    let remaining = batch_deadline.saturating_duration_since(Instant::now());
                    let started = Instant::now();
                    let result = if remaining.is_zero() {
                        Err(ForwardError::Timeout)
                    } else {
                        exchange_one(
                            &job_upstream,
                            &job_wire,
                            wire_id,
                            &job_request,
                            remaining,
                            &job_trust,
                        )
                    };
                    let _ = tx.send((index, started.elapsed(), result));
                }) {
                    submitted += 1;
                } else {
                    release_parallel_slot();
                    let remaining = batch_deadline.saturating_duration_since(Instant::now());
                    let started = Instant::now();
                    let result = if remaining.is_zero() {
                        Err(ForwardError::Timeout)
                    } else {
                        let upstream = &self.upstreams[index];
                        exchange_one(upstream, &query.wire, wire_id, request, remaining, &trust)
                    };
                    synchronous.push((index, started.elapsed(), result));
                }
            }
            drop(tx);

            for (index, elapsed, result) in synchronous {
                if let Some(answer) = walk.settle(self, index, elapsed, result, request) {
                    return Ok((answer, index));
                }
            }
            for _ in 0..submitted {
                let remaining = batch_deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let Ok((index, elapsed, result)) = rx.recv_timeout(remaining) else {
                    break;
                };
                if let Some(answer) = walk.settle(self, index, elapsed, result, request) {
                    return Ok((answer, index));
                }
            }
        }
        walk.finish()
    }
}

/// A query as sent upstream.
pub(crate) struct UpstreamQuery {
    pub(crate) wire: Vec<u8>,
    /// The transaction ID in `wire`, which an answer must carry.
    pub(crate) id: u16,
}

impl UpstreamQuery {
    /// Under a fresh random ID: reusing the client's would make it predictable and spoofing easier.
    pub(crate) fn of(request: &Message) -> Result<Self, ForwardError> {
        let mut wire = upstream_wire(request)?;
        let id = next_id();
        wire[0..2].copy_from_slice(&id.to_be_bytes());
        Ok(UpstreamQuery { wire, id })
    }
}

fn upstream_wire(request: &Message) -> Result<Vec<u8>, ForwardError> {
    let capped;
    let request = match request.opt() {
        Some(opt) if opt.class.0 > UPSTREAM_UDP_PAYLOAD => {
            let mut copy = request.clone();
            for record in &mut copy.additionals {
                if record.rtype == RecordType::OPT {
                    record.class.0 = UPSTREAM_UDP_PAYLOAD;
                }
            }
            capped = copy;
            &capped
        }
        _ => request,
    };
    request.try_encode().map_err(|_| ForwardError::BadResponse)
}

#[cfg(test)]
mod tests;
