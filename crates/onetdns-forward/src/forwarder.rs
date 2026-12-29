//! Forwarding a query: the strategy that picks upstreams, failing over, and racing them in
//! parallel.

mod walk;

use std::net::SocketAddr;
use std::sync::atomic::AtomicUsize;
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use onetdns_core::workers::{Closures, Pool};
use onetdns_proto::{Message, RecordType};
use onetdns_tls::TrustStore;

use crate::classify::RespClass;
use crate::deadline::attempt_timeout;
use crate::source::note_response_source;
use crate::stats::{ForwardStats, UpstreamStat};
use crate::trust::system_trust;
use crate::udp::UPSTREAM_UDP_PAYLOAD;
use crate::upstream::{exchange_one, Endpoint, Transport, Upstream};
use crate::{next_id, with_query_wire, ForwardError};
use walk::account;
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
    /// Threads the Parallel strategy asks upstreams on.
    parallel: Arc<Pool<Closures>>,
    /// None uses the system store.
    trust: Option<Arc<TrustStore>>,
    stats: Arc<[Arc<UpstreamStat>]>,
    /// The reactor can ask every upstream: each straight at its address, in plain DNS, over TLS or
    /// over QUIC.
    reactor: bool,
    /// Some upstream is asked over QUIC.
    quic: bool,
}

impl Drop for Forwarder {
    /// The parallel threads leave with the forwarder rather than after `workers::IDLE`, so the
    /// one a reload replaced does not keep their places; a thread still asking finishes alone.
    fn drop(&mut self) {
        self.parallel.close(Some(Instant::now()));
    }
}

impl Forwarder {
    /// Plain UDP upstreams.
    pub fn new(upstreams: Vec<SocketAddr>, timeout: Duration) -> Self {
        Self::with_upstreams(upstreams.into_iter().map(Upstream::udp).collect(), timeout)
    }

    pub fn with_upstreams(upstreams: Vec<Upstream>, timeout: Duration) -> Self {
        let stats = (0..upstreams.len()).map(|_| Arc::default()).collect();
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
            parallel: Pool::new("onetdns-forward-parallel", Closures, 0),
            trust: None,
            stats,
        }
    }

    /// The control plane reads current stats through it.
    pub fn stats_handle(&self) -> ForwardStats {
        ForwardStats {
            labels: self.labels.iter().map(|label| label.to_string()).collect(),
            keys: self.upstreams.iter().map(Upstream::key).collect(),
            stats: self.stats.clone(),
        }
    }

    /// Upstreams `previous` also counts keep its stats: queries still finishing on the forwarder
    /// this one replaces count toward them, and what was learned, recent failures too, stays.
    pub fn with_stats_of(mut self, previous: &ForwardStats) -> Self {
        self.stats = self
            .upstreams
            .iter()
            .zip(self.stats.iter())
            .map(|(upstream, fresh)| {
                let key = upstream.key();
                previous
                    .keys
                    .iter()
                    .position(|kept| *kept == key)
                    .map_or_else(|| fresh.clone(), |index| previous.stats[index].clone())
            })
            .collect();
        self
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

    #[cfg(test)]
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
            let upstream = walk.upstream(self, positions.start);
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

    /// Asks a batch at a time on `parallel` threads; this thread asks the upstreams none is free
    /// for. An upstream left unasked when the batch runs out of time is not held against it.
    /// A final answer ends the walk even when it arrives after a faster one that was not final: a
    /// fast "don't know" must not become the answer. Each thread counts its own exchange, so one
    /// that ends after the walk has its answer still counts.
    fn resolve_parallel(
        &self,
        request: &Message,
        query: &UpstreamQuery,
        mut walk: Walk,
    ) -> Result<(Message, usize), ForwardError> {
        let batch = self.batch();
        let trust = self.trust();
        let wire_id = query.id;
        let shared_wire: Arc<[u8]> = Arc::from(query.wire.as_slice());
        let shared_request = Arc::new(request.clone());

        while let Some((positions, timeout)) = walk.take(batch, batch) {
            let batch_deadline = crate::deadline::deadline_after(timeout);
            let (tx, rx) = mpsc::channel::<JobResult>();
            let mut submitted = 0usize;
            let mut unsent = Vec::new();
            for position in positions {
                let index = walk.upstream(self, position);
                let job_upstream = self.upstreams[index].clone();
                let job_wire = shared_wire.clone();
                let job_request = shared_request.clone();
                let job_trust = trust.clone();
                let job_stats = self.stats.clone();
                let tx = tx.clone();
                let ran = self.parallel.submit(Box::new(move || {
                    let remaining = batch_deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return;
                    }
                    let started = Instant::now();
                    let result = exchange_one(
                        &job_upstream,
                        &job_wire,
                        wire_id,
                        &job_request,
                        remaining,
                        &job_trust,
                    );
                    let result = account(
                        &job_upstream,
                        &job_stats[index],
                        started.elapsed(),
                        result,
                        &job_request,
                    );
                    let _ = tx.send((index, result));
                }));
                match ran {
                    Ok(()) => submitted += 1,
                    Err(_) => unsent.push(index),
                }
            }
            drop(tx);

            for (asked, &index) in unsent.iter().enumerate() {
                let Some(timeout) = attempt_timeout(batch_deadline, unsent.len() - asked) else {
                    break;
                };
                if let Some(answer) = self.ask(&mut walk, index, request, query, timeout, &trust) {
                    return Ok((answer, index));
                }
            }
            if let Some(found) = first_final(&rx, submitted, batch_deadline, &mut walk) {
                return Ok(found);
            }
        }
        walk.finish()
    }
}

type JobResult = (usize, Result<(Message, RespClass), ForwardError>);

/// The first final answer of `submitted` jobs, counting the rest into `walk`. One already sent
/// counts past the deadline too: the upstreams the pool refused may have used it up on this thread.
fn first_final(
    rx: &mpsc::Receiver<JobResult>,
    submitted: usize,
    deadline: Instant,
    walk: &mut Walk,
) -> Option<(Message, usize)> {
    for _ in 0..submitted {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let received = if remaining.is_zero() {
            rx.try_recv().ok()
        } else {
            rx.recv_timeout(remaining).ok()
        };
        let (index, result) = received?;
        if let Some(answer) = walk.choose(index, result) {
            return Some((answer, index));
        }
    }
    None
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
    with_query_wire(request, <[u8]>::to_vec)
}

#[cfg(test)]
mod tests;
