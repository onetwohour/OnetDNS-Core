//! Forwarding a query: the strategy that picks upstreams, failing over, and racing them in
//! parallel.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_proto::{Message, RecordType};
use onetdns_tls::TrustStore;

use crate::classify::{keep_best, observe_non_final, response_class, RespClass};
use crate::deadline::{attempt_timeout, deadline_after};
use crate::parallel::{
    acquire_parallel_slots, release_parallel_slot, submit_parallel_job, ParallelSlot,
};
use crate::source::note_response_source;
use crate::stats::{ForwardStats, UpstreamStat};
use crate::trust::system_trust;
use crate::udp::UPSTREAM_UDP_PAYLOAD;
use crate::upstream::{exchange_one, Upstream};
use crate::{next_id, ForwardError};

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

/// Upstreams ranked without allocating; past this many, the ranking goes on the heap.
const RANKED_ON_STACK: usize = 16;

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
        Self {
            labels: upstreams.iter().map(|up| up.label().into()).collect(),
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

    fn trust(&self) -> Arc<TrustStore> {
        self.trust.clone().unwrap_or_else(system_trust)
    }

    /// Picks a fresh outgoing transaction ID and restores the original on the response: reusing the
    /// client's ID upstream would make it predictable and spoofing easier. Clears AD: relaying an
    /// authenticity flag this server did not check would make clients take the answer as validated.
    pub fn resolve(&self, request: &Message) -> Result<Message, ForwardError> {
        let n = self.upstreams.len();
        if n == 0 {
            return Err(ForwardError::NoUpstream);
        }

        let mut wire = upstream_wire(request)?;
        let wire_id = next_id();
        wire[0..2].copy_from_slice(&wire_id.to_be_bytes());
        let deadline = deadline_after(self.timeout);

        if self.strategy == Strategy::Parallel {
            return self.resolve_parallel(request, &wire, wire_id, deadline);
        }
        if self.strategy == Strategy::QueryStatistics {
            return self.resolve_by_statistics(request, &wire, wire_id, deadline);
        }

        let start = match self.strategy {
            Strategy::RoundRobin => self.rr.fetch_add(1, Ordering::Relaxed) % n,
            _ => 0,
        };
        self.resolve_sequential(start, request, &wire, wire_id, deadline)
    }

    /// Orders upstreams by latency EWMA and consecutive failures. Failing upstreams sink but are
    /// never excluded, so they keep a chance to show recovery.
    fn resolve_by_statistics(
        &self,
        request: &Message,
        wire: &[u8],
        wire_id: u16,
        deadline: Instant,
    ) -> Result<Message, ForwardError> {
        let n = self.upstreams.len();
        // The shared counter is written only while some upstream still lacks samples.
        let probe_start = if self.stats.iter().any(|stat| stat.unmeasured()) {
            self.rr.fetch_add(1, Ordering::Relaxed)
        } else {
            0
        };
        let mut on_stack = [(0.0, 0); RANKED_ON_STACK];
        let mut on_heap = Vec::new();
        let order = if n <= RANKED_ON_STACK {
            &mut on_stack[..n]
        } else {
            on_heap.resize(n, (0.0, 0));
            &mut on_heap[..]
        };
        for (index, (rank, slot)) in order.iter_mut().enumerate() {
            *rank = self.stats[index].rank(index, n, probe_start);
            *slot = index;
        }
        order.sort_unstable_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));

        let mut last = ForwardError::Timeout;
        let mut best: Option<(RespClass, Message)> = None;
        let trust = self.trust();
        let total = order.len();
        for (position, &(_, idx)) in order.iter().enumerate() {
            let Some(remaining) = attempt_timeout(deadline, total - position) else {
                break;
            };
            let started = Instant::now();
            match exchange_one(
                &self.upstreams[idx],
                wire,
                wire_id,
                request,
                remaining,
                &trust,
            ) {
                Ok(mut resp) => {
                    resp.header.id = request.header.id;
                    let class = response_class(request, &resp);

                    self.record_upstream_result(idx, started.elapsed(), class == RespClass::Final);
                    match class {
                        RespClass::Final => {
                            note_response_source(&self.labels[idx]);
                            return Ok(resp);
                        }
                        cls => {
                            observe_non_final(&self.upstreams[idx], cls, request, &resp);
                            keep_best(&mut best, cls, resp);
                        }
                    }
                }
                Err(error) => {
                    self.record_upstream_result(idx, started.elapsed(), false);
                    last = error;
                }
            }
        }
        best.map(|(_, message)| message).ok_or(last)
    }

    /// Only final answers count as success. Counting referrals or empty answers would keep an
    /// upstream that cannot answer at the top.
    pub(crate) fn record_upstream_result(&self, index: usize, elapsed: Duration, success: bool) {
        self.stats[index].record(elapsed, success);
    }

    /// Splits the total deadline across the attempts left.
    fn resolve_sequential(
        &self,
        start: usize,
        request: &Message,
        wire: &[u8],
        wire_id: u16,
        deadline: Instant,
    ) -> Result<Message, ForwardError> {
        let n = self.upstreams.len();
        let mut last = ForwardError::Timeout;
        let mut best: Option<(RespClass, Message)> = None;
        let trust = self.trust();
        for k in 0..n {
            let Some(remaining) = attempt_timeout(deadline, n - k) else {
                break;
            };
            let idx = (start + k) % n;
            let up = &self.upstreams[idx];
            let started = Instant::now();
            match exchange_one(up, wire, wire_id, request, remaining, &trust) {
                Ok(mut resp) => {
                    resp.header.id = request.header.id;
                    let cls = response_class(request, &resp);
                    self.record_upstream_result(idx, started.elapsed(), cls == RespClass::Final);
                    match cls {
                        RespClass::Final => {
                            note_response_source(&self.labels[idx]);
                            return Ok(resp);
                        }

                        cls => {
                            observe_non_final(up, cls, request, &resp);
                            keep_best(&mut best, cls, resp);
                        }
                    }
                }
                Err(e) => {
                    self.record_upstream_result(idx, started.elapsed(), false);
                    last = e;
                }
            }
        }
        best.map(|(_, m)| m).ok_or(last)
    }

    /// Picks by response class, not arrival: a final answer beats a referral or empty answer even
    /// when it arrives later. A fast "don't know" must not become the answer.
    #[expect(clippy::too_many_lines)]
    fn resolve_parallel(
        &self,
        request: &Message,
        wire: &[u8],
        wire_id: u16,
        deadline: Instant,
    ) -> Result<Message, ForwardError> {
        use std::sync::mpsc;

        let n = self.upstreams.len();
        let batch_size = if self.parallel_limit == 0 {
            n
        } else {
            self.parallel_limit.min(n).max(1)
        };
        let start = self.rr.fetch_add(batch_size, Ordering::Relaxed) % n;
        let mut attempted = 0usize;
        let mut last = ForwardError::Timeout;
        let mut best: Option<(RespClass, Message)> = None;
        let trust = self.trust();
        let shared_wire: Arc<[u8]> = Arc::from(wire);
        let shared_request = Arc::new(request.clone());

        while attempted < n {
            let batches_left = (n - attempted).div_ceil(batch_size);
            let Some(batch_timeout) = attempt_timeout(deadline, batches_left) else {
                break;
            };
            let batch_deadline = deadline_after(batch_timeout);
            let wanted = batch_size.min(n - attempted);
            let granted = acquire_parallel_slots(wanted);

            if granted == 0 {
                let idx = (start + attempted) % n;
                let upstream = &self.upstreams[idx];
                let Some(remaining) = attempt_timeout(deadline, n - attempted) else {
                    break;
                };
                attempted += 1;
                let started = Instant::now();
                match exchange_one(upstream, wire, wire_id, request, remaining, &trust) {
                    Ok(mut response) => {
                        response.header.id = request.header.id;
                        let class = response_class(request, &response);
                        self.record_upstream_result(
                            idx,
                            started.elapsed(),
                            class == RespClass::Final,
                        );
                        match class {
                            RespClass::Final => {
                                note_response_source(&self.labels[idx]);
                                return Ok(response);
                            }
                            class => {
                                observe_non_final(upstream, class, request, &response);
                                keep_best(&mut best, class, response);
                            }
                        }
                    }
                    Err(error) => {
                        self.record_upstream_result(idx, started.elapsed(), false);
                        last = error;
                    }
                }
                continue;
            }

            type JobResult = (usize, Duration, Result<Message, ForwardError>);
            let (tx, rx) = mpsc::channel::<JobResult>();
            let mut submitted = 0usize;
            let mut synchronous = Vec::new();
            for offset in 0..granted {
                let index = (start + attempted + offset) % n;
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
                        exchange_one(upstream, wire, wire_id, request, remaining, &trust)
                    };
                    synchronous.push((index, started.elapsed(), result));
                }
            }
            drop(tx);
            attempted += granted;

            let mut handle_result = |index: usize,
                                     elapsed: Duration,
                                     result: Result<Message, ForwardError>|
             -> Option<Message> {
                match result {
                    Ok(mut response) => {
                        response.header.id = request.header.id;
                        let class = response_class(request, &response);
                        self.record_upstream_result(index, elapsed, class == RespClass::Final);
                        match class {
                            RespClass::Final => {
                                note_response_source(&self.labels[index]);
                                return Some(response);
                            }
                            class => {
                                let upstream = &self.upstreams[index];
                                observe_non_final(upstream, class, request, &response);
                                keep_best(&mut best, class, response);
                            }
                        }
                    }
                    Err(error) => {
                        self.record_upstream_result(index, elapsed, false);
                        last = error;
                    }
                }
                None
            };
            for (index, elapsed, result) in synchronous {
                if let Some(response) = handle_result(index, elapsed, result) {
                    return Ok(response);
                }
            }
            for _ in 0..submitted {
                let remaining = batch_deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match rx.recv_timeout(remaining) {
                    Ok((index, elapsed, result)) => {
                        if let Some(response) = handle_result(index, elapsed, result) {
                            return Ok(response);
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => break,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        }

        best.map(|(_, message)| message).ok_or(last)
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
