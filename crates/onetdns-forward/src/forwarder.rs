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
use crate::udp::UPSTREAM_UDP_PAYLOAD;
use crate::upstream::{exchange_one, Endpoint, Transport, Upstream};
use crate::{next_id, with_query_wire, ForwardError};
use walk::account;
pub(crate) use walk::Walk;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Strategy {
    #[default]
    Sequential,

    RoundRobin,

    QueryStatistics,

    Parallel,
}

pub struct Forwarder {
    upstreams: Vec<Upstream>,
    labels: Box<[Box<str>]>,
    timeout: Duration,
    strategy: Strategy,
    rr: AtomicUsize,
    parallel_limit: usize,
    parallel: Arc<Pool<Closures>>,
    trust: Option<Arc<TrustStore>>,
    stats: Arc<[Arc<UpstreamStat>]>,
    reactor: bool,
}

impl Drop for Forwarder {
    /// Rather than after `workers::IDLE`, or a replaced forwarder would keep their places.
    fn drop(&mut self) {
        self.parallel.close(Some(Instant::now()));
    }
}

impl Forwarder {
    pub fn new(upstreams: Vec<SocketAddr>, timeout: Duration) -> Self {
        Self::with_upstreams(upstreams.into_iter().map(Upstream::udp).collect(), timeout)
    }

    pub fn with_upstreams(upstreams: Vec<Upstream>, timeout: Duration) -> Self {
        let stats = (0..upstreams.len()).map(|_| Arc::default()).collect();
        Self {
            labels: upstreams.iter().map(|up| up.label().into()).collect(),
            reactor: upstreams.iter().all(|up| {
                matches!(up.endpoint, Endpoint::Direct(_))
                    && matches!(
                        up.transport,
                        Transport::Udp
                            | Transport::Tcp
                            | Transport::Dot { .. }
                            | Transport::Doh { .. }
                            | Transport::Doq { .. }
                            | Transport::Doh3 { .. }
                    )
            }),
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

    pub fn stats_handle(&self) -> ForwardStats {
        ForwardStats {
            labels: self.labels.iter().map(|label| label.to_string()).collect(),
            keys: self.upstreams.iter().map(Upstream::key).collect(),
            stats: self.stats.clone(),
        }
    }

    /// Queries still finishing on the replaced forwarder count toward the same stats.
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

    pub fn with_parallel_limit(mut self, limit: usize) -> Self {
        self.parallel_limit = limit;
        self
    }

    pub fn with_trust(mut self, trust: Arc<TrustStore>) -> Self {
        self.trust = Some(trust);
        self
    }

    pub fn upstreams(&self) -> &[Upstream] {
        &self.upstreams
    }

    pub fn label(&self, upstream: usize) -> &str {
        &self.labels[upstream]
    }

    pub fn reactor_can_ask(&self) -> bool {
        self.reactor
    }

    pub(crate) fn timeout(&self) -> Duration {
        self.timeout
    }

    pub(crate) fn stat(&self, upstream: usize) -> &Arc<UpstreamStat> {
        &self.stats[upstream]
    }

    pub(crate) fn sockets(&self) -> usize {
        let takes_one =
            |(upstream, stat): &(&Upstream, &Arc<UpstreamStat>)| match upstream.transport {
                Transport::Udp => true,
                Transport::Tcp => !stat.keeps_answering(),
                _ => false,
            };
        let upstreams = self.upstreams.iter().zip(&*self.stats);
        self.batch().min(upstreams.filter(takes_one).count())
    }

    pub fn batch(&self) -> usize {
        match self.strategy {
            Strategy::Parallel if self.parallel_limit != 0 => {
                self.parallel_limit.min(self.upstreams.len()).max(1)
            }
            Strategy::Parallel => self.upstreams.len(),
            _ => 1,
        }
    }

    /// Borrowed, so a caller per query does not write the shared count.
    pub(crate) fn trust_store(&self) -> &Arc<TrustStore> {
        self.trust.as_ref().unwrap_or_else(|| TrustStore::system())
    }

    /// A fresh ID, and no AD: this server has not checked what the flag claims.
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

    fn ask(
        &self,
        walk: &mut Walk,
        upstream: usize,
        request: &Message,
        query: &UpstreamQuery,
        timeout: Duration,
        trust: &Arc<TrustStore>,
    ) -> Option<Message> {
        let started = Instant::now();
        let asked = &self.upstreams[upstream];
        let patience = self.stats[upstream].patience();
        let result = exchange_one(
            asked,
            &query.wire,
            query.id,
            request,
            timeout,
            patience,
            trust,
        );
        let elapsed = started.elapsed();
        let waited = asked.transport.waited(elapsed, patience);
        walk.settle(self, upstream, elapsed, waited, result, request)
    }

    /// A fast "don't know" must not become the answer, so only a final one ends the walk.
    fn resolve_parallel(
        &self,
        request: &Message,
        query: &UpstreamQuery,
        mut walk: Walk,
    ) -> Result<(Message, usize), ForwardError> {
        let batch = self.batch();
        let trust = self.trust_store();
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
                    let patience = job_stats[index].patience();
                    let result = exchange_one(
                        &job_upstream,
                        &job_wire,
                        wire_id,
                        &job_request,
                        remaining,
                        patience,
                        &job_trust,
                    );
                    let elapsed = started.elapsed();
                    let result = account(
                        &job_upstream,
                        &job_stats[index],
                        elapsed,
                        job_upstream.transport.waited(elapsed, patience),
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
                if let Some(answer) = self.ask(&mut walk, index, request, query, timeout, trust) {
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

/// One already sent counts past the deadline: refused upstreams may have used it up here.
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

pub(crate) struct UpstreamQuery {
    pub(crate) wire: Vec<u8>,
    pub(crate) id: u16,
}

impl UpstreamQuery {
    /// Reusing the client's ID would make it predictable.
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
#[path = "../tests/unit/forwarder.rs"]
mod tests;
