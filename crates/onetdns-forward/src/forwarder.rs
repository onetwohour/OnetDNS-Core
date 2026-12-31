mod walk;

use std::net::SocketAddr;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::Duration;

use onetdns_core::poll::Poller;
use onetdns_proto::{Message, RecordType};
use onetdns_tls::TrustStore;

use crate::reactor::ForwardReactor;
use crate::sealed::Sealer;
use crate::stats::{UpstreamStat, UpstreamStatReport};
use crate::udp::UPSTREAM_UDP_PAYLOAD;
use crate::upstream::{Transport, Upstream};
use crate::{next_id, with_query_wire, ForwardError};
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
    trust: Option<Arc<TrustStore>>,
    stats: Box<[Arc<UpstreamStat>]>,
    sealers: Box<[Option<Arc<dyn Sealer>>]>,
    over_udp: usize,
    over_tcp: Box<[usize]>,
}

impl Forwarder {
    pub fn new(upstreams: Vec<SocketAddr>, timeout: Duration) -> Self {
        Self::with_upstreams(upstreams.into_iter().map(Upstream::udp).collect(), timeout)
    }

    pub fn with_upstreams(upstreams: Vec<Upstream>, timeout: Duration) -> Self {
        let plain_tcp = |&index: &usize| upstreams[index].transport == Transport::Tcp;
        Self {
            labels: upstreams.iter().map(|up| up.label().into()).collect(),
            stats: upstreams.iter().map(|_| Arc::default()).collect(),
            sealers: upstreams.iter().map(Upstream::sealer).collect(),
            over_udp: upstreams.iter().filter_map(Upstream::udp_addr).count(),
            over_tcp: (0..upstreams.len()).filter(plain_tcp).collect(),
            upstreams,
            timeout,
            strategy: Strategy::Sequential,
            rr: AtomicUsize::new(0),
            parallel_limit: 0,
            trust: None,
        }
    }

    /// Queries still finishing on the replaced forwarder count toward the same stats.
    pub fn succeeding(mut self, previous: &Forwarder) -> Self {
        for (index, upstream) in self.upstreams.iter().enumerate() {
            let same = |kept: &Upstream| kept.key() == upstream.key();
            let Some(kept) = previous.upstreams.iter().position(same) else {
                continue;
            };
            self.stats[index] = previous.stats[kept].clone();
            if previous.upstreams[kept] == *upstream {
                self.sealers[index] = previous.sealers[kept].clone();
            }
        }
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

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub(crate) fn stat(&self, upstream: usize) -> &Arc<UpstreamStat> {
        &self.stats[upstream]
    }

    pub(crate) fn sealer(&self, upstream: usize) -> Option<&Arc<dyn Sealer>> {
        self.sealers[upstream].as_ref()
    }

    pub(crate) fn sockets(&self) -> usize {
        let alone = self
            .over_tcp
            .iter()
            .filter(|&&upstream| !self.stats[upstream].keeps_answering());
        self.batch().min(self.over_udp + alone.count())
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

    fn reported<'a>(
        &'a self,
        reports: &'a [UpstreamStatReport],
    ) -> impl Iterator<Item = (&'a UpstreamStat, &'a UpstreamStatReport)> {
        let own = self.upstreams.iter().map(Upstream::key).zip(&self.stats);
        own.filter_map(|(key, stat)| Some((&**stat, reports.iter().find(|r| r.key == key)?)))
    }

    pub fn seed_stats(&self, reports: &[UpstreamStatReport]) {
        for (stat, report) in self.reported(reports) {
            stat.seed(report);
        }
    }

    pub fn add_stats(&self, reports: &[UpstreamStatReport]) {
        for (stat, report) in self.reported(reports) {
            stat.add(report);
        }
    }

    pub fn stats(&self) -> Vec<UpstreamStatReport> {
        let upstreams = self.upstreams.iter().zip(&self.labels).zip(&self.stats);
        upstreams
            .map(|((upstream, label), stat)| stat.report(label.to_string(), upstream.key()))
            .collect()
    }

    /// On connections of its own, for the caller that asks one question and can wait.
    pub fn resolve(self: &Arc<Self>, request: &Message) -> Result<Message, ForwardError> {
        let poller = Poller::new()?;
        let answered = ForwardReactor::new(&poller).ask(self, request);
        answered.map(|(answer, _)| answer)
    }

    /// Borrowed, so a caller per query does not write the shared count.
    pub(crate) fn trust_store(&self) -> &Arc<TrustStore> {
        self.trust.as_ref().unwrap_or_else(|| TrustStore::system())
    }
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
