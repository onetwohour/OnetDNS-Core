use std::ops::Range;
use std::sync::atomic::Ordering;
use std::time::Duration;

use onetdns_proto::Message;

use super::{Forwarder, Strategy};
use crate::classify::{observe_non_final, response_class, RespClass};
use crate::deadline::{attempt_timeout, deadline_after};
use crate::stats::{UpstreamStat, Waited};
use crate::upstream::Upstream;
use crate::ForwardError;

enum Order {
    Rotated {
        start: usize,
        len: usize,
    },
    /// Most queries end at the best, so the others are ranked only once the walk passes it.
    Ranked {
        len: usize,
        best: usize,
        probe_start: usize,
        rest: Vec<(f64, usize)>,
    },
}

impl Order {
    /// Failing upstreams sink but stay in, so they can show recovery.
    fn ranked(forwarder: &Forwarder) -> Self {
        let stats = &forwarder.stats[..];
        // The shared counter is written only while some upstream lacks samples.
        let probe_start = if stats.iter().any(|stat| stat.unmeasured()) {
            forwarder.rr.fetch_add(1, Ordering::Relaxed)
        } else {
            0
        };
        let best = ranks(forwarder, probe_start)
            .min_by(by_rank)
            .map_or(0, |(_, index)| index);
        Order::Ranked {
            len: stats.len(),
            best,
            probe_start,
            rest: Vec::new(),
        }
    }

    fn len(&self) -> usize {
        match self {
            Order::Rotated { len, .. } | Order::Ranked { len, .. } => *len,
        }
    }

    fn at(&mut self, forwarder: &Forwarder, position: usize) -> usize {
        match self {
            Order::Rotated { start, len } => (*start + position) % *len,
            Order::Ranked { best, .. } if position == 0 => *best,
            Order::Ranked {
                len,
                best,
                probe_start,
                rest,
            } => {
                if rest.is_empty() {
                    let best = *best;
                    rest.reserve_exact(*len - 1);
                    rest.extend(ranks(forwarder, *probe_start).filter(|&(_, index)| index != best));
                    // Read once each: a sort that compares values as they move may panic.
                    rest.sort_unstable_by(by_rank);
                }
                rest[position - 1].1
            }
        }
    }
}

fn ranks(forwarder: &Forwarder, probe_start: usize) -> impl Iterator<Item = (f64, usize)> + '_ {
    let len = forwarder.stats.len();
    (0..len).map(move |index| (forwarder.stats[index].rank(index, len, probe_start), index))
}

fn by_rank(a: &(f64, usize), b: &(f64, usize)) -> std::cmp::Ordering {
    a.0.total_cmp(&b.0).then(a.1.cmp(&b.1))
}

pub(crate) struct Walk {
    order: Order,
    taken: usize,
    deadline: std::time::Instant,
    best: Option<Best>,
    /// `Busy` once an upstream went unasked: the others failing then proves nothing.
    failure: ForwardError,
}

struct Best {
    class: RespClass,
    answer: Message,
    upstream: usize,
}

impl Walk {
    pub(crate) fn start(forwarder: &Forwarder) -> Self {
        let len = forwarder.upstreams.len();
        let rotated = |step: usize| Order::Rotated {
            start: forwarder.rr.fetch_add(step, Ordering::Relaxed) % len,
            len,
        };
        let order = match forwarder.strategy {
            Strategy::Sequential => Order::Rotated { start: 0, len },
            Strategy::RoundRobin => rotated(1),
            Strategy::Parallel => rotated(forwarder.batch()),
            Strategy::QueryStatistics => Order::ranked(forwarder),
        };
        Walk {
            order,
            taken: 0,
            deadline: deadline_after(forwarder.timeout),
            best: None,
            failure: ForwardError::Timeout,
        }
    }

    pub(crate) fn left(&self) -> usize {
        self.order.len() - self.taken
    }

    pub(crate) fn take(&mut self, count: usize, batch: usize) -> Option<(Range<usize>, Duration)> {
        let left = self.left();
        let timeout = attempt_timeout(self.deadline, left.div_ceil(batch.max(1)))?;
        let positions = self.taken..self.taken + count.clamp(1, left);
        self.taken = positions.end;
        Some((positions, timeout))
    }

    pub(crate) fn upstream(&mut self, forwarder: &Forwarder, position: usize) -> usize {
        self.order.at(forwarder, position)
    }

    pub(crate) fn settle(
        &mut self,
        forwarder: &Forwarder,
        upstream: usize,
        elapsed: Duration,
        waited: Waited,
        result: Result<Message, ForwardError>,
        request: &Message,
    ) -> Option<Message> {
        let result = account(
            &forwarder.upstreams[upstream],
            &forwarder.stats[upstream],
            elapsed,
            waited,
            result,
            request,
        );
        self.choose(upstream, result)
    }

    pub(crate) fn choose(
        &mut self,
        upstream: usize,
        result: Result<(Message, RespClass), ForwardError>,
    ) -> Option<Message> {
        match result {
            Ok((answer, RespClass::Final)) => return Some(answer),
            Ok((answer, class)) => {
                if self
                    .best
                    .as_ref()
                    .is_none_or(|best| class.outranks(best.class))
                {
                    self.best = Some(Best {
                        class,
                        answer,
                        upstream,
                    });
                }
            }
            Err(error) => {
                if self.failure != ForwardError::Busy {
                    self.failure = error;
                }
            }
        }
        None
    }

    pub(crate) fn finish(self) -> Result<(Message, usize), ForwardError> {
        self.best
            .map(|best| (best.answer, best.upstream))
            .ok_or(self.failure)
    }
}

/// Counting referrals as success would keep an upstream that cannot answer on top.
pub(crate) fn account(
    upstream: &Upstream,
    stat: &UpstreamStat,
    elapsed: Duration,
    waited: Waited,
    result: Result<Message, ForwardError>,
    request: &Message,
) -> Result<(Message, RespClass), ForwardError> {
    match result {
        Ok(mut response) => {
            response.header.id = request.header.id;
            let class = response_class(request, &response);
            stat.record(elapsed, waited, class == RespClass::Final);
            if class != RespClass::Final {
                observe_non_final(upstream, stat, class, request, &response);
            }
            Ok((response, class))
        }
        Err(ForwardError::Busy) => Err(ForwardError::Busy),
        Err(error) => {
            stat.record(elapsed, Waited::Behind, false);
            Err(error)
        }
    }
}
