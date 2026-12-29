//! One query's way through a forwarder's upstreams: which to ask next, how long each try may take,
//! and what each answer means. The blocking path and the reactor both drive a `Walk`, so they ask
//! the same upstreams in the same order and settle on the same answer.

use std::ops::Range;
use std::sync::atomic::Ordering;
use std::time::Duration;

use onetdns_proto::Message;

use super::{Forwarder, Strategy};
use crate::classify::{observe_non_final, response_class, RespClass};
use crate::deadline::{attempt_timeout, deadline_after};
use crate::stats::UpstreamStat;
use crate::upstream::Upstream;
use crate::ForwardError;

/// Which upstream is asked at each position.
enum Order {
    /// `(start + position) % len`.
    Rotated { start: usize, len: usize },
    /// Best rank first. Most queries end at the best, so only it is found up front; the others are
    /// ranked once the walk gets past it.
    Ranked {
        len: usize,
        best: usize,
        probe_start: usize,
        rest: Vec<(f64, usize)>,
    },
}

impl Order {
    /// Orders upstreams by latency average and consecutive failures. Failing upstreams sink but are
    /// never excluded, so they keep a chance to show recovery.
    fn ranked(forwarder: &Forwarder) -> Self {
        let stats = &forwarder.stats[..];
        // The shared counter is written only while some upstream still lacks samples.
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
                    // Ranks are read once each: they change under other queries, and a sort
                    // comparing values that move may panic.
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
    /// Positions handed out so far.
    taken: usize,
    deadline: std::time::Instant,
    best: Option<Best>,
    /// What the walk fails with when no upstream answers: `Busy` once an upstream went unasked,
    /// since the others failing then proves nothing about the name, else the latest failure.
    failure: ForwardError,
}

/// The best answer so far that was not final.
struct Best {
    class: RespClass,
    answer: Message,
    upstream: usize,
}

impl Walk {
    /// Starts at the upstream the forwarder's strategy picks. The forwarder has at least one.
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

    /// Upstreams not yet asked.
    pub(crate) fn left(&self) -> usize {
        self.order.len() - self.taken
    }

    /// The positions of the next `count` upstreams to ask at once, and how long their tries may
    /// take: the time left, split evenly across the batches of `batch` it takes to ask every
    /// upstream left. None once every upstream was asked or no time is left.
    pub(crate) fn take(&mut self, count: usize, batch: usize) -> Option<(Range<usize>, Duration)> {
        let left = self.left();
        let timeout = attempt_timeout(self.deadline, left.div_ceil(batch.max(1)))?;
        let positions = self.taken..self.taken + count.clamp(1, left);
        self.taken = positions.end;
        Some((positions, timeout))
    }

    /// The upstream asked at `position`.
    pub(crate) fn upstream(&mut self, forwarder: &Forwarder, position: usize) -> usize {
        self.order.at(forwarder, position)
    }

    /// Takes `upstream`'s result. Some once it is the final answer, which ends the walk; other
    /// answers are kept in case no upstream does better.
    pub(crate) fn settle(
        &mut self,
        forwarder: &Forwarder,
        upstream: usize,
        elapsed: Duration,
        result: Result<Message, ForwardError>,
        request: &Message,
    ) -> Option<Message> {
        let result = account(
            &forwarder.upstreams[upstream],
            &forwarder.stats[upstream],
            elapsed,
            result,
            request,
        );
        self.choose(upstream, result)
    }

    /// Takes `upstream`'s result once [`account`] has counted it.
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

    /// The best answer that was not final and the upstream that gave it, or the walk's failure.
    pub(crate) fn finish(self) -> Result<(Message, usize), ForwardError> {
        self.best
            .map(|best| (best.answer, best.upstream))
            .ok_or(self.failure)
    }
}

/// Puts the client's ID back on `upstream`'s answer, classes it and counts it in `stat`. Only a
/// final answer counts as success: counting referrals or empty answers would keep an upstream that
/// cannot answer at the top. Not asking for want of a socket says nothing about the upstream.
pub(crate) fn account(
    upstream: &Upstream,
    stat: &UpstreamStat,
    elapsed: Duration,
    result: Result<Message, ForwardError>,
    request: &Message,
) -> Result<(Message, RespClass), ForwardError> {
    match result {
        Ok(mut response) => {
            response.header.id = request.header.id;
            let class = response_class(request, &response);
            stat.record(elapsed, class == RespClass::Final);
            if class != RespClass::Final {
                observe_non_final(upstream, stat, class, request, &response);
            }
            Ok((response, class))
        }
        Err(ForwardError::Busy) => Err(ForwardError::Busy),
        Err(error) => {
            stat.record(elapsed, false);
            Err(error)
        }
    }
}
