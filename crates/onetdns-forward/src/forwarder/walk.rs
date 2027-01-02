use std::ops::Range;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use onetdns_core::log::sampled;
use onetdns_proto::Message;

use super::{Forwarder, Strategy};
use crate::classify::{response_class, RespClass};
use crate::deadline::attempt_timeout;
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
    deadline: Instant,
    best: Option<Box<Best>>,
    /// `Busy` once an upstream went unasked: the others failing then proves nothing.
    failure: ForwardError,
}

struct Best {
    class: RespClass,
    answer: Message,
    upstream: usize,
}

impl Walk {
    pub(crate) fn start(forwarder: &Forwarder, now: Instant) -> Self {
        let len = forwarder.upstreams.len();
        let order = match forwarder.strategy {
            Strategy::RoundRobin => Order::Rotated {
                start: forwarder.rr.fetch_add(1, Ordering::Relaxed) % len,
                len,
            },
            Strategy::QueryStatistics | Strategy::Parallel if forwarder.batch() < len => {
                Order::ranked(forwarder)
            }
            Strategy::Sequential | Strategy::QueryStatistics | Strategy::Parallel => {
                Order::Rotated { start: 0, len }
            }
        };
        Walk {
            order,
            taken: 0,
            deadline: onetdns_core::instant_after(now, forwarder.timeout),
            best: None,
            failure: ForwardError::Timeout,
        }
    }

    fn left(&self) -> usize {
        self.order.len() - self.taken
    }

    pub(crate) fn take(
        &mut self,
        count: usize,
        batch: usize,
        now: Instant,
    ) -> Option<(Range<usize>, Duration)> {
        let left = self.left();
        let timeout = attempt_timeout(self.deadline, left.div_ceil(batch.max(1)), now)?;
        let positions = self.taken..self.taken + count.clamp(1, left);
        self.taken = positions.end;
        Some((positions, timeout))
    }

    pub(crate) fn upstream(&mut self, forwarder: &Forwarder, position: usize) -> usize {
        self.order.at(forwarder, position)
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
                    self.best = Some(Box::new(Best {
                        class,
                        answer,
                        upstream,
                    }));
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
    forwarder: &Forwarder,
    upstream: usize,
    elapsed: Duration,
    waited: Waited,
    result: Result<Message, ForwardError>,
) -> Result<(Message, RespClass), ForwardError> {
    let stat = &forwarder.stats[upstream];
    match result {
        Ok(response) => {
            let class = response_class(&response);
            stat.record(elapsed, waited, class == RespClass::Final);
            if class != RespClass::Final {
                observe_non_final(&forwarder.upstreams[upstream], stat, class, &response);
            }
            Ok((response, class))
        }
        Err(ForwardError::Busy) => Err(ForwardError::Busy),
        Err(error) => {
            stat.record(elapsed, Waited::Behind, false);
            observe_unanswered(&forwarder.upstreams[upstream], stat, &error);
            Err(error)
        }
    }
}

fn observe_unanswered(upstream: &Upstream, stat: &UpstreamStat, error: &ForwardError) {
    if let Some(count) = sampled(&stat.unanswered) {
        onetdns_core::warn!(event = "forward.upstream_query_failed",
            upstream = %upstream.key(),
            count = count,
            %error,
            "A query to the upstream DNS server failed"
        );
    }
}

fn observe_non_final(
    upstream: &Upstream,
    stat: &UpstreamStat,
    class: RespClass,
    response: &Message,
) {
    let counter = match class {
        RespClass::Incomplete => &stat.incomplete,
        RespClass::Retryable | RespClass::Final => &stat.retryable,
    };
    if let Some(count) = sampled(counter) {
        let (qname, qtype) = response
            .question
            .as_ref()
            .map(|question| {
                (
                    question.name.to_ascii_lower(),
                    format!("{:?}", question.qtype),
                )
            })
            .unwrap_or_else(|| ("-".to_string(), "-".to_string()));
        onetdns_core::warn!(event = "forward.upstream_response_anomaly",
            upstream = %upstream.key(),
            response_class = ?class,
            rcode = response.header.rcode,
            answers = response.answers.len(),
            authorities = response.authorities.len(),
            qname = %qname,
            qtype = %qtype,
            count = count,
            "Upstream DNS server returned a message that is not a final response"
        );
    }
}
