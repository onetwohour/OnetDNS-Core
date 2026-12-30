//! Drives a [`ForwardReactor`] and reads what its queries ended with.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::poll::Poller;
use onetdns_proto::RData;

use crate::forwarder::{Forwarder, Strategy};
use crate::reactor::{Completion, ForwardReactor, Token};
use crate::upstream::Upstream;

/// Drives the reactor on this thread until `want` queries have ended or `limit` has passed.
pub(crate) fn run(
    poller: &Poller,
    reactor: &mut ForwardReactor,
    want: usize,
    limit: Duration,
) -> Vec<Completion> {
    let until = Instant::now() + limit;
    let mut ready = Vec::new();
    loop {
        let now = Instant::now();
        reactor.advance(&ready, now);
        if reactor.done.len() >= want || now >= until {
            return std::mem::take(&mut reactor.done);
        }
        let wake = reactor.next_wake().map_or(until, |at| at.min(until));
        let left = wake.saturating_duration_since(Instant::now());
        poller.wait(&mut ready, Some(left)).unwrap();
    }
}

/// The token, the first A record and the upstream noted for an answer.
pub(crate) fn answer(completion: &Completion) -> (Token, Option<Ipv4Addr>, usize) {
    match completion {
        Completion::Answer(token, message, upstream) => {
            let address = message
                .answers
                .iter()
                .find_map(|record| match record.rdata {
                    RData::A(address) => Some(address),
                    _ => None,
                });
            (*token, address, *upstream)
        }
        Completion::Fail(token, error) => panic!("질의 {token} 실패: {error}"),
    }
}

pub(crate) fn forwarder(upstreams: Vec<Upstream>, strategy: Strategy) -> Arc<Forwarder> {
    Arc::new(Forwarder::with_upstreams(upstreams, Duration::from_secs(2)).with_strategy(strategy))
}
