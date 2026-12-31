use std::cell::RefCell;
use std::net::Ipv4Addr;
use std::ops::Deref;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::poll::Poller;
use onetdns_proto::{Message, RData};

use crate::forwarder::{Forwarder, Strategy};
use crate::reactor::{Completion, ForwardReactor, Token};
use crate::upstream::Upstream;
use crate::ForwardError;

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

pub(crate) struct Lane {
    forwarder: Arc<Forwarder>,
    reactor: RefCell<ForwardReactor<'static>>,
}

impl Forwarder {
    pub(crate) fn on_a_lane(self) -> Lane {
        let poller = Box::leak(Box::new(Poller::new().unwrap()));
        Lane {
            forwarder: Arc::new(self),
            reactor: RefCell::new(ForwardReactor::new(poller)),
        }
    }
}

impl Lane {
    pub(crate) fn resolve(&self, request: &Message) -> Result<Message, ForwardError> {
        self.resolve_from(request).map(|(answer, _)| answer)
    }

    pub(crate) fn next_renewal(&self) -> Option<Instant> {
        self.reactor.borrow().next_renewal()
    }

    pub(crate) fn resolve_from(&self, request: &Message) -> Result<(Message, usize), ForwardError> {
        self.reactor.borrow_mut().ask(&self.forwarder, request)
    }
}

impl Deref for Lane {
    type Target = Forwarder;

    fn deref(&self) -> &Forwarder {
        &self.forwarder
    }
}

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
        Completion::Relayed(token, _) => panic!("질의 {token}이 릴레이로 끝났습니다"),
    }
}

pub(crate) fn forwarder(upstreams: Vec<Upstream>, strategy: Strategy) -> Arc<Forwarder> {
    Arc::new(Forwarder::with_upstreams(upstreams, Duration::from_secs(2)).with_strategy(strategy))
}
