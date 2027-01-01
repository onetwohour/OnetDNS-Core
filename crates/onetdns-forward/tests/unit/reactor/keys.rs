use super::*;
use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;
use std::time::Duration;

use onetdns_core::MutexExt;
use onetdns_tls::TrustStore;

use crate::forwarder::{Strategy, UpstreamQuery};
use crate::reactor::{Completion, ForwardReactor, Io, Slot, Wanted};
use crate::sealed::{Keeper, Sealed};
use crate::testing::reactor::{answer, run};
use crate::testing::sealing::{landed, KeyServer, ANSWER};
use crate::testing::{mock_udp, query, wait_until};
use crate::upstream::Upstream;

const LIMIT: Duration = Duration::from_secs(10);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const SOON: Duration = Duration::from_millis(50);

fn sealing(server: &Arc<KeyServer>, then: &[Upstream]) -> Forwarder {
    let upstreams = [&[Upstream::udp(server.addr)], then].concat();
    Forwarder::with_upstreams(upstreams, LIMIT).with_sealer(0, Keeper::new(server.clone()))
}

fn asking(server: &Arc<KeyServer>) -> Ask {
    let request = query("sealed.test");
    Ask {
        forwarder: Arc::new(sealing(server, &[])),
        question: request.asked().clone(),
        flags: Wanted::of(&request).unwrap().flags,
        query: UpstreamQuery::of(&request, Vec::new()).unwrap(),
        slot: 0,
    }
}

fn ask(poller: &Poller, reactor: &mut ForwardReactor, forwarder: &Arc<Forwarder>) -> Completion {
    reactor.submit(forwarder, &query("sealed.test"), 1, Instant::now());
    let mut done = run(poller, reactor, 1, LIMIT);
    assert_eq!(done.len(), 1);
    done.remove(0)
}

fn run_until(
    poller: &Poller,
    reactor: &mut ForwardReactor,
    done: impl Fn(&ForwardReactor) -> bool,
) {
    let until = Instant::now() + LIMIT;
    let mut ready = Vec::new();
    while !done(reactor) {
        assert!(Instant::now() < until);
        let wake = reactor.next_wake().map_or(until, |at| at.min(until));
        let left = wake.saturating_duration_since(Instant::now());
        poller.wait(&mut ready, Some(left.min(SOON))).unwrap();
        reactor.advance(&ready, Instant::now());
    }
}

#[test]
fn a_query_waits_for_its_key_while_others_go_on() {
    let server = KeyServer::renewed_in(DAY);
    let plain = Ipv4Addr::new(10, 0, 0, 9);
    let (sealed, open) = (
        Arc::new(sealing(&server, &[])),
        Arc::new(Forwarder::new(vec![mock_udp(plain)], LIMIT)),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let going = server.fetching.lock_recover();
    let now = Instant::now();
    reactor.submit(&sealed, &query("sealed.test"), 1, now);
    reactor.submit(&open, &query("open.test"), 2, now);
    let first = run(&poller, &mut reactor, 1, LIMIT);
    assert_eq!(
        first.iter().map(answer).collect::<Vec<_>>(),
        [(2, Some(plain), 0)]
    );
    drop(going);
    let second = run(&poller, &mut reactor, 1, LIMIT);
    assert_eq!(
        second.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(ANSWER), 0)]
    );
    assert_eq!(answer(&ask(&poller, &mut reactor, &sealed)).1, Some(ANSWER));
    assert_eq!(server.fetched(), 1);
}

#[test]
fn a_late_query_that_got_its_key_is_still_the_only_one_waited_for() {
    let server = KeyServer::renewed_in(DAY);
    let plain = Upstream::udp(mock_udp(Ipv4Addr::new(10, 0, 0, 9)));
    let forwarder = sealing(&server, &[plain]).with_strategy(Strategy::Parallel);
    let forwarder = Arc::new(forwarder);
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let going = server.fetching.lock_recover();
    assert_eq!(answer(&ask(&poller, &mut reactor, &forwarder)).2, 1);
    let late = |reactor: &ForwardReactor| Some(*reactor.late.first()?);
    let waits_for_key = |reactor: &ForwardReactor| {
        let late = reactor.slots[late(reactor).unwrap()].as_ref();
        let late = late.and_then(Slot::as_query).unwrap();
        matches!(late.attempts[0].io, Io::Key(_))
    };
    assert!(waits_for_key(&reactor));
    drop(going);
    run_until(&poller, &mut reactor, |reactor| !waits_for_key(reactor));
    assert!(forwarder.stat(0).await_late().is_none());
    run_until(&poller, &mut reactor, |reactor| late(reactor).is_none());
    assert_eq!(forwarder.stats()[0].ok, 1);
}

struct LandsAtOnce(Arc<Keeper<Arc<KeyServer>>>);

impl Sealer for LandsAtOnce {
    fn seal(
        self: Arc<Self>,
        query: &[u8],
        over_udp: bool,
        trust: &TrustStore,
    ) -> Result<Option<Box<dyn Sealed>>, ForwardError> {
        self.0.clone().seal(query, over_udp, trust)
    }

    fn fetch(self: Arc<Self>, trust: &Arc<TrustStore>, timeout: Duration) -> KeyWait {
        let wait = self.0.clone().fetch(trust, timeout);
        landed(&wait).unwrap();
        wait
    }
}

#[test]
fn a_key_that_landed_before_its_query_waited_still_wakes_it() {
    let server = KeyServer::renewed_in(DAY);
    let sealer = Arc::new(LandsAtOnce(Keeper::new(server.clone())));
    let forwarder = Arc::new(sealing(&server, &[]).with_sealer(0, sealer));
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let started = Instant::now();
    let done = ask(&poller, &mut reactor, &forwarder);
    assert_eq!(answer(&done).1, Some(ANSWER));
    assert!(started.elapsed() < LIMIT / 2);
}

#[test]
fn a_key_no_one_can_fetch_moves_the_query_on() {
    let server = KeyServer::renewed_in(DAY);
    server.refuses.store(true, Ordering::SeqCst);
    let plain = Ipv4Addr::new(10, 0, 0, 9);
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let forwarder = Arc::new(sealing(&server, &[Upstream::udp(mock_udp(plain))]));
    let done = ask(&poller, &mut reactor, &forwarder);
    assert_eq!(answer(&done), (1, Some(plain), 1));

    let alone = ask(&poller, &mut reactor, &Arc::new(sealing(&server, &[])));
    assert!(matches!(alone, Completion::Fail(1, ForwardError::Io(why)) if why == "no key today"));
}

#[test]
fn a_query_gives_up_on_a_key_at_its_deadline() {
    let server = KeyServer::renewed_in(DAY);
    let forwarder = Arc::new(sealing(&server, &[]));
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let going = server.fetching.lock_recover();
    let now = Instant::now();
    reactor.submit(&forwarder, &query("sealed.test"), 1, now);
    reactor.advance(&[], now + LIMIT / 2);
    assert!(reactor.done.is_empty());
    reactor.advance(&[], now + LIMIT);
    let done = reactor.done.pop();
    assert!(matches!(
        done,
        Some(Completion::Fail(1, ForwardError::Timeout))
    ));
    drop(going);
    let done = ask(&poller, &mut reactor, &forwarder);
    assert_eq!(answer(&done), (1, Some(ANSWER), 0));
    assert_eq!(server.fetched(), 1);
}

#[test]
fn a_key_that_was_used_is_renewed_once_without_another_query() {
    let server = KeyServer::renewed_in(SOON);
    let forwarder = Arc::new(sealing(&server, &[]));
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    ask(&poller, &mut reactor, &forwarder);
    assert_eq!(server.fetched(), 1);
    run_until(&poller, &mut reactor, |_| server.fetched() == 2);
    assert_eq!(reactor.next_renewal(), None);
}

#[test]
fn a_forwarder_that_is_gone_renews_no_key() {
    let servers = [(); 2].map(|()| KeyServer::renewed_in(DAY));
    let [gone, kept] = [&servers[0], &servers[1]].map(asking);
    let poller = Poller::new().unwrap();
    let mut keys = Keys::new(&poller);
    let (at, now) = (Uptime::now(), Instant::now());
    keys.renew_at(&gone, 0, at, now);
    keys.renew_at(&kept, 0, at, now);
    drop(gone);
    keys.on_tick(now);
    assert!(keys.renewals.is_empty());
    assert!(wait_until(LIMIT, || servers[1].fetched() == 1));
    assert_eq!(servers[0].fetched(), 0);
}

#[test]
fn a_renewal_takes_the_place_of_one_of_the_same_key_only() {
    let server = KeyServer::renewed_in(DAY);
    let [one, other] = [&server; 2].map(asking);
    let poller = Poller::new().unwrap();
    let mut keys = Keys::new(&poller);
    let (at, now) = (Uptime::now() + LIMIT, Instant::now());
    for (ask, upstream) in [(&one, 0), (&one, 1), (&other, 0), (&one, 0)] {
        keys.renew_at(ask, upstream, at, now);
    }
    assert_eq!(keys.renewals.len(), 3);
    drop(one);
    keys.renew_at(&other, 1, at, now);
    assert_eq!(keys.renewals.len(), 2);
}

#[test]
fn a_sealed_query_is_sent_again_as_it_was() {
    let server = KeyServer::renewed_in(DAY);
    let silent = onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let upstream = Upstream::udp(silent.local_addr().unwrap());
    let forwarder = Forwarder::with_upstreams(vec![upstream], LIMIT);
    let forwarder = Arc::new(forwarder.with_sealer(0, Keeper::new(server)));
    let heard = std::thread::spawn(move || {
        [(); 2].map(|()| {
            let mut packet = [0; 512];
            let len = silent.recv(&mut packet).unwrap();
            packet[..len].to_vec()
        })
    });
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("sealed.test"), 1, Instant::now());
    run_until(&poller, &mut reactor, |_| heard.is_finished());
    let [first, second] = heard.join().unwrap();
    assert!(!first.is_empty());
    assert_eq!(first, second);
}

#[test]
fn a_renewal_comes_no_earlier_than_the_clock_of_its_key_says() {
    let server = KeyServer::renewed_in(DAY);
    let forwarder = Arc::new(sealing(&server, &[]));
    let poller = Poller::new().unwrap();
    let mut keys = Keys::new(&poller);
    let now = Instant::now();
    keys.renewals.push(Renewal {
        forwarder: Arc::downgrade(&forwarder),
        upstream: 0,
        at: Uptime::now() + LIMIT,
        wake: now,
    });
    keys.on_tick(now);
    let wake = keys.next_wake().unwrap();
    assert!(wake > now && wake <= now + LIMIT);
}
