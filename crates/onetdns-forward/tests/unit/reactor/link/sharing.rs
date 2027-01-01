use super::*;

use std::collections::hash_map::RandomState;
use std::net::Shutdown;

use crate::connect::trial_query_source;
use crate::deadline::MIN_PATIENCE;
use crate::testing::read_framed;
use crate::upstream::Upstream;

fn tokens(done: &[Completion]) -> Vec<Token> {
    let mut tokens: Vec<_> = done.iter().map(|completion| answer(completion).0).collect();
    tokens.sort_unstable();
    tokens
}

fn ask_together(
    reactor: &mut ForwardReactor,
    forwarder: &Arc<Forwarder>,
    tokens: std::ops::Range<Token>,
) {
    let now = Instant::now();
    for token in tokens {
        let request = query(&format!("q{token}.together.test"));
        let submitted = reactor.submit(forwarder, &request, token, now);
        assert!(matches!(submitted, Submit::Accepted));
    }
}

fn open_links(reactor: &ForwardReactor) -> usize {
    reactor.sockets.links.links.iter().flatten().count()
}

fn taking(reactor: &ForwardReactor) -> usize {
    reactor.sockets.links.taking.values().flatten().count()
}

fn doh_upstream_answering_in_turn(slow: Duration) -> TlsUpstream {
    doh_upstream(move |query| {
        if asks_for(query, "slow") {
            std::thread::sleep(slow);
        }
        DohReply::Answer(answer_for(query, Ipv4Addr::new(10, 0, 3, 10)))
    })
}

fn measured<'a>(poller: &'a Poller, forwarder: &Arc<Forwarder>) -> ForwardReactor<'a> {
    let mut reactor = ForwardReactor::new(poller);
    for token in 0..2 {
        ask_together(&mut reactor, forwarder, token..token + 1);
        let done = run(poller, &mut reactor, 1, Duration::from_secs(5));
        assert_eq!(tokens(&done), [token]);
    }
    reactor
}

#[test]
fn queries_share_a_tcp_connection_once_one_has_answered_twice() {
    let (addr, accepted) = spawn_tcp_answerer(AfterAnswer::AnswerAgain);
    let forwarder = forwarder(vec![Upstream::tcp(addr)], Strategy::Sequential);
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    for tokens_of_round in [0..1, 1..2, 2..10] {
        ask_together(&mut reactor, &forwarder, tokens_of_round.clone());
        let want = tokens_of_round.clone().count();
        let done = run(&poller, &mut reactor, want, Duration::from_secs(5));
        assert_eq!(tokens(&done), tokens_of_round.collect::<Vec<_>>());
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[test]
fn a_query_from_another_source_address_opens_its_own_connection() {
    let upstream = dot_upstream(Ipv4Addr::new(10, 0, 3, 11), Script::Each);
    let server = Upstream::dot(upstream.addr, "dns.test");
    let forwarder = encrypted_forwarder(server, &upstream.trust, Duration::from_secs(5));
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let mut ask = |token| {
        ask_together(&mut reactor, &forwarder, token..token + 1);
        let done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
        assert_eq!(tokens(&done), [token]);
        upstream.accepts.load(Ordering::SeqCst)
    };
    assert_eq!([ask(0), ask(1)], [1, 1]);
    let moved = trial_query_source(Some(Ipv4Addr::LOCALHOST), None);
    assert_eq!([ask(2), ask(3)], [2, 2]);
    drop(moved);
    assert_eq!(ask(4), 3, "옮긴 주소에서 연 연결을 다시 씁니다");
}

#[test]
fn a_tcp_query_never_waits_behind_another_on_a_connection_not_known_to_go_on() {
    const QUERIES: Token = 4;
    let (addr, accepted) = spawn_tcp_answerer(AfterAnswer::Close);
    let forwarder = forwarder(vec![Upstream::tcp(addr)], Strategy::Sequential);
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    ask_together(&mut reactor, &forwarder, 0..QUERIES);
    assert_eq!(open_links(&reactor), QUERIES as usize);
    let done = run(
        &poller,
        &mut reactor,
        QUERIES as usize,
        Duration::from_secs(5),
    );
    assert_eq!(tokens(&done), (0..QUERIES).collect::<Vec<_>>());
    assert_eq!(accepted.load(Ordering::SeqCst), QUERIES as usize);
}

#[test]
fn a_tcp_server_that_ignores_a_second_query_gets_a_connection_for_each() {
    let (addr, accepted) = spawn_tcp_answerer(AfterAnswer::Ignore);
    let forwarder = Arc::new(Forwarder::with_upstreams(
        vec![Upstream::tcp(addr)],
        Duration::from_secs(10),
    ));
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let mut waited = Vec::new();
    for token in 0..4 {
        let started = Instant::now();
        ask_together(&mut reactor, &forwarder, token..token + 1);
        let done = run(&poller, &mut reactor, 1, Duration::from_secs(10));
        assert_eq!(tokens(&done), [token]);
        waited.push(started.elapsed() >= Duration::from_secs(1));
    }
    assert_eq!(
        waited,
        [false, true, false, false],
        "두 번째 질의에 답하지 않는 서버를 기억하지 못했습니다"
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 4);
    assert_eq!(open_links(&reactor), 0);
}

#[test]
fn a_server_that_never_answered_is_not_taken_for_one_that_answers_once() {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let quick = mock_udp(Ipv4Addr::new(10, 0, 3, 13));
    let forwarder = forwarder(
        vec![
            Upstream::tcp(silent.local_addr().unwrap()),
            Upstream::udp(quick),
        ],
        Strategy::Parallel,
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    for token in 0..3 {
        ask_together(&mut reactor, &forwarder, token..token + 1);
        let done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
        assert_eq!(tokens(&done), [token]);
        assert!(run(&poller, &mut reactor, 1, Duration::from_millis(200)).is_empty());
    }
    assert_eq!(
        open_links(&reactor),
        2,
        "첫 질의가 기다리는 연결 말고는 하나를 이어 써야 합니다"
    );
    assert!(run(&poller, &mut reactor, 1, Duration::from_millis(2_500)).is_empty());
    assert_eq!(open_links(&reactor), 0);
    assert!(!forwarder.stat(0).answers_once());
}

#[test]
fn queries_left_when_a_server_ends_its_connection_are_asked_until_answered() {
    const QUERIES: Token = 6;
    let upstream = dot_upstream(Ipv4Addr::new(10, 0, 2, 11), Script::EndsAfter(2));
    let forwarder = encrypted_forwarder(
        Upstream::dot(upstream.addr, "dns.test"),
        &upstream.trust,
        Duration::from_secs(10),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    ask_together(&mut reactor, &forwarder, 0..QUERIES);
    let done = run(
        &poller,
        &mut reactor,
        QUERIES as usize,
        Duration::from_secs(10),
    );
    assert_eq!(tokens(&done), (0..QUERIES).collect::<Vec<_>>());
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 3);
}

#[test]
fn a_query_is_timed_until_it_or_a_later_one_is_answered() {
    let start = Instant::now();
    let at = |second| start + Duration::from_secs(second);
    let behind = |pace: &Pace, now| pace.is_behind(at(now), Duration::from_secs(5));

    let mut pace = Pace::default();
    assert!(!behind(&pace, 9));
    pace.sent(at(0));
    pace.sent(at(1));
    pace.sent(at(2));
    assert!(!behind(&pace, 5));
    assert!(behind(&pace, 6));

    pace.answered(at(0));
    assert!(
        !behind(&pace, 7),
        "답을 받은 질의의 시간을 계속 재고 있습니다"
    );
    pace.answered(at(1));
    assert!(
        behind(&pace, 8),
        "앞서 보낸 질의의 답으로 시간을 다시 쟀습니다"
    );

    pace.answered(at(2));
    assert!(!behind(&pace, 99));

    pace.sent(at(100));
    pace.sent(at(101));
    pace.answered(at(101));
    assert!(
        !behind(&pace, 199),
        "답이 앞지른 질의를 연결이 밀린 것으로 봤습니다"
    );
    pace.answered(at(100));
    assert!(!behind(&pace, 199), "늦게 온 답으로 시간을 다시 쟀습니다");
}

#[test]
fn a_query_goes_around_a_connection_that_is_behind() {
    let upstream = doh_upstream_answering_in_turn(Duration::from_secs(1));
    let forwarder = encrypted_forwarder(
        doh_at(upstream.addr),
        &upstream.trust,
        Duration::from_secs(5),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = measured(&poller, &forwarder);
    reactor.submit(&forwarder, &query("slow.test"), 2, Instant::now());
    assert!(run(&poller, &mut reactor, 1, Duration::from_millis(300)).is_empty());
    reactor.submit(&forwarder, &query("behind.test"), 3, Instant::now());
    let mut done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
    done.extend(run(&poller, &mut reactor, 1, Duration::from_secs(5)));
    let order: Vec<_> = done.iter().map(|completion| answer(completion).0).collect();
    assert_eq!(order, [3, 2], "느린 답 뒤에 줄을 섰습니다");
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 2);
    assert_eq!(open_links(&reactor), 1, "쉬는 연결을 둘 이상 남겼습니다");
    assert_eq!(taking(&reactor), 1);
}

#[test]
fn a_connection_that_goes_on_answering_is_not_behind() {
    let (addr, accepted) = tcp_upstream(|_, query| {
        if asks_for(query, "held") {
            TcpReply::Silence
        } else {
            TcpReply::Answer(answer_for(query, Ipv4Addr::LOCALHOST))
        }
    });
    let forwarder = forwarder(vec![Upstream::tcp(addr)], Strategy::Sequential);
    let poller = Poller::new().unwrap();
    let mut reactor = measured(&poller, &forwarder);
    reactor.submit(&forwarder, &query("held.test"), 2, Instant::now());
    ask_together(&mut reactor, &forwarder, 3..4);
    let done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
    assert_eq!(tokens(&done), [3]);
    assert!(run(&poller, &mut reactor, 1, Duration::from_millis(300)).is_empty());
    ask_together(&mut reactor, &forwarder, 4..5);
    let done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
    assert_eq!(tokens(&done), [4]);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[test]
fn the_time_spent_behind_other_queries_is_not_the_servers() {
    const QUERIES: Token = 8;
    let upstream = doh_upstream_answering_in_turn(Duration::from_millis(100));
    let forwarder = encrypted_forwarder(
        doh_at(upstream.addr),
        &upstream.trust,
        Duration::from_secs(10),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = measured(&poller, &forwarder);
    let now = Instant::now();
    for token in 0..QUERIES {
        reactor.submit(&forwarder, &query(&format!("slow{token}.test")), token, now);
    }
    let mut done = Vec::new();
    while done.len() < QUERIES as usize {
        let more = run(&poller, &mut reactor, 1, Duration::from_secs(5));
        assert!(!more.is_empty(), "답하지 못한 질의가 있습니다");
        done.extend(more);
    }
    let patience = forwarder.stat(0).patience();
    assert!(
        patience < Duration::from_millis(600),
        "앞의 질의를 기다린 시간을 서버의 시간으로 셌습니다: {patience:?}"
    );
}

#[test]
fn a_server_that_stopped_answering_gets_one_more_connection() {
    let upstream = doh_upstream_answering_in_turn(Duration::from_secs(4));
    let forwarder = encrypted_forwarder(
        doh_at(upstream.addr),
        &upstream.trust,
        Duration::from_secs(30),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = measured(&poller, &forwarder);
    for token in 2..6 {
        let request = query(&format!("slow{token}.test"));
        reactor.submit(&forwarder, &request, token, Instant::now());
        assert!(run(&poller, &mut reactor, 1, Duration::from_millis(300)).is_empty());
    }
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 2);
}

#[test]
fn a_query_behind_one_that_has_no_answer_yet_does_not_judge_the_link() {
    let upstream = doh_upstream_answering_in_turn(Duration::from_millis(1_800));
    let forwarder = encrypted_forwarder(
        doh_at(upstream.addr),
        &upstream.trust,
        Duration::from_secs(10),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("slow.test"), 1, Instant::now());
    assert!(run(&poller, &mut reactor, 1, Duration::from_millis(300)).is_empty());
    reactor.submit(&forwarder, &query("behind.test"), 2, Instant::now());
    let mut done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
    done.extend(run(
        &poller,
        &mut reactor,
        2 - done.len(),
        Duration::from_secs(5),
    ));
    assert_eq!(tokens(&done), [1, 2]);
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 1);
}

#[test]
fn a_link_told_to_go_away_takes_no_more_queries() {
    let address = Ipv4Addr::new(10, 0, 3, 12);
    let asked = AtomicUsize::new(0);
    let upstream = doh_upstream(move |query| {
        if asked.fetch_add(1, Ordering::Relaxed) == 0 {
            return DohReply::Refuse;
        }
        if asks_for(query, "slow") {
            std::thread::sleep(Duration::from_millis(600));
        }
        DohReply::Answer(answer_for(query, address))
    });
    let forwarder = encrypted_forwarder(
        doh_at(upstream.addr),
        &upstream.trust,
        Duration::from_secs(5),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("slow.test"), 1, Instant::now());
    assert!(run(&poller, &mut reactor, 1, Duration::from_millis(300)).is_empty());
    reactor.submit(&forwarder, &query("next.test"), 2, Instant::now());
    let mut done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
    done.extend(run(
        &poller,
        &mut reactor,
        2 - done.len(),
        Duration::from_secs(5),
    ));
    assert_eq!(tokens(&done), [1, 2]);
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 2);
}

#[test]
fn a_doh_link_with_every_stream_in_use_gets_another_beside_it() {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let forwarder = forwarder(
        vec![doh_at(silent.local_addr().unwrap())],
        Strategy::Sequential,
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    ask_together(&mut reactor, &forwarder, 0..100);
    assert_eq!(open_links(&reactor), 1);
    ask_together(&mut reactor, &forwarder, 100..101);
    assert_eq!(open_links(&reactor), 2);
}

#[test]
fn a_link_that_fails_while_sending_is_let_go() {
    let (addr, accepted) = spawn_tcp_answerer(AfterAnswer::AnswerAgain);
    let forwarder = forwarder(vec![Upstream::tcp(addr)], Strategy::Sequential);
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    ask_together(&mut reactor, &forwarder, 0..1);
    let done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
    assert_eq!(tokens(&done), [0]);

    let Ok(Conn::Stream(conn)) = &reactor.sockets.links.links[0].as_ref().unwrap().conn else {
        panic!("TCP 링크가 아닙니다");
    };
    conn.socket().shutdown(Shutdown::Write).unwrap();
    ask_together(&mut reactor, &forwarder, 1..2);
    reactor.advance(&[], Instant::now());
    let done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
    assert_eq!(tokens(&done), [1]);
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
    assert_eq!(open_links(&reactor), 1, "실패한 연결을 쥐고 있습니다");
}

#[test]
fn a_query_that_left_before_it_was_sent_never_goes_out() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let forwarder = forwarder(
        vec![Upstream::tcp(listener.local_addr().unwrap())],
        Strategy::Sequential,
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    ask_together(&mut reactor, &forwarder, 0..1);
    let links = &mut reactor.sockets.links;
    let stream = *links.links[0]
        .as_ref()
        .unwrap()
        .streams
        .keys()
        .next()
        .unwrap();
    links.leave(0, stream);
    ask_together(&mut reactor, &forwarder, 1..2);
    assert_eq!(open_links(&reactor), 1);
    run(&poller, &mut reactor, 1, Duration::from_millis(300));

    let (mut arrived, _) = listener.accept().unwrap();
    arrived
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let first = read_framed(&mut arrived).unwrap();
    assert!(asks_for(&first, "q1"));
}

#[test]
fn queries_share_a_link_only_to_one_server_under_one_trust() {
    let listeners = [0, 1].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let [one, other] = listeners.each_ref().map(|at| at.local_addr().unwrap());
    let trust = Arc::new(TrustStore::empty());
    let asking = |upstream| encrypted_forwarder(upstream, &trust, Duration::from_secs(5));
    let first = asking(Upstream::dot(one, "dns.test"));
    let (_, other_trust) = crate::testing::tls::server_config(b"dot");
    let elsewhere = encrypted_forwarder(
        Upstream::dot(one, "dns.test"),
        &other_trust,
        Duration::from_secs(5),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let links = [
        first.clone(),
        first,
        asking(Upstream::dot(other, "dns.test")),
        asking(Upstream::dot(one, "other.test")),
        asking(doh_at(one)),
        elsewhere,
    ]
    .iter()
    .enumerate()
    .map(|(token, forwarder)| {
        let request = query(&format!("q{token}.test"));
        reactor.submit(forwarder, &request, token as Token, Instant::now());
        open_links(&reactor)
    })
    .collect::<Vec<_>>();
    assert_eq!(links, [1, 1, 2, 3, 4, 5]);
}

#[test]
fn servers_whose_keys_collide_do_not_share_a_connection() {
    let listeners = [(); 2].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
    let servers = listeners.map(|listener| Endpoint::Direct(listener.local_addr().unwrap()));
    let poller = Poller::new().unwrap();
    let mut links = Links::new(&poller);
    let (stat, trust) = (Arc::default(), Arc::new(TrustStore::empty()));
    let key = Hashed::by(&RandomState::new(), 0).map(|_| ());
    let names = ["dns.test", "other.test"];
    let asked = [0, 0, 1, 0, 1].map(|at| {
        let server = LinkServer {
            endpoint: &servers[at],
            name: names[at],
            path: "",
            protocol: Protocol::Dot,
        };
        let to = Destination {
            server,
            key,
            stat: &stat,
            trust: &trust,
            timeout: Duration::from_secs(5),
            shared: false,
        };
        links.link_for(to, 64, None, Instant::now()).unwrap()
    });
    assert_eq!(asked, [0, 0, 1, 0, 1]);
}

#[test]
fn a_connection_that_takes_no_more_queries_is_not_looked_at_for_one() {
    const QUERIES: Token = 3;
    let (addr, _) = spawn_tcp_answerer(AfterAnswer::Close);
    let forwarder = forwarder(vec![Upstream::tcp(addr)], Strategy::Sequential);
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    ask_together(&mut reactor, &forwarder, 0..QUERIES);
    reactor.advance(&[], Instant::now());
    assert_eq!(open_links(&reactor), QUERIES as usize);
    assert_eq!(taking(&reactor), 0);
    assert!(!reactor.sockets.links.close_idle());
    assert_eq!(open_links(&reactor), QUERIES as usize);
}

#[test]
fn a_closed_connection_gives_its_place_to_the_next() {
    let (addr, _) = spawn_tcp_answerer(AfterAnswer::Close);
    let forwarder = forwarder(vec![Upstream::tcp(addr)], Strategy::Sequential);
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    for token in 0..8 {
        ask_together(&mut reactor, &forwarder, token..token + 1);
        let done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
        assert_eq!(tokens(&done), [token]);
    }
    let links = &reactor.sockets.links;
    assert!(links.links.len() <= 2, "{}", links.links.len());
    assert!(taking(&reactor) <= open_links(&reactor));
    assert!(links.taking.len() <= open_links(&reactor));
}

#[test]
fn a_connection_to_each_server_is_kept() {
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    for token in 0..2 {
        let (addr, _) = spawn_tcp_answerer(AfterAnswer::AnswerAgain);
        let forwarder = forwarder(vec![Upstream::tcp(addr)], Strategy::Sequential);
        ask_together(&mut reactor, &forwarder, token..token + 1);
        let done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
        assert_eq!(tokens(&done), [token]);
    }
    assert_eq!(open_links(&reactor), 2);
    let links = &mut reactor.sockets.links;
    assert_eq!(links.taking.len(), 2);
    while links.close_idle() {}
    assert!(links.taking.is_empty());
}

#[test]
fn a_server_that_refuses_a_query_again_is_not_asked_a_third_time() {
    let upstream = doh_upstream(|_| DohReply::Refuse);
    let forwarder = encrypted_forwarder(
        doh_at(upstream.addr),
        &upstream.trust,
        Duration::from_secs(5),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    ask_together(&mut reactor, &forwarder, 0..1);
    let done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
    assert!(matches!(done.as_slice(), [Completion::Fail(0, _)]));
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 2);
    assert_eq!(
        open_links(&reactor),
        0,
        "떠나라는 서버의 연결을 쥐고 있습니다"
    );
}

#[test]
fn a_query_out_of_time_is_not_asked_again() {
    let (addr, accepted) = tcp_upstream(|asked, query| {
        if asked.earlier < 2 {
            TcpReply::Answer(answer_for(query, Ipv4Addr::LOCALHOST))
        } else {
            TcpReply::Silence
        }
    });
    let trust = Arc::new(TrustStore::empty());
    let forwarder = encrypted_forwarder(Upstream::tcp(addr), &trust, Duration::from_millis(500));
    let poller = Poller::new().unwrap();
    let mut reactor = measured(&poller, &forwarder);
    ask_together(&mut reactor, &forwarder, 2..4);
    let done = run(&poller, &mut reactor, 2, Duration::from_secs(5));
    assert!(matches!(
        done.as_slice(),
        [Completion::Fail(..), Completion::Fail(..)]
    ));
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    assert_eq!(open_links(&reactor), 0);
}

#[test]
fn a_connection_silent_since_a_query_that_timed_out_is_given_up() {
    let (addr, accepted) = tcp_upstream(|asked, query| {
        if asked.connection == 0 && asks_for(query, "held") {
            TcpReply::Silence
        } else {
            TcpReply::Answer(answer_for(query, Ipv4Addr::LOCALHOST))
        }
    });
    let trust = Arc::new(TrustStore::empty());
    let patient = encrypted_forwarder(Upstream::tcp(addr), &trust, Duration::from_secs(5));
    let hasty = encrypted_forwarder(Upstream::tcp(addr), &trust, Duration::from_millis(400));
    let poller = Poller::new().unwrap();
    let mut reactor = measured(&poller, &patient);
    let now = Instant::now();
    reactor.submit(&patient, &query("held.test"), 2, now);
    reactor.submit(&patient, &query("quick.test"), 3, now);
    let done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
    assert_eq!(tokens(&done), [3]);

    let started = Instant::now();
    reactor.submit(&hasty, &query("held-too.test"), 4, started);
    let mut done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
    assert!(matches!(done.as_slice(), [Completion::Fail(4, _)]));
    done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
    assert_eq!(tokens(&done), [2]);
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}

#[test]
fn the_time_lost_on_a_dead_connection_is_not_the_servers() {
    for another_is_open in [false, true] {
        let (addr, accepted) = tcp_upstream(|asked, query| {
            if asked.connection == 0 && asked.earlier == 2 {
                TcpReply::Silence
            } else {
                TcpReply::Answer(answer_for(query, Ipv4Addr::LOCALHOST))
            }
        });
        let forwarder = forwarder(vec![Upstream::tcp(addr)], Strategy::Sequential);
        let poller = Poller::new().unwrap();
        let mut reactor = measured(&poller, &forwarder);
        let patience = forwarder.stat(0).patience();
        ask_together(&mut reactor, &forwarder, 2..3);
        if another_is_open {
            assert!(run(&poller, &mut reactor, 1, 3 * MIN_PATIENCE).is_empty());
            ask_together(&mut reactor, &forwarder, 3..4);
            let done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
            assert_eq!(tokens(&done), [3]);
        }
        let done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
        assert_eq!(tokens(&done), [2]);
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        assert_eq!(forwarder.stat(0).patience(), patience);
    }
}
