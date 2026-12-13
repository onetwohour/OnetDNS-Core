use super::*;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_proto::{Message, Name, RData, RecordType};

use crate::authority::{query_server_over, AuthorityTransport};
use crate::authority_query::{wait_any, AuthorityQuery};
use crate::connect::outgoing_bind;
use crate::flight::flight_has_waiters;
use crate::opportunistic::Encryption;
use crate::testing::{
    answer_for, mock_udp, query, spawn_tcp_answerer, spawn_udp_tcp_upstream, wait_until,
    AfterAnswer,
};
use crate::udp::{udp_pool_counts, UDP_SOCKET_POOL_SIZE};
use crate::{authority_query, ForwardError};

#[test]
fn exchange_threads_stop_at_the_bound_and_free_their_slot() {
    static THREADS: AtomicUsize = AtomicUsize::new(0);
    let (release, hold) = std::sync::mpsc::channel::<()>();
    assert!(authority_query::spawn_exchange(&THREADS, 1, move || {
        let _ = hold.recv();
    }));
    assert!(
        !authority_query::spawn_exchange(&THREADS, 1, || {}),
        "상한을 넘어 교환 스레드를 띄웠습니다"
    );
    drop(release);
    assert!(
        wait_until(Duration::from_secs(5), || THREADS.load(Ordering::Relaxed)
            == 0),
        "끝난 교환 스레드가 자리를 돌려주지 않았습니다"
    );
    assert!(authority_query::spawn_exchange(&THREADS, 1, || {}));
}

fn run_authority_query(query: &mut AuthorityQuery) -> Result<Message, ForwardError> {
    loop {
        if let Some(result) = query.poll() {
            return result;
        }
        wait_any(std::iter::once(&*query), query.deadline());
    }
}

/// Answers every query after `delay`, counting them; `skip` queries are dropped unanswered
/// first.
fn counting_udp(delay: Duration, skip: usize) -> (SocketAddr, Arc<AtomicUsize>) {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = sock.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let Ok(req) = Message::parse(&buf[..n]) else {
                continue;
            };
            if seen.fetch_add(1, Ordering::SeqCst) < skip {
                continue;
            }
            std::thread::sleep(delay);
            let answer = answer_for(&req, Ipv4Addr::new(192, 0, 2, 20));
            let _ = sock.send_to(&answer.try_encode().unwrap(), from);
        }
    });
    (addr, count)
}

#[test]
fn an_authority_query_runs_on_the_calling_thread_and_keeps_its_socket() {
    let server = mock_udp(Ipv4Addr::new(192, 0, 2, 10));
    let request = Arc::new(query("inline.example"));
    let mut asked = AuthorityQuery::start(
        server,
        &request,
        Duration::from_secs(5),
        AuthorityTransport::Udp,
        false,
    );
    let answer = run_authority_query(&mut asked).expect("답을 받아야 합니다");
    assert_eq!(answer.header.id, request.header.id);
    assert!(matches!(
        answer.answers.first().map(|r| &r.rdata),
        Some(RData::A(ip)) if *ip == Ipv4Addr::new(192, 0, 2, 10)
    ));
    let (idle, _) = udp_pool_counts(outgoing_bind(server));
    assert_eq!(
        idle, 1,
        "교환에 쓴 소켓이 이 스레드의 풀로 돌아오지 않았습니다"
    );
}

#[test]
fn a_dropped_authority_query_does_not_hold_up_the_next_one() {
    let (server, count) = counting_udp(Duration::ZERO, 1);
    let request = Arc::new(query("cancel.example"));
    let first = AuthorityQuery::start(
        server,
        &request,
        Duration::from_secs(5),
        AuthorityTransport::Udp,
        false,
    );
    assert!(wait_until(Duration::from_secs(5), || count
        .load(Ordering::SeqCst)
        == 1));
    drop(first);

    // From another thread: a thread never joins an exchange it leads itself.
    let started = Instant::now();
    let answer = std::thread::spawn(move || {
        query_server_over(
            server,
            &request,
            Duration::from_secs(5),
            AuthorityTransport::Udp,
            false,
        )
    })
    .join()
    .unwrap();
    assert!(answer.is_ok(), "{answer:?}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "버린 교환에 합류해 그 교환의 시간 초과를 기다렸습니다"
    );
}

#[test]
fn a_query_another_thread_already_sent_is_joined_and_wakes_the_waiter() {
    let (server, count) = counting_udp(Duration::from_millis(300), 0);
    let request = Arc::new(query("join.example"));
    let leader = {
        let request = request.clone();
        std::thread::spawn(move || {
            query_server_over(
                server,
                &request,
                Duration::from_secs(5),
                AuthorityTransport::Udp,
                false,
            )
        })
    };
    assert!(wait_until(Duration::from_secs(5), || count
        .load(Ordering::SeqCst)
        == 1));

    let started = Instant::now();
    let mut follower = AuthorityQuery::start(
        server,
        &request,
        Duration::from_secs(5),
        AuthorityTransport::Udp,
        false,
    );
    let answer = run_authority_query(&mut follower).expect("앞선 교환의 답을 받아야 합니다");
    assert_eq!(answer.header.id, request.header.id);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "앞선 교환이 끝났는데 깨어나지 못했습니다"
    );
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "같은 질의를 한 번 더 보냈습니다"
    );
    assert!(leader.join().unwrap().is_ok());
}

#[test]
fn a_dropped_query_others_joined_is_finished_for_them() {
    let (server, count) = counting_udp(Duration::from_millis(300), 0);
    let request = Arc::new(query("handoff.example"));
    let leader = AuthorityQuery::start(
        server,
        &request,
        Duration::from_secs(5),
        AuthorityTransport::Udp,
        false,
    );
    assert!(wait_until(Duration::from_secs(5), || count
        .load(Ordering::SeqCst)
        == 1));
    let follower = {
        let request = request.clone();
        std::thread::spawn(move || {
            query_server_over(
                server,
                &request,
                Duration::from_secs(5),
                AuthorityTransport::Udp,
                false,
            )
        })
    };
    assert!(wait_until(Duration::from_secs(5), || flight_has_waiters(
        server
    )));
    drop(leader);

    let answer = follower.join().unwrap();
    assert!(
        answer.is_ok(),
        "합류한 쪽이 답을 받지 못했습니다: {answer:?}"
    );
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "같은 질의를 한 번 더 보냈습니다"
    );
}

#[test]
/// The fourth SAD DNS layer on the path recursion takes; see `udp_exchange`'s test.
fn an_unanswered_or_dropped_authority_query_never_parks_its_socket() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let server = silent.local_addr().unwrap();
    let bind = outgoing_bind(server);
    let pooled = || udp_pool_counts(bind);
    let request = Arc::new(query("unanswered.example"));
    for _ in 0..UDP_SOCKET_POOL_SIZE * 2 {
        let mut asked = AuthorityQuery::start(
            server,
            &request,
            Duration::from_millis(20),
            AuthorityTransport::Udp,
            false,
        );
        assert!(run_authority_query(&mut asked).is_err());
        drop(AuthorityQuery::start(
            server,
            &request,
            Duration::from_secs(5),
            AuthorityTransport::Udp,
            false,
        ));
    }
    assert_eq!(
        pooled(),
        (0, 0),
        "답을 못 받은 소켓이 풀에 들어갔습니다. 다음 질의가 관측된 포트로 나갑니다"
    );
    drop(silent);
}

#[test]
fn a_truncated_authority_answer_is_asked_again_over_tcp() {
    let addr = spawn_udp_tcp_upstream(|req| {
        let mut tc = Message::default();
        tc.header.id = req.header.id;
        tc.header.response = true;
        tc.header.truncated = true;
        tc.questions = req.questions.clone();
        tc.try_encode().unwrap()
    });
    let request = Arc::new(query("trunc.example.com"));
    let mut asked = AuthorityQuery::start(
        addr,
        &request,
        Duration::from_secs(5),
        AuthorityTransport::Udp,
        false,
    );
    let answer = run_authority_query(&mut asked).expect("TCP로 다시 물어 답을 받아야 합니다");
    assert!(matches!(
        answer.answers.first().map(|r| &r.rdata),
        Some(RData::A(ip)) if *ip == Ipv4Addr::new(9, 9, 9, 9)
    ));
}

/// Answers every query over TCP after `delay`, counting them.
fn counting_tcp(delay: Duration) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().map_while(Result::ok) {
            let seen = seen.clone();
            std::thread::spawn(move || loop {
                let mut len = [0u8; 2];
                if stream.read_exact(&mut len).is_err() {
                    return;
                }
                let mut wire = vec![0; usize::from(u16::from_be_bytes(len))];
                if stream.read_exact(&mut wire).is_err() {
                    return;
                }
                seen.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(delay);
                let request = Message::parse(&wire).unwrap();
                let answer = answer_for(&request, Ipv4Addr::new(192, 0, 2, 30));
                let answer = answer.try_encode().unwrap();
                let mut framed = (answer.len() as u16).to_be_bytes().to_vec();
                framed.extend_from_slice(&answer);
                if stream.write_all(&framed).is_err() {
                    return;
                }
            });
        }
    });
    (addr, count)
}

#[test]
fn a_tcp_authority_query_moves_only_when_polled_and_keeps_its_connection() {
    let (server, count) = counting_tcp(Duration::ZERO);
    let request = Arc::new(query("tcp-here.example"));
    let mut asked = AuthorityQuery::start(
        server,
        &request,
        Duration::from_secs(5),
        AuthorityTransport::Tcp,
        false,
    );
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        count.load(Ordering::SeqCst),
        0,
        "부르지 않았는데 질의가 나갔습니다. 다른 스레드가 교환을 돌립니다"
    );
    let answer = run_authority_query(&mut asked).expect("TCP로 답을 받아야 합니다");
    assert!(matches!(
        answer.answers.first().map(|r| &r.rdata),
        Some(RData::A(ip)) if *ip == Ipv4Addr::new(192, 0, 2, 30)
    ));

    let (server, accepted) = spawn_tcp_answerer(AfterAnswer::AnswerAgain);
    for name in ["kept-1.example", "kept-2.example"] {
        let mut asked = AuthorityQuery::start(
            server,
            &Arc::new(query(name)),
            Duration::from_secs(5),
            AuthorityTransport::Tcp,
            false,
        );
        run_authority_query(&mut asked).expect("TCP로 답을 받아야 합니다");
    }
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "답을 다 읽은 연결을 다음 질의에 쓰지 않았습니다"
    );
}

#[test]
fn a_tcp_authority_query_leaves_a_silent_kept_connection_before_its_deadline() {
    let (server, accepted) = spawn_tcp_answerer(AfterAnswer::Ignore);
    let request = Arc::new(query("silent-kept.example"));
    let ask = || {
        let mut asked = AuthorityQuery::start(
            server,
            &request,
            Duration::from_secs(3),
            AuthorityTransport::Tcp,
            false,
        );
        run_authority_query(&mut asked)
    };
    ask().expect("첫 질의");
    let started = Instant::now();
    ask().expect("답하지 않는 연결을 버리고 새 연결로 물어야 합니다");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "이어 둔 연결의 첫 시도 기한에 깨어나지 않고 질의 기한까지 기다렸습니다"
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}

#[test]
fn a_dropped_tcp_query_others_joined_is_finished_for_them() {
    let (server, count) = counting_tcp(Duration::from_millis(300));
    let request = Arc::new(query("tcp-handoff.example"));
    let mut leader = AuthorityQuery::start(
        server,
        &request,
        Duration::from_secs(5),
        AuthorityTransport::Tcp,
        false,
    );
    let until = Instant::now() + Duration::from_secs(5);
    while count.load(Ordering::SeqCst) == 0 {
        assert!(leader.poll().is_none(), "답이 너무 일찍 왔습니다");
        assert!(Instant::now() < until, "질의가 나가지 않았습니다");
        std::thread::sleep(Duration::from_millis(1));
    }
    let follower = {
        let request = request.clone();
        std::thread::spawn(move || {
            query_server_over(
                server,
                &request,
                Duration::from_secs(5),
                AuthorityTransport::Tcp,
                false,
            )
        })
    };
    assert!(wait_until(Duration::from_secs(5), || flight_has_waiters(
        server
    )));
    drop(leader);

    let answer = follower.join().unwrap();
    assert!(
        answer.is_ok(),
        "합류한 쪽이 답을 받지 못했습니다: {answer:?}"
    );
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "같은 질의를 한 번 더 보냈습니다"
    );
}

#[test]
fn dot_past_the_thread_cap_fails_at_once_instead_of_holding_the_caller() {
    static FULL: AtomicUsize = AtomicUsize::new(0);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let request = Arc::new(Message::query(
        1,
        Name::from_str("capped.test").unwrap(),
        RecordType::A,
    ));
    let started = Instant::now();
    let leg = start_on_thread(
        listener.local_addr().unwrap(),
        &request,
        Duration::from_secs(5),
        AuthorityTransport::Encrypted(Encryption::Dot),
        false,
        (&FULL, 0),
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "스레드 상한에서 호출한 스레드가 교환을 기다렸습니다"
    );
    assert!(matches!(leg, Leg::Ready(Err(ForwardError::Io(_)))));
}
