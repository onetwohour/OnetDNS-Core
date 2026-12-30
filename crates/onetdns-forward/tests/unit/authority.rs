use super::*;
use std::net::TcpListener;
use std::sync::atomic::Ordering;

use crate::testing::{query, spawn_tcp_answerer, AfterAnswer};

fn ask_over_tcp(server: SocketAddr) -> Result<Message, ForwardError> {
    let request = query("zone.example");
    let deadline = Instant::now() + Duration::from_secs(30);
    AuthorityExchange::tcp(server, &request, deadline)?.run(&request)
}

#[test]
fn an_answered_tcp_exchange_keeps_its_connection_for_the_next() {
    let (server, accepted) = spawn_tcp_answerer(AfterAnswer::AnswerAgain);
    for _ in 0..2 {
        ask_over_tcp(server).expect("TCP로 답을 받아야 합니다");
    }
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "답을 다 읽은 연결을 다음 질의에 쓰지 않았습니다"
    );
}

#[test]
fn a_tcp_exchange_leaves_a_silent_kept_connection_before_its_deadline() {
    let (server, accepted) = spawn_tcp_answerer(AfterAnswer::Ignore);
    ask_over_tcp(server).expect("첫 질의");
    let started = Instant::now();
    ask_over_tcp(server).expect("답하지 않는 연결을 버리고 새 연결로 물어야 합니다");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "이어 둔 연결의 첫 시도 기한에 깨어나지 않고 질의 기한까지 기다렸습니다"
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}

#[test]
fn a_kept_connection_wakes_the_poller_no_more() {
    let (server, _) = spawn_tcp_answerer(AfterAnswer::Close);
    let request = query("zone.example");
    let deadline = Instant::now() + Duration::from_secs(3);
    let poller = Poller::new().unwrap();
    let mut ready = Vec::new();
    let mut exchange = AuthorityExchange::tcp(server, &request, deadline).unwrap();
    let result = loop {
        if let Some(result) = exchange.advance(&request, &poller, 0) {
            break result;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        poller.wait(&mut ready, Some(left)).unwrap();
    };
    result.as_ref().expect("TCP로 답을 받아야 합니다");
    exchange.close(&poller, &result);
    let quiet = Duration::from_millis(200);
    poller.wait(&mut ready, Some(quiet)).unwrap();
    assert_eq!(ready, [], "서버가 닫은 연결이 계속 poller를 깨웁니다");
}

#[test]
fn a_connection_without_its_answer_is_not_kept() {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = silent.local_addr().unwrap();
    let request = query("zone.example");
    let soon = Instant::now() + Duration::from_millis(50);
    let unanswered = AuthorityExchange::tcp(server, &request, soon).unwrap();
    assert!(matches!(
        unanswered.run(&request),
        Err(ForwardError::Timeout)
    ));
    let deadline = Instant::now() + Duration::from_secs(60);
    let next = AuthorityExchange::tcp(server, &request, deadline).unwrap();
    assert_eq!(
        next.wake_by(),
        deadline,
        "답을 받지 못한 연결을 다음 질의에 썼습니다"
    );
}

#[test]
fn a_dot_thread_is_not_waited_for_past_the_deadline_or_its_end() {
    let (answered, answer) = sync_channel(1);
    let mut thread = DotThread {
        done: pipe().unwrap().0,
        answer,
        deadline: Instant::now() + Duration::from_secs(60),
    };
    assert!(thread.advance().is_none());
    thread.deadline = Instant::now();
    assert!(matches!(thread.advance(), Some(Err(ForwardError::Timeout))));
    drop(answered);
    let died = thread.advance();
    assert!(matches!(died, Some(Err(ForwardError::BadResponse))));
}

#[test]
fn dot_without_a_thread_place_fails_at_once() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let route = EncryptedRoute {
        endpoint: listener.local_addr().unwrap(),
        encryption: Encryption::Dot,
    };
    let started = Instant::now();
    let deadline = started + Duration::from_secs(5);
    let thread = DotThread::start_in(None, route, query("capped.example"), deadline);
    assert!(matches!(thread, Err(ForwardError::Busy)));
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "스레드 자리가 없는데 기다렸습니다"
    );
}
