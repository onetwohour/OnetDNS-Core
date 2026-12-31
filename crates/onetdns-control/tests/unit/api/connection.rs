use super::*;
use std::sync::Arc;

use onetdns_core::admission::ConnectionLimiter;
use onetdns_core::memory::Body;
use onetdns_core::pace::MESSAGE_DEADLINE;
use onetdns_runtime::stream::TestSession;

use crate::api::serve::PlainControl;
use crate::api::testing::{test_state, NoQueries};
use crate::api::AppState;

fn open(st: &AppState) -> TestSession {
    let service = PlainControl::new(ControlServer::new(st.clone()), 8553);
    let mut connection = TestSession::open(&service, Arc::new(NoQueries)).unwrap();
    connection.queries.connections = Arc::new(ConnectionLimiter::new(|| 1, || usize::MAX));
    connection
}

fn told(connection: &mut TestSession) -> String {
    String::from_utf8(std::mem::take(&mut connection.out)).unwrap()
}

fn last_word(connection: &mut TestSession, cut: ErrorKind) -> String {
    let mut out = Vec::new();
    connection.session.close(Some(cut), &mut out);
    String::from_utf8(out).unwrap()
}

#[test]
fn a_request_that_stalls_is_told_so() {
    let st = test_state("adm", "ro");
    let mut silent = open(&st);
    assert_eq!(silent.session.deadline(), None);
    assert_eq!(last_word(&mut silent, ErrorKind::TimedOut), "");

    let body = b"POST /v1/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{";
    for begun in [b"GET / HT".as_slice(), body] {
        let mut stalled = open(&st);
        assert_eq!(stalled.receive(begun), Next::Input);
        let by = stalled.queries.now() + MESSAGE_DEADLINE;
        assert_eq!(stalled.session.deadline(), Some(by));
        let told = last_word(&mut stalled, ErrorKind::TimedOut);
        assert!(told.starts_with("HTTP/1.1 408 "), "{told}");
        assert_eq!(last_word(&mut stalled, ErrorKind::UnexpectedEof), "");
    }
}

#[test]
fn what_follows_a_request_is_not_part_of_it() {
    let st = test_state("adm", "ro");
    let login = b"POST /v1/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n";
    let mut connection = open(&st);
    assert_eq!(connection.receive(login), Next::Input);
    assert_eq!(connection.receive(b"{}GET / HTTP/1.1\r\n"), Next::End);
    assert_eq!(
        told(&mut connection),
        "",
        "요청을 처리하지 않고 거절했습니다"
    );
}

#[test]
fn a_response_nobody_paid_for_is_held_by_its_connection() {
    let conn = ConnInfo {
        peer: ([127, 0, 0, 1], 1).into(),
        local_port: 8553,
        https: false,
    };
    let server = ControlServer::new(test_state("adm", "ro"));
    let mut connection = ControlConnection::new(server, conn);
    let body = vec![b'a'; 100_000];
    let response = Response::new("200 OK", "text/plain", Body::Owned(body));
    let mut out = Vec::new();
    assert_eq!(connection.respond(response, &mut out), Next::Output);
    assert_eq!(connection.held(), 100_000);
    assert_eq!(connection.send(&mut out), Next::End);
    assert_eq!(connection.held(), 0);
}

#[test]
fn a_request_without_a_thread_to_answer_it_is_turned_away() {
    let st = test_state("adm", "ro");
    let mut connection = open(&st);
    connection.queries.lose_threads();
    let next = connection.receive(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert_eq!(next, Next::End);
    let told = told(&mut connection);
    assert!(told.starts_with("HTTP/1.1 503 "), "{told}");
    assert_eq!(connection.session.paid(), 0);
}

#[test]
fn a_connection_pays_for_what_nobody_signed_in_sends() {
    let st = test_state("adm", "ro");
    let login = b"POST /v1/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9\r\n\r\n";
    let mut connection = open(&st);
    let whole = connection.queries.connections.share().room();
    for (at, bytes) in [&login[..20], &login[20..], b"{\"a\":1".as_slice()]
        .into_iter()
        .enumerate()
    {
        assert_eq!(connection.receive(bytes), Next::Input);
        let paid = connection.session.paid();
        assert!(paid >= bytes.len(), "{at}");
        assert_eq!(connection.queries.connections.share().room(), whole - paid);
    }
    assert_eq!(st.requests.used(), 0);

    let mut signed_in = open(&st);
    let apply = b"POST /v1/config/apply HTTP/1.1\r\nHost: localhost\r\n\
        Authorization: Bearer adm\r\nContent-Length: 9\r\n\r\n";
    assert_eq!(signed_in.receive(apply), Next::Input);
    assert_eq!(signed_in.session.paid(), 0);
    assert!(st.requests.used() > 0);
    drop(signed_in);
    assert_eq!(st.requests.used(), 0);
}

#[test]
fn a_head_the_memory_cannot_hold_is_turned_away_at_once() {
    let st = test_state("adm", "ro");
    let mut connection = open(&st);
    let other = connection.queries.connections.share();
    other.charge(0, other.room() + 1);
    assert_eq!(connection.receive(b"GET / HT"), Next::End);
    let refused = told(&mut connection);
    assert!(refused.starts_with("HTTP/1.1 503 "), "{refused}");
    assert!(refused.contains("retry-after: 1\r\n"), "{refused}");
    assert_eq!(connection.session.paid(), 0);
}
