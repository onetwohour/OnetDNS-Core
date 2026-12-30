use super::*;
use std::sync::Arc;

use onetdns_core::memory::{Budget, Share};
use onetdns_core::pace::MESSAGE_DEADLINE;
use onetdns_runtime::stream::TestSession;

use crate::api::serve::PlainControl;
use crate::api::testing::{test_state, NoQueries};
use crate::api::AppState;

fn open(st: &AppState) -> TestSession {
    let service = PlainControl::new(ControlServer::new(st.clone()), 8553);
    TestSession::open(&service, Arc::new(NoQueries)).unwrap()
}

/// What the client gets when its input ends for `cut`.
fn last_word(connection: &mut TestSession, cut: ErrorKind) -> String {
    let mut out = Vec::new();
    connection.session.close(Some(cut), &mut out);
    String::from_utf8(out).unwrap()
}

#[test]
/// Only a request that began to arrive and then stopped is told so.
fn a_request_that_stalls_is_told_so() {
    let st = test_state("adm", "ro");
    let mut silent = open(&st);
    assert_eq!(silent.session.deadline(), None);
    assert_eq!(last_word(&mut silent, ErrorKind::TimedOut), "");

    let mut stalled = open(&st);
    assert_eq!(stalled.receive(b"GET / HT"), Next::Input);
    let by = stalled.queries.now() + MESSAGE_DEADLINE;
    assert_eq!(stalled.session.deadline(), Some(by));
    let told = last_word(&mut stalled, ErrorKind::TimedOut);
    assert!(told.starts_with("HTTP/1.1 408 "), "{told}");
    assert_eq!(last_word(&mut stalled, ErrorKind::UnexpectedEof), "");
    drop(stalled);
    assert_eq!(st.requests.used(), 0);
}

#[test]
fn a_request_without_a_thread_to_answer_it_is_turned_away() {
    let st = test_state("adm", "ro");
    let mut connection = open(&st);
    connection.queries.lose_threads();
    let next = connection.receive(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert_eq!(next, Next::End);
    let told = String::from_utf8(std::mem::take(&mut connection.out)).unwrap();
    assert!(told.starts_with("HTTP/1.1 503 "), "{told}");
    assert_eq!(st.requests.used(), 0);
}

#[test]
fn a_request_the_memory_cannot_hold_is_turned_away_at_once() {
    let st = AppState {
        requests: Arc::new(Budget::new(64)),
        ..test_state("adm", "ro")
    };
    let other = Share::new(st.requests.clone());
    assert!(other.resize(0, 64));
    let mut connection = open(&st);
    assert_eq!(connection.receive(&[b'G'; 60]), Next::End);
    let told = String::from_utf8(std::mem::take(&mut connection.out)).unwrap();
    assert!(told.starts_with("HTTP/1.1 503 "), "{told}");
    assert!(told.contains("Retry-After: 1\r\n"), "{told}");
    assert_eq!(
        st.requests.used(),
        64,
        "거절한 요청이 메모리를 쥐고 있습니다"
    );
}
