use super::*;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};

use onetdns_core::poll::any_ready;
use onetdns_core::test_time::WAIT;
use onetdns_tls::TrustStore;

use crate::connect::outgoing_bind;
use crate::reactor::link::Conn;
use crate::testing::tls::{dot_upstream, Script};
use crate::testing::{query, tls_first_read_recorder};
use crate::trust::{clear_revocation_hook, set_revocation_hook, tls_cache_scope};
use crate::upstream::Upstream;

fn dot(addr: SocketAddr) -> Upstream {
    Upstream::dot(addr, "dns.test")
}

fn connect(addr: SocketAddr, trust: &Arc<TrustStore>) -> StreamConn {
    let (scope, name) = (tls_cache_scope(trust), Arc::from("dns.test"));
    let cfg = scope.client_config(&name, b"dot", trust, None);
    let tls = Some((cfg, scope.clearance(&name)));
    StreamConn::open(
        (&dot(addr)).into(),
        outgoing_bind(addr),
        tls,
        Instant::now(),
    )
    .unwrap()
}

fn turn(conn: &mut StreamConn) -> (bool, Vec<u64>) {
    let polled = match conn.checking() {
        Some(check) => (check as &dyn AsSocket, Interest::Read),
        None => conn.polled(),
    };
    assert!(any_ready([polled], WAIT).unwrap());
    let mut answered = Vec::new();
    let heard = conn
        .drive(Instant::now(), |stream, _| answered.push(stream))
        .unwrap();
    (heard, answered)
}

#[test]
fn the_first_id_of_a_connection_is_random() {
    let ids: std::collections::HashSet<_> = (0..4)
        .map(|_| match App::of(Protocol::Tcp) {
            App::Framed { next_id, .. } => next_id,
            _ => unreachable!(),
        })
        .collect();
    assert!(ids.len() > 1);
}

#[test]
fn a_framed_connection_takes_a_query_while_a_dns_id_is_free() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let conn = connect(
        listener.local_addr().unwrap(),
        &Arc::new(TrustStore::empty()),
    );
    let ids = 1 << 16;
    assert!(conn.has_room(40, ids - 1));
    assert!(!conn.has_room(40, ids));
}

fn framed(message: &[u8]) -> Vec<u8> {
    let len = u16::try_from(message.len()).unwrap();
    [&len.to_be_bytes()[..], message].concat()
}

fn answers<'a>(
    app: &mut App,
    parts: impl IntoIterator<Item = &'a [u8]>,
) -> Result<Vec<(u64, Vec<u8>)>, ForwardError> {
    let (mut plain, mut found) = (Vec::new(), Vec::new());
    for part in parts {
        app.take(&mut plain, part, &mut |id, reply| {
            let Reply::Dns { message, .. } = reply else {
                panic!("DNS 답이 아닙니다");
            };
            found.push((id, message));
        })?;
    }
    assert!(plain.is_empty(), "온전한 답을 남겼습니다");
    Ok(found)
}

#[test]
fn a_dot_answer_arrives_once_whole_however_records_cut_it() {
    let messages = [&[0, 1, 7][..], &[0, 2], &[1, 0, 9, 9]];
    let wire = messages.map(framed).concat();
    let expected = [1, 2, 256].into_iter().zip(messages.map(<[u8]>::to_vec));
    let expected: Vec<(u64, Vec<u8>)> = expected.collect();
    for size in 1..=wire.len() {
        let found = answers(&mut App::of(Protocol::Dot), wire.chunks(size));
        assert_eq!(found, Ok(expected.clone()), "{size}바이트씩");
    }
}

#[test]
fn a_dnscrypt_connection_takes_one_packet() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Upstream::dnscrypt(addr, "2.dnscrypt-cert.test", [0; 32], None);
    let mut conn =
        StreamConn::open((&server).into(), outgoing_bind(addr), None, Instant::now()).unwrap();
    assert!(conn.takes_queries() && conn.has_room(1, 0));
    let sent = conn.send(&[7], (&server).into(), |_| false).unwrap();
    assert!(!conn.takes_queries() && !conn.has_room(1, 1));

    let answer = framed(&[9]);
    let found = answers(&mut conn.app, answer.chunks(1)).unwrap();
    assert_eq!(found, [(sent, vec![9])]);

    conn.cancel(sent);
    assert!(
        conn.app.output().is_empty(),
        "아무도 기다리지 않는 질의를 보냅니다"
    );
}

#[test]
fn a_dot_answer_too_short_for_an_id_ends_the_connection() {
    let wire = framed(&[7]);
    let found = answers(&mut App::of(Protocol::Dot), [&wire[..]]);
    assert_eq!(found, Err(ForwardError::BadResponse));
}

#[test]
fn dot_ids_count_up_past_those_in_flight_and_wrap() {
    assert_eq!(free_id(7, |_| false), Some(7));
    assert_eq!(free_id(7, |id| id == 7 || id == 8), Some(9));
    assert_eq!(free_id(u16::MAX, |id| id == u16::MAX), Some(0));
}

#[test]
fn a_dot_connection_with_every_id_in_flight_takes_no_more_queries() {
    assert_eq!(free_id(7, |_| true), None);
}

#[test]
fn a_query_given_up_while_the_connection_is_made_never_reaches_the_server() {
    let upstream = dot_upstream(Ipv4Addr::new(10, 0, 2, 4), Script::Each);
    let server = dot(upstream.addr);
    let mut conn = connect(upstream.addr, &upstream.trust);
    let wire = query("asked.test").try_encode().unwrap();
    let mut send = || conn.send(&wire, (&server).into(), |_| false).unwrap();
    let (given_up, asked) = (send(), send());
    conn.cancel(given_up);
    let answered = std::iter::from_fn(|| Some(turn(&mut conn).1));
    let first = answered.flatten().next();
    assert_eq!(first, Some(asked));
}

#[test]
fn a_server_is_not_taken_for_silent_while_it_is_checked() {
    let (addr, trust, _reads) = tls_first_read_recorder(b"dot");
    let (pass, passes) = channel::<()>();
    let passes = Mutex::new(passes);
    set_revocation_hook(Box::new(move |_, _| {
        let _ = passes.lock().unwrap().recv();
        Ok(())
    }));
    let mut conn = connect(addr, &trust);
    clear_revocation_hook();
    while conn.checking().is_none() {
        turn(&mut conn);
    }
    drop(pass);
    let (heard, _) = turn(&mut conn);
    assert!(heard && conn.is_up());
}

#[test]
fn a_session_is_kept_only_from_a_server_that_was_checked() {
    let upstream = dot_upstream(Ipv4Addr::new(10, 0, 2, 5), Script::Each);
    let mut conn = connect(upstream.addr, &upstream.trust);
    let wire = query("ticket.test").try_encode().unwrap();
    conn.send(&wire, (&dot(upstream.addr)).into(), |_| false)
        .unwrap();
    while turn(&mut conn).1.is_empty() {}
    for (clearance, kept) in [(Clearance::Refused, false), (Clearance::Given, true)] {
        conn.clearance = clearance;
        let mut link = Conn::Stream(conn);
        assert_eq!(link.take_session().is_some(), kept);
        let Conn::Stream(same) = link else {
            unreachable!()
        };
        conn = same;
    }
}

#[test]
fn a_query_given_up_before_it_is_sealed_never_goes() {
    let queries = [&[0, 1, 7, 7][..], &[0, 2, 8], &[0, 3]].map(framed);
    let mut queued = queries.concat();
    let left = [&queries[0][..], &queries[2]].concat();
    unqueue(&mut queued, 2);
    assert_eq!(queued, left);
    unqueue(&mut queued, 9);
    assert_eq!(queued, left);
}
