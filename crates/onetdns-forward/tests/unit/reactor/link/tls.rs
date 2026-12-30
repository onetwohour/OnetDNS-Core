use super::*;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::mpsc::channel;
use std::sync::Mutex;
use std::time::Duration;

use onetdns_core::poll::any_ready;

use crate::testing::tls::{dot_upstream, Script};
use crate::testing::{query, tls_first_read_recorder};
use crate::trust::{clear_revocation_hook, set_revocation_hook, tls_cache_scope};

const LIMIT: Duration = Duration::from_secs(10);

fn dot(addr: SocketAddr) -> LinkServer<'static> {
    LinkServer {
        addr,
        name: "dns.test",
        path: "",
        protocol: Protocol::Dot,
    }
}

fn connect(addr: SocketAddr, trust: &Arc<TrustStore>) -> TlsConn {
    let scope = tls_cache_scope(trust);
    TlsConn::open(dot(addr), scope, trust, Instant::now()).unwrap()
}

/// Waits for what the connection waits for, then drives it. Returns the streams answered.
fn turn(conn: &mut TlsConn) -> Vec<u64> {
    let polled = match conn.checking() {
        Some(check) => (check as &dyn AsSocket, Interest::Read),
        None => conn.polled(),
    };
    assert!(any_ready([polled], LIMIT).unwrap());
    let mut answered = Vec::new();
    conn.drive(Instant::now(), |stream, _| answered.push(stream))
        .unwrap();
    answered
}

fn framed(message: &[u8]) -> Vec<u8> {
    let len = u16::try_from(message.len()).unwrap();
    [&len.to_be_bytes()[..], message].concat()
}

/// The answers `app` finds in records that carry `parts`, each under its ID.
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
    let mut conn = connect(upstream.addr, &upstream.trust);
    let wire = query("asked.test").try_encode().unwrap();
    let mut send = || conn.send(&wire, dot(upstream.addr), |_| false).unwrap();
    let (given_up, asked) = (send(), send());
    conn.cancel(given_up);
    let answered = std::iter::from_fn(|| Some(turn(&mut conn)));
    let first = answered.flatten().next();
    assert_eq!(first, Some(asked));
}

#[test]
/// The server sends nothing after the handshake, and no one listens while it is checked.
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
    let asked = Instant::now();
    drop(pass);
    turn(&mut conn);
    assert!(conn.is_up() && conn.heard_since(asked));
}

#[test]
/// A DoT query given up while the connection is made is dropped whole, and the others stay.
fn a_query_given_up_before_it_is_sealed_never_goes() {
    let queries = [&[0, 1, 7, 7][..], &[0, 2, 8], &[0, 3]].map(framed);
    let mut queued = queries.concat();
    let left = [&queries[0][..], &queries[2]].concat();
    unqueue(&mut queued, 2);
    assert_eq!(queued, left);
    unqueue(&mut queued, 9);
    assert_eq!(queued, left);
}
