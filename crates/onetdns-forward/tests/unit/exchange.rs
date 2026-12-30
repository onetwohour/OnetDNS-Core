use super::*;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::Ordering;
use std::sync::mpsc::channel;
use std::sync::Arc;

use onetdns_core::admission::CONNECTION_BYTES;
use onetdns_core::test_alloc;
use onetdns_core::test_sockets::deadline_accept;
use onetdns_core::upstream::{Pool, EXCHANGE_BYTES};
use onetdns_tls::{server_handshake, TlsStream};

use crate::testing::quic::{quic_upstream, Act};
use crate::testing::tls::{dot_upstream, server_config, Script};
use crate::testing::{answer_for, query, spawn_tcp_answerer, AfterAnswer};

const PATIENCE: Duration = Duration::from_secs(30);
/// Far less than a query may take, and more than a new connection on loopback does.
const SOON: Duration = Duration::from_secs(10);
const ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);

fn ask_over(path: Path, timeout: Duration) -> Result<Message, ForwardError> {
    let request = query("zone.example");
    ConnectionExchange::request(path, &request, timeout)?.run(&request)
}

fn ask(server: SocketAddr) -> Result<Message, ForwardError> {
    ask_over(Path::to(server, None), PATIENCE)
}

/// The answer to the query that comes in on `stream`.
fn framed_answer(stream: &mut impl Read) -> Vec<u8> {
    let mut len = [0; 2];
    stream.read_exact(&mut len).unwrap();
    let mut wire = vec![0; usize::from(u16::from_be_bytes(len))];
    stream.read_exact(&mut wire).unwrap();
    let answer = answer_for(&Message::parse(&wire).unwrap(), ANSWER);
    framed(&answer.try_encode().unwrap()).unwrap()
}

/// A server that hands its first connection, with the answer to the query on it, to `serve`.
fn scripted(serve: impl FnOnce(TcpStream, Vec<u8>) + Send + 'static) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        let answer = framed_answer(&mut stream);
        serve(stream, answer);
    });
    addr
}

/// `scripted` over DoT; `serve` gets the connection taken apart.
fn scripted_dot(
    serve: impl FnOnce(TlsConnection, TcpStream, Vec<u8>) + Send + 'static,
) -> SocketAddr {
    let (config, _) = server_config(b"dot");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut socket = deadline_accept(&listener);
        let tls = server_handshake(&mut socket, Arc::new(config)).unwrap();
        let mut stream = TlsStream::new(tls, socket);
        let answer = framed_answer(&mut stream);
        let (tls, socket, _) = stream.into_parts();
        serve(tls, socket, answer);
    });
    addr
}

/// Drives the exchange as a loop that polls many does, until `enough` or its end.
fn driven_until(
    exchange: &mut ConnectionExchange,
    poller: &Poller,
    enough: impl Fn(&ConnectionExchange) -> bool,
) -> Option<Result<Message, ForwardError>> {
    let request = query("zone.example");
    let mut ready = Vec::new();
    while !enough(exchange) {
        let result = exchange.advance(&request, poller, 0);
        if result.is_some() {
            return result;
        }
        if !enough(exchange) {
            let left = exchange.wake_by().saturating_duration_since(Instant::now());
            poller.wait(&mut ready, Some(left)).unwrap();
        }
    }
    None
}

fn driven(exchange: &mut ConnectionExchange, poller: &Poller) -> Result<Message, ForwardError> {
    driven_until(exchange, poller, |_| false).unwrap()
}

fn started(server: SocketAddr) -> ConnectionExchange {
    ConnectionExchange::tcp(server, &query("zone.example"), PATIENCE).unwrap()
}

#[test]
fn an_answered_exchange_keeps_its_connection_for_the_next() {
    let (server, accepted) = spawn_tcp_answerer(AfterAnswer::AnswerAgain);
    for _ in 0..3 {
        ask(server).expect("TCP로 답을 받아야 합니다");
    }
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "답을 다 읽은 연결을 다음 질의에 쓰지 않았습니다"
    );
}

#[test]
/// Authoritative servers may close idle connections within seconds; if a closed kept connection
/// failed the query or waited for the timeout, reuse would do harm.
fn a_kept_connection_the_server_closed_costs_the_query_nothing() {
    let (server, accepted) = spawn_tcp_answerer(AfterAnswer::Close);
    for _ in 0..3 {
        let asked = Instant::now();
        ask(server).expect("서버가 닫은 연결 때문에 질의가 실패했습니다");
        assert!(asked.elapsed() < SOON, "닫힌 연결을 기다렸습니다");
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 3);
}

#[test]
/// Some authoritative servers acknowledge a second query on a connection but never answer it.
fn connections_a_server_leaves_unanswered_are_given_up_and_kept_no_more() {
    let (server, accepted) = spawn_tcp_answerer(AfterAnswer::Ignore);
    ask(server).expect("첫 질의");
    let asked = Instant::now();
    ask(server).expect("답하지 않는 연결을 버리고 새 연결로 물어야 합니다");
    assert!(
        asked.elapsed() < SOON,
        "침묵 한도에 깨어나지 않고 질의 기한까지 기다렸습니다"
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
    assert!(
        !started(server).kept,
        "답하지 않던 서버의 연결을 또 이어 썼습니다"
    );
}

#[test]
fn half_an_answer_goes_with_the_connection_it_came_on() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut first = deadline_accept(&listener);
        let answer = framed_answer(&mut first);
        first.write_all(&answer).unwrap();
        let answer = framed_answer(&mut first);
        first.write_all(&answer[..answer.len() / 2]).unwrap();
        drop(first);
        let mut second = deadline_accept(&listener);
        let answer = framed_answer(&mut second);
        second.write_all(&answer).unwrap();
        let _ = second.read(&mut [0]);
    });
    ask(server).expect("첫 질의");
    ask(server).expect("끊긴 답을 버리고 새 연결로 물어야 합니다");
    assert!(
        started(server).kept,
        "연결을 끊은 서버를 답하지 않는 서버로 적었습니다"
    );
}

#[cfg(unix)]
#[test]
fn a_kept_connection_that_takes_no_query_gives_way_to_a_new_one() {
    let (end, ended) = channel::<()>();
    let server = scripted(move |mut stream, answer| {
        stream.write_all(&answer).unwrap();
        let _ = ended.recv();
    });
    ask(server).expect("첫 질의");
    let path = Path::to(server, None);
    let conn = pool().take(&path).expect("답한 연결을 두지 않았습니다");
    let socket = conn.polled().0.as_fd().try_clone_to_owned().unwrap();
    let stream = TcpStream::from(socket);
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    pool().put(path, conn);
    assert!(!started(server).kept);
    drop(end);
}

#[test]
fn a_query_with_no_time_left_says_nothing_about_the_kept_connection() {
    let (server, _) = spawn_tcp_answerer(AfterAnswer::AnswerAgain);
    ask(server).expect("첫 질의");
    let late = ask_over(Path::to(server, None), Duration::ZERO);
    assert!(matches!(late, Err(ForwardError::Timeout)));
    assert!(started(server).kept);
}

#[test]
fn an_answer_with_another_id_is_refused() {
    let server = scripted(|mut stream, mut answer| {
        // The ID comes behind the length.
        answer[2] ^= 1;
        stream.write_all(&answer).unwrap();
    });
    assert!(matches!(ask(server), Err(ForwardError::BadResponse)));
}

#[test]
fn a_try_on_a_kept_connection_leaves_time_for_a_new_one() {
    let (server, _) = spawn_tcp_answerer(AfterAnswer::Ignore);
    ask(server).expect("첫 질의");
    let exchange = started(server);
    assert!(exchange.kept);
    let given = exchange.until.saturating_duration_since(Instant::now());
    assert!(
        given < PATIENCE,
        "이어 둔 연결에 질의의 시간을 모두 줬습니다"
    );
    assert_eq!(exchange.wake_by(), exchange.until);
}

#[test]
fn an_answer_that_drips_in_does_not_extend_the_deadline() {
    let server = scripted(|mut stream, answer| {
        for byte in answer {
            if stream.write_all(&[byte]).is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
    });
    let asked = Instant::now();
    let result = ask_over(Path::to(server, None), Duration::from_millis(120));
    assert!(matches!(result, Err(ForwardError::Timeout)));
    assert!(asked.elapsed() < Duration::from_millis(500));
}

#[test]
fn a_kept_connection_wakes_the_poller_no_more() {
    let (server, _) = spawn_tcp_answerer(AfterAnswer::Close);
    let poller = Poller::new().unwrap();
    let mut exchange = started(server);
    let result = driven(&mut exchange, &poller);
    result.as_ref().expect("TCP로 답을 받아야 합니다");
    exchange.close(&poller, &result);
    let mut ready = Vec::new();
    let quiet = Duration::from_millis(200);
    poller.wait(&mut ready, Some(quiet)).unwrap();
    assert_eq!(ready, [], "서버가 닫은 연결이 계속 poller를 깨웁니다");
}

#[test]
fn a_connection_without_its_answer_is_not_kept() {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = silent.local_addr().unwrap();
    let unanswered = ask_over(Path::to(server, None), Duration::from_millis(50));
    assert!(matches!(unanswered, Err(ForwardError::Timeout)));
    assert!(
        !started(server).kept,
        "답을 받지 못한 연결을 다음 질의에 썼습니다"
    );
}

#[test]
/// The next query would read what is left as its own answer.
fn a_connection_with_more_than_the_answer_is_not_kept() {
    for more in [0, 1, 2, usize::MAX] {
        let (sent, all_sent) = channel();
        let server = scripted(move |mut stream, answer| {
            let bytes = [&answer[..], &answer[..more.min(answer.len())]].concat();
            stream.write_all(&bytes).unwrap();
            sent.send(stream).unwrap();
        });
        let mut exchange = started(server);
        let poller = Poller::new().unwrap();
        let unasked = driven_until(&mut exchange, &poller, |exchange| exchange.asked.is_some());
        assert!(unasked.is_none());
        let _open = all_sent.recv_timeout(PATIENCE).unwrap();
        driven(&mut exchange, &poller).expect("답을 받아야 합니다");
        assert_eq!(exchange.reusable, more == 0, "답 뒤에 {more}바이트");
    }
}

/// Whether a DoT connection takes another query after its answer, when `more` comes in a record
/// behind it.
fn reusable_after(more: fn(&mut TlsConnection, &[u8], &mut Vec<u8>)) -> bool {
    let server = scripted_dot(move |mut tls, mut socket, answer| {
        // In one write, so that they arrive together.
        let mut bytes = Vec::new();
        tls.seal(&answer, &mut bytes).unwrap();
        more(&mut tls, &answer, &mut bytes);
        socket.write_all(&bytes).unwrap();
        let _ = socket.read(&mut [0]);
    });
    let path = Path::to(server, Some(Encryption::Dot));
    let request = query("zone.example");
    let mut exchange = ConnectionExchange::request(path, &request, PATIENCE).unwrap();
    driven(&mut exchange, &Poller::new().unwrap()).expect("답을 받아야 합니다");
    exchange.reusable
}

#[test]
fn a_connection_that_ended_with_its_answer_is_not_kept() {
    let kept = reusable_after(|tls, _, bytes| tls.send_close_notify(bytes).unwrap());
    assert!(!kept, "서버가 끝낸 연결을 두었습니다");
}

#[test]
fn a_connection_that_answered_twice_is_not_kept() {
    let kept = reusable_after(|tls, answer, bytes| tls.seal(answer, bytes).unwrap());
    assert!(!kept, "답이 하나 더 온 연결을 두었습니다");
}

#[test]
fn a_doq_exchange_wakes_to_send_its_query_again() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let path = Path::to(silent.local_addr().unwrap(), Some(Encryption::Doq));
    let exchange = ConnectionExchange::request(path, &query("zone.example"), PATIENCE).unwrap();
    assert!(exchange.wake_by() < exchange.until);
}

#[test]
fn a_kept_connection_with_half_a_record_takes_no_query() {
    let (go, gone) = channel::<()>();
    let server = scripted_dot(move |mut tls, mut socket, answer| {
        let mut bytes = Vec::new();
        tls.seal(&answer, &mut bytes).unwrap();
        socket.write_all(&bytes).unwrap();
        gone.recv().unwrap();
        // The start of a record header.
        socket.write_all(&[23, 3, 3]).unwrap();
        let _ = gone.recv();
    });
    let path = Path::to(server, Some(Encryption::Dot));
    ask_over(path, PATIENCE).expect("답을 받아야 합니다");
    let mut conn = pool().take(&path).expect("답한 연결을 두지 않았습니다");
    assert!(conn.still_open(&path));
    go.send(()).unwrap();
    assert!(poll::any_ready([conn.polled()], PATIENCE).unwrap());
    assert!(!conn.still_open(&path));
}

#[test]
fn a_new_connection_is_asked_in_the_place_of_the_kept_one() {
    let (tcp, _) = spawn_tcp_answerer(AfterAnswer::Ignore);
    let dot = dot_upstream(ANSWER, Script::FirstOnly);
    let poller = Poller::new().unwrap();
    let request = query("zone.example");
    for (server, encryption) in [(tcp, None), (dot.addr, Some(Encryption::Dot))] {
        let path = Path::to(server, encryption);
        ask_over(path, PATIENCE).expect("첫 질의");
        let mut exchange = ConnectionExchange::request(path, &request, PATIENCE).unwrap();
        assert!(exchange.kept && exchange.handshake.is_none());
        let kept = handle(exchange.conn.polled().0);
        driven(&mut exchange, &poller).expect("새 연결로 물어야 합니다");
        assert!(!exchange.kept);
        assert!(!exchange.waits_on(kept));
        assert_eq!(exchange.handshake.is_some(), encryption.is_some());
    }
}

#[test]
fn only_a_tcp_connection_tells_its_round_trip() {
    let (server, _) = spawn_tcp_answerer(AfterAnswer::AnswerAgain);
    let poller = Poller::new().unwrap();
    let mut exchange = started(server);
    driven(&mut exchange, &poller).unwrap();
    assert!(exchange.rtt().is_some_and(|rtt| rtt > Duration::ZERO));

    let upstream = dot_upstream(ANSWER, Script::Each);
    let route = EncryptedRoute {
        endpoint: upstream.addr,
        encryption: Encryption::Dot,
    };
    let request = query("zone.example");
    let mut exchange = ConnectionExchange::encrypted(route, &request, PATIENCE).unwrap();
    driven(&mut exchange, &poller).unwrap();
    assert_eq!(exchange.rtt(), None);
}

#[test]
fn an_exchange_that_waits_takes_no_more_than_it_weighs() {
    // What Linux keeps for the socket.
    const KERNEL: usize = 4 << 10;
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let (tcp, udp) = (tcp.local_addr().unwrap(), udp.local_addr().unwrap());
    let poller = Poller::new().unwrap();
    let request = query("zone.example");
    for (server, encryption, weight) in [
        (tcp, None, 1),
        (tcp, Some(Encryption::Dot), HANDSHAKE_WEIGHT),
        (udp, Some(Encryption::Doq), HANDSHAKE_WEIGHT),
    ] {
        let path = Path::to(server, encryption);
        let waiting = || {
            let mut exchange = ConnectionExchange::request(path, &request, PATIENCE).unwrap();
            let connected = |exchange: &ConnectionExchange| match &exchange.conn {
                Conn::Stream(stream) => stream.rtt() > Duration::ZERO,
                Conn::Doq { .. } => true,
            };
            assert!(driven_until(&mut exchange, &poller, connected).is_none());
            assert_eq!(exchange.handshake.is_some(), encryption.is_some());
            assert_eq!(
                exchange.conn.polled().1,
                Interest::Read,
                "보내다 말았습니다"
            );
            exchange
        };
        // The first leaves behind what the thread keeps.
        drop(waiting());
        let takes = size_of::<ConnectionExchange>() + test_alloc::kept(waiting);
        assert!(
            takes + KERNEL <= weight * EXCHANGE_BYTES,
            "{encryption:?} 교환이 {takes}바이트를 쥡니다"
        );
    }
}

#[test]
fn handshakes_stop_where_their_memory_does() {
    static FOR_THREE: Pool = Pool::new(|| 6 * HANDSHAKE_WEIGHT);
    static HANDSHAKES: Handshakes = Handshakes {
        under_way: Places::new(),
        room: Room::of(&FOR_THREE),
    };
    for _ in 0..3 {
        let handshakes: Vec<_> = std::iter::from_fn(|| HANDSHAKES.start()).collect();
        assert_eq!(handshakes.len(), 3);
    }
    let left = Room::of(&FOR_THREE).fits(2 * HANDSHAKE_WEIGHT);
    assert!(left, "끝난 핸드셰이크의 메모리를 돌려주지 않았습니다");
}

#[test]
/// The pool counts a connection as this much here and as much in the kernel.
fn a_connection_at_rest_takes_no_more_than_the_pool_counts() {
    let (tcp, _) = spawn_tcp_answerer(AfterAnswer::AnswerAgain);
    let dot = dot_upstream(ANSWER, Script::Each);
    let doq = quic_upstream(b"doq", "unrelated.test", |query, _| {
        Act::Answer(answer_for(query, ANSWER))
    });
    for (server, encryption) in [
        (tcp, None),
        (dot.addr, Some(Encryption::Dot)),
        (doq.addr, Some(Encryption::Doq)),
    ] {
        let path = Path::to(server, encryption);
        for _ in 0..3 {
            ask_over(path, PATIENCE).expect("답을 받아야 합니다");
        }
        let mut conn = pool().take(&path).expect("답한 연결을 두지 않았습니다");
        match &mut conn {
            Conn::Stream(stream) => {
                let ticket = stream.tls_mut().and_then(TlsConnection::take_session);
                assert!(ticket.is_none(), "쓰지 않을 티켓을 쥐고 있습니다");
            }
            Conn::Doq { resumable, .. } => assert!(*resumable, "받은 티켓을 잊었습니다"),
        }
        let held = test_alloc::held();
        drop(conn);
        let freed = usize::try_from(held - test_alloc::held()).unwrap();
        let takes = size_of::<Conn>() + freed;
        assert!(
            takes <= CONNECTION_BYTES,
            "쉬는 {encryption:?} 연결이 {takes}바이트를 쥡니다"
        );
    }
}
