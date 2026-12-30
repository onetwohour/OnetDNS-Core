use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::sync::atomic::Ordering;
use std::thread;

use onetdns_core::admission::CONNECTION_BYTES;
use onetdns_core::tcp::DRAIN_LIMIT;
use onetdns_core::test_sockets::udp_server;
use onetdns_proto::{RData, RecordType};
use onetdns_runtime::stream::{StreamListener, TestSession};
use onetdns_security::IpAcl;
use onetdns_tls::{client_handshake, ClientConfig};

use super::*;
use crate::native::NativeServer;
use crate::testing::{answer_for, error_count, upstream_answering, wait_until};
use crate::transport::dot::Dot;
use crate::transport::testing::{
    certificate, client_config, connect, counting, framed, handler, handler_with, listen,
    memory_per_connection, session_with, tls_service, Taking, TlsClient, ANSWER, LONGER_SECRETS,
};

fn serve() -> StreamListener {
    listen(Dot, handler())
}

fn counted(stage: &str) -> u64 {
    error_count("dot", stage)
}

/// Resting for 300 ms closes a connection.
fn impatient() -> Arc<NativeServer> {
    let handler = handler();
    let mut features = (*handler.features.load()).clone();
    features.tcp_keepalive_100ms = Some(3);
    handler.features.store(Arc::new(features));
    handler
}

/// A session past its handshake, its client, and the lane that answers it.
fn met() -> (TestSession, TlsConnection, Arc<Taking>) {
    let lane = Arc::new(Taking::default());
    let mut session = session_with(certificate(), Dot, lane.clone());
    session.queries.move_to(3);
    let client = client_handshake(&mut session, client_config()).unwrap();
    (session, client, lane)
}

fn sealed(client: &mut TlsConnection, data: &[u8]) -> Vec<u8> {
    let mut records = Vec::new();
    client.seal(data, &mut records).unwrap();
    records
}

/// The ids of the answers in the session's output.
fn answered(session: &mut TestSession, client: &mut TlsConnection) -> Vec<u8> {
    let mut data = Vec::new();
    while !session.out.is_empty() {
        data.extend(client.read_app(session).unwrap());
    }
    let mut ids = Vec::new();
    let mut rest = &data[..];
    while let Some((len, message)) = rest.split_first_chunk() {
        ids.push(message[1]);
        rest = &message[usize::from(u16::from_be_bytes(*len))..];
    }
    ids
}

#[test]
fn a_handshake_waits_for_its_turn_and_each_flight_has_its_own_time() {
    let mut session = session_with(certificate(), Dot, handler());
    session.queries.turn = false;
    assert!(client_handshake(&mut session, client_config()).is_err());
    assert_eq!((session.next, session.out.len()), (Next::Handshake, 0));
    let by = session.queries.at(0) + MESSAGE_DEADLINE;
    assert_eq!(session.session.deadline(), Some(by));
    session.queries.turn = true;
    session.queries.move_to(5);
    session.receive(b"");
    assert!(!session.out.is_empty());
    let by = session.queries.at(5) + MESSAGE_DEADLINE;
    assert_eq!(session.session.deadline(), Some(by));

    let (session, ..) = met();
    assert_eq!(session.session.deadline(), None);
    assert_eq!(session.queries.idle(), (false, session.queries.at(3)));
}

#[test]
fn a_record_has_until_its_deadline_to_be_whole() {
    let (mut session, mut client, lane) = met();
    lane.room.store(1, Ordering::Relaxed);
    let record = sealed(&mut client, &framed(1, "a.test", RecordType::A));
    session.queries.move_to(4);
    session.receive(&record[..7]);
    let by = session.queries.at(4) + MESSAGE_DEADLINE;
    assert_eq!(session.session.deadline(), Some(by));
    session.queries.move_to(5);
    session.receive(&record[7..]);
    assert_eq!(session.session.deadline(), None);
    assert_eq!(answered(&mut session, &mut client), [1]);
}

#[test]
fn queries_without_room_wait_in_their_order() {
    let (mut session, mut client, lane) = met();
    let three = [1, 2, 3].map(|id| framed(id, "a.test", RecordType::A));
    let mut records = sealed(&mut client, &three.concat());
    let last = sealed(&mut client, &framed(4, "a.test", RecordType::A));
    records.extend_from_slice(&last[..7]);
    assert_eq!(session.receive(&records), Next::Room);
    assert!(session.session.held() > 0);
    session.queries.move_to(5);
    lane.room.store(1, Ordering::Relaxed);
    assert_eq!(session.receive(b""), Next::Room);
    assert_eq!(answered(&mut session, &mut client), [1]);
    lane.room.store(9, Ordering::Relaxed);
    assert_eq!(session.receive(b""), Next::Input);
    assert_eq!(answered(&mut session, &mut client), [2, 3]);
    assert_eq!(session.session.held(), 0);
    let by = session.queries.at(5) + MESSAGE_DEADLINE;
    assert_eq!(session.session.deadline(), Some(by));
    session.receive(&last[7..]);
    assert_eq!(answered(&mut session, &mut client), [4]);
}

#[test]
fn each_record_is_answered_in_a_record_of_its_own() {
    let (mut session, mut client, lane) = met();
    lane.room.store(3, Ordering::Relaxed);
    let query = |id| framed(id, "a.test", RecordType::A);
    let mut records = sealed(&mut client, &query(1));
    records.extend(sealed(&mut client, &[query(2), query(3)].concat()));
    session.receive(&records);
    for queries in [1, 2] {
        let answers = client.read_app(&mut session).unwrap();
        assert_eq!(answers.len(), queries * query(1).len());
    }
}

#[test]
fn a_session_that_has_ended_waits_for_nothing() {
    let _alone = counting();
    let (mut session, mut client, _) = met();
    session.receive(&sealed(&mut client, &[0]));
    client.send_close_notify(&mut session).unwrap();
    assert_eq!(session.next, Next::End);
    assert_eq!(session.session.deadline(), None);

    let mut session = session_with(certificate(), Dot, handler());
    assert_eq!(session.receive(&[23, 3, 3, 0, 1, 0]), Next::End);
    assert_eq!(session.session.deadline(), None);
}

/// Repeats each piece of input, and reads no more until it is answered.
struct Echo;

impl Session for Echo {
    fn receive(&mut self, input: &mut [u8], _: &mut Queries<'_>, out: &mut Vec<u8>) -> Received {
        out.extend_from_slice(input);
        let (used, next) = (input.len(), Next::End);
        Received { used, next }
    }

    fn answer(&mut self, _: u32, _: &[u8], _: &mut Vec<u8>) -> Option<Next> {
        Some(Next::Input)
    }

    fn deadline(&self) -> Option<Instant> {
        None
    }
}

struct Echoes;

impl Protocol for Echoes {
    type Session = Echo;

    const NAME: &'static str = "echo";

    fn ignores(&self, _: IpAddr) -> bool {
        false
    }

    fn start(self: &Arc<Self>, _: SocketAddr, _: &TlsConnection) -> Echo {
        Echo
    }
}

#[test]
fn what_comes_while_a_session_waits_for_its_answer_has_no_deadline() {
    let mut session = session_with(certificate(), |_| Echoes, handler());
    let mut client = client_handshake(&mut session, client_config()).unwrap();
    let records = [b"a", b"b"].map(|data| sealed(&mut client, data)).concat();
    assert_eq!(session.receive(&records), Next::End);
    assert_eq!(client.read_app(&mut session).unwrap(), b"a");
    session.queries.move_to(60);
    let next = session.session.answer(0, b"", &mut session.out);
    assert_eq!(next, Some(Next::Input));
    assert_eq!(session.session.deadline(), None);
    session.receive(b"");
    assert_eq!(client.read_app(&mut session).unwrap(), b"b");
}

#[test]
fn a_connection_fits_its_place_whatever_its_hello_holds() {
    let config = ClientConfig {
        server_name: "a".repeat(253),
        alpn: (0..40).map(|protocol| vec![protocol; 255]).collect(),
        ..client_config()
    };
    let mut tls13 = Vec::new();
    TlsHandshake::client(config.clone(), &mut tls13).unwrap();
    let mut tls12 = tls13.clone();
    let versions = [0, 43, 0, 5, 4, 3, 4, 3, 3];
    let mut extensions = tls12.windows(versions.len());
    let at = extensions.position(|bytes| bytes == versions).unwrap();
    tls12[at] = 0xfe;
    let service = || tls_service(certificate(), Dot, handler());
    let waiting = |hello: &[u8]| {
        memory_per_connection(service(), |mut stream| {
            stream.write_all(hello).unwrap();
            assert_eq!(stream.peek(&mut [0]).unwrap(), 1);
            stream
        })
    };
    let answered = memory_per_connection(service(), |stream| {
        let mut client = TlsClient::over(stream, config.clone());
        client.ask(1, "a.test");
        client
    });
    for (case, bytes) in [
        ("TLS 1.3 핸드셰이크", waiting(&tls13)),
        ("TLS 1.2 핸드셰이크", waiting(&tls12)),
        ("질의 뒤", answered),
    ] {
        let bytes = bytes + LONGER_SECRETS;
        assert!(bytes <= CONNECTION_BYTES, "{case}: {bytes}바이트");
    }
}

#[test]
fn stopping_does_not_wait_for_a_handshake_that_never_comes() {
    let mut listener = serve();
    let _silent = connect(listener.addr());
    let mut begun = connect(listener.addr());
    begun.write_all(&[22, 3]).unwrap();
    thread::sleep(Duration::from_millis(100));
    let started = Instant::now();
    listener.stop_reading();
    assert!(started.elapsed() < Duration::from_secs(1));
    listener.drain();
    assert!(started.elapsed() < DRAIN_LIMIT + Duration::from_secs(1));
}

/// Common clients such as dig close without close_notify.
#[test]
fn a_client_that_leaves_between_messages_is_no_error() {
    let _alone = counting();
    let listener = serve();
    let before = counted("connection");
    for notifies in [true, false] {
        let mut client = TlsClient::of(&listener);
        client.ask(1, "blocked.test");
        if notifies {
            client.tls.send_close_notify(&mut client.stream).unwrap();
        }
        client.stream.shutdown(Shutdown::Write).unwrap();
        client.assert_closed_with_notice();
        assert_eq!(counted("connection"), before, "close_notify {notifies}");
    }
}

#[test]
fn input_cut_short_is_an_error() {
    let _alone = counting();
    let listener = serve();
    let query = framed(1, "blocked.test", RecordType::A);
    let and_more = [&query[..], &[0]].concat();
    let cuts: [(&str, &[u8], usize); 4] = [
        ("길이 일부", &[0], 0),
        ("메시지 일부", &query[..9], 0),
        ("다음 메시지 일부", &and_more, 0),
        ("레코드 일부", &query, 1),
    ];
    for (case, data, missing) in cuts {
        for notifies in [true, false] {
            let before = counted("connection");
            let mut client = TlsClient::of(&listener);
            let mut records = client.sealed(data);
            records.truncate(records.len() - missing);
            client.send_raw(&records);
            if notifies && missing == 0 {
                client.tls.send_close_notify(&mut client.stream).unwrap();
            }
            client.stream.shutdown(Shutdown::Write).unwrap();
            wait_until("끊긴 입력을 오류로 세지 않았습니다", || {
                counted("connection") > before
            });
            assert_eq!(counted("connection"), before + 1, "{case}");
        }
    }

    let before = counted("tls_handshake");
    let mut client = connect(listener.addr());
    client.write_all(&[22, 3, 1]).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    assert_eq!(client.read(&mut [0; 1]).unwrap(), 0);
    assert!(counted("tls_handshake") > before);
}

#[test]
fn a_connection_rests_as_long_as_the_server_advertises() {
    let _alone = counting();
    let listener = listen(Dot, impatient());
    let before = counted("connection");
    let mut client = TlsClient::of(&listener);
    client.ask(1, "blocked.test");
    let answered = Instant::now();
    client.assert_closed_with_notice();
    let lasted = answered.elapsed();
    assert!(
        lasted >= Duration::from_millis(250) && lasted < Duration::from_secs(5),
        "알린 유휴 한도가 300ms 인데 {lasted:?} 동안 열려 있었습니다"
    );
    assert_eq!(counted("connection"), before);
}

#[test]
fn stopping_closes_open_connections_with_close_notify() {
    let _alone = counting();
    let mut listener = serve();
    let before = counted("connection");
    let mut resting = TlsClient::of(&listener);
    resting.ask(1, "blocked.test");
    let mut halfway = TlsClient::of(&listener);
    halfway.send(&[0]);
    thread::sleep(Duration::from_millis(100));
    listener.stop_reading();
    resting.ask(2, "blocked.test");
    resting.assert_closed_with_notice();
    halfway.assert_closed_with_notice();
    listener.drain();
    assert_eq!(counted("connection"), before);
}

/// Whether the handshake finished, and how many bytes the server sent.
fn handshake_under(acl: IpAcl) -> (bool, usize) {
    let listener = listen(Dot, handler_with(acl, upstream_answering(ANSWER)));
    let mut stream = Tally(connect(listener.addr()), 0);
    let finished = client_handshake(&mut stream, client_config()).is_ok();
    (finished, stream.1)
}

struct Tally(std::net::TcpStream, usize);

impl Read for Tally {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let count = self.0.read(buf)?;
        self.1 += count;
        Ok(count)
    }
}

impl Write for Tally {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// A single ServerHello or alert would reveal a server at that address.
#[test]
fn listed_clients_are_dropped_before_the_handshake() {
    let (finished, received) = handshake_under(IpAcl::allow_all());
    assert!(finished && received > 0);
    let listed = vec!["127.0.0.0/8".parse().unwrap()];
    let refused = handshake_under(IpAcl::allow_all().with_drop(listed));
    assert_eq!(refused, (false, 0));
}

#[test]
fn input_may_come_a_byte_at_a_time() {
    struct Dribble(std::net::TcpStream);

    impl Read for Dribble {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for Dribble {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.write(&buf[..buf.len().min(1)])
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let listener = serve();
    let mut stream = Dribble(connect(listener.addr()));
    let mut tls = client_handshake(&mut stream, client_config()).unwrap();
    for id in [1, 2] {
        let query = framed(id, "blocked.test", RecordType::A);
        for part in query.chunks(5) {
            tls.write_app(&mut stream, part).unwrap();
        }
        let answer = tls.read_app(&mut stream).unwrap();
        assert_eq!(answer[2..4], id.to_be_bytes());
    }
}

#[test]
fn queries_sent_together_are_all_answered() {
    const QUERIES: u16 = 3000;
    let listener = serve();
    let mut client = TlsClient::of(&listener);
    let queries: Vec<u8> = (0..QUERIES)
        .flat_map(|id| framed(id, "blocked.test", RecordType::A))
        .collect();
    let records = client.sealed(&queries);
    let mut sender = client.stream.try_clone().unwrap();
    let sending = thread::spawn(move || sender.write_all(&records).unwrap());
    let mut left: HashSet<u16> = (0..QUERIES).collect();
    while !left.is_empty() {
        assert!(left.remove(&client.message().unwrap().header.id));
    }
    sending.join().unwrap();
}

#[test]
fn misses_sent_together_are_all_answered() {
    const QUERIES: u16 = 300;
    let listener = serve();
    let mut client = TlsClient::of(&listener);
    let queries: Vec<u8> = (0..QUERIES)
        .flat_map(|id| framed(id, &format!("q{id}.allowed.test"), RecordType::A))
        .collect();
    client.send(&queries);
    let mut left: HashSet<u16> = (0..QUERIES).collect();
    while !left.is_empty() {
        let answer = client.message().unwrap();
        assert_eq!(answer.answers[0].rdata, RData::A(ANSWER));
        assert!(left.remove(&answer.header.id));
    }
}

#[test]
fn a_client_that_said_goodbye_still_gets_its_answers() {
    let upstream = udp_server(([127, 0, 0, 1], 0), |request| {
        thread::sleep(Duration::from_millis(200));
        answer_for(request, RData::A(ANSWER))
    });
    let listener = listen(Dot, handler_with(IpAcl::allow_all(), upstream));
    let mut client = TlsClient::of(&listener);
    client.send(&framed(5, "slow.test", RecordType::A));
    client.tls.send_close_notify(&mut client.stream).unwrap();
    assert_eq!(client.message().unwrap().header.id, 5);
    client.assert_closed_with_notice();
}

#[test]
fn a_record_that_does_not_open_is_answered_with_an_alert() {
    let _alone = counting();
    let listener = serve();
    let before = counted("connection");
    let mut client = TlsClient::of(&listener);
    client.ask(1, "blocked.test");
    let mut records = client.sealed(&framed(2, "blocked.test", RecordType::A));
    records[5] ^= 1;
    client.send_raw(&records);
    let bad_record_mac = TlsError::PeerAlert {
        level: 2,
        description: 20,
    };
    assert_eq!(client.take(1), Err(bad_record_mac));
    assert_eq!(counted("connection"), before + 1);
}

#[test]
fn a_hello_that_makes_no_sense_is_answered_with_an_alert() {
    let listener = serve();
    let inputs: [&[u8]; 2] = [&[23, 3, 3, 0, 1, 0], &[22, 3, 1, 0xff, 0xff]];
    for input in inputs {
        let before = counted("tls_handshake");
        let mut client = connect(listener.addr());
        client.write_all(input).unwrap();
        let mut received = Vec::new();
        let _ = client.read_to_end(&mut received);
        assert_eq!(received[..6], [21, 3, 3, 0, 2, 2], "{input:?}");
        assert!(counted("tls_handshake") > before);
    }
}

#[test]
fn clients_that_come_together_all_get_through() {
    let listener = serve();
    thread::scope(|scope| {
        for id in 0..16 {
            let addr = listener.addr();
            scope.spawn(move || TlsClient::with(addr, client_config()).ask(id, "blocked.test"));
        }
    });
}
