use super::*;

use std::collections::{HashSet, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread::ThreadId;

use onetdns_core::admission::{Socket, CONNECTION_BYTES};
use onetdns_core::poll::Poller;
use onetdns_core::tcp::DRAIN_LIMIT;
use onetdns_core::test_time::{wait_until, WAIT};
use onetdns_core::IpNet;
use onetdns_proto::wire::MAX_DNS_WIRE_LEN;
use onetdns_proto::{Message, Writer};

use super::inbox::Accepted;
use crate::testing::{
    echo, error_count, framed, id, loopback_client, query_wire, response_to, seen, unparsable,
    v2_ipv4, Commands, EchoA, Finish, Rounds, Script, Slow, Spot, LOOPBACK,
};
use crate::{Lane, LaneDisposition, RequestCtx, Transport, SERVER_UDP_MAX};

fn config(loops: usize) -> StreamConfig {
    StreamConfig {
        loops,
        pin_cores: false,
        ..Default::default()
    }
}

fn start(handler: Arc<dyn Handler>, loops: usize) -> Streams {
    Streams::start(handler, &config(loops)).unwrap()
}

/// Lets a connection rest longer than a client waits, so one closed sooner has not rested.
struct Patient(PlainDns);

impl Service for Patient {
    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn idle_timeout(&self) -> Duration {
        2 * WAIT
    }

    fn open(&self, peer: SocketAddr) -> Option<Box<dyn Session>> {
        self.0.open(peer)
    }
}

fn listen(streams: &Streams, service: impl Service) -> StreamListener {
    let socket = TcpListener::bind(LOOPBACK).unwrap();
    streams.listen(vec![socket], service).unwrap()
}

fn serve(handler: Arc<dyn Handler>) -> StreamListener {
    listen(&start(handler, 1), Patient(PlainDns::new(None)))
}

fn deal_late(streams: &Streams, listener: Arc<Listener>, service: impl Service) -> Client {
    let socket = TcpListener::bind(LOOPBACK).unwrap();
    let client = Client::to(socket.local_addr().unwrap());
    let (stream, peer) = socket.accept().unwrap();
    stream.set_nonblocking(true).unwrap();
    let accepted = Accepted {
        stream,
        peer,
        place: limiter(1).try_acquire(Socket::Own).unwrap(),
        listener,
    };
    streams.0.inboxes[0].post(Event::Connection(accepted, Arc::new(service)));
    client
}

fn limiter(max: usize) -> Arc<ConnectionLimiter> {
    Arc::new(ConnectionLimiter::new(move || max, || usize::MAX))
}

struct Client(TcpStream);

impl Client {
    fn of(listener: &StreamListener) -> Self {
        Self::to(listener.addr())
    }

    fn to(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).unwrap();
        stream.set_nodelay(true).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        Self(stream)
    }

    fn send(&mut self, bytes: &[u8]) {
        let _ = self.0.write_all(bytes);
    }

    fn ask(&mut self, ids: impl IntoIterator<Item = u16>, name: &str) {
        let queries = ids.into_iter().map(|id| framed(&query_wire(id, name)));
        self.send(&queries.collect::<Vec<_>>().concat());
    }

    fn message(&mut self) -> Option<Vec<u8>> {
        let mut len = [0; 2];
        self.0.read_exact(&mut len).ok()?;
        let mut message = vec![0; usize::from(u16::from_be_bytes(len))];
        self.0.read_exact(&mut message).ok()?;
        Some(message)
    }

    fn answered(&mut self) -> Option<u16> {
        let answer = self.message()?;
        assert!(answer[2] & 0x80 != 0, "응답 비트가 꺼져 있습니다");
        Some(id(&answer))
    }

    fn asked(&mut self, id: u16) -> bool {
        self.ask([id], "hit.example");
        self.answered() == Some(id)
    }

    /// A connection closed with input unread is reset.
    fn closed(&mut self) -> bool {
        match self.0.read(&mut [0; 1]) {
            Ok(read) => read == 0,
            Err(error) => matches!(
                error.kind(),
                ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
            ),
        }
    }
}

mod messages {
    use super::*;

    #[test]
    fn tcp_roundtrip() {
        let listener = serve(Arc::new(EchoA::default()));
        let mut client = Client::of(&listener);
        for id in [7, 8] {
            client.ask([id], "b.example.com");
            let answer = Message::parse(&client.message().unwrap()).unwrap();
            assert_eq!(answer.header.id, id);
            assert_eq!(answer.answers.len(), 1);
        }
    }

    #[test]
    fn a_lane_hears_which_transport_asks_and_how_long_an_answer_it_takes() {
        let listener = serve(Arc::new(Spot(|packet, ctx, out| {
            assert_eq!(ctx.transport, Transport::Do53Tcp);
            assert_eq!(out.limit(), MAX_DNS_WIRE_LEN);
            echo(packet, out)
        })));
        assert!(Client::of(&listener).asked(1));
    }

    #[test]
    fn a_datagram_before_it_does_not_shorten_an_answer_over_a_stream() {
        let handler = Arc::new(Spot(|packet, _, out| {
            let longest = out.limit() as u16;
            echo(packet, out);
            out.buf[..2].copy_from_slice(&longest.to_be_bytes());
            LaneDisposition::Respond
        }));
        let streams = start(handler, 1);
        let listener = listen(&streams, Patient(PlainDns::new(None)));
        let socket = onetdns_core::udp::bind(LOOPBACK).unwrap();
        let datagrams = streams.listen_queries(vec![socket], PlainUdp).unwrap();
        let (mut stream, client) = (Client::of(&listener), loopback_client());
        for _ in 0..2 {
            let query = query_wire(1, "a.example");
            client.send_to(&query, datagrams.addr()).unwrap();
            let mut answer = [0; 512];
            client.recv_from(&mut answer).unwrap();
            assert_eq!(usize::from(id(&answer)), SERVER_UDP_MAX);
            stream.ask([1], "a.example");
            assert_eq!(stream.answered().map(usize::from), Some(MAX_DNS_WIRE_LEN));
        }
    }

    #[test]
    fn the_longest_message_arrives_over_many_reads() {
        let listener = serve(Arc::new(Spot::ECHO));
        let mut client = Client::of(&listener);
        let mut packet = query_wire(1, "long.example");
        packet.resize(MAX_DNS_WIRE_LEN, 7);
        client.send(&framed(&packet));
        packet[2] |= 0x80;
        assert_eq!(client.message(), Some(packet));
    }

    #[test]
    fn tcp_closes_on_unsolicited_dns_response_without_calling_handler() {
        let handler = Arc::new(EchoA::default());
        let listener = serve(handler.clone());
        let mut response = query_wire(1, "loop.example");
        response[2] |= 0x80;
        let short = error_count("do53-tcp", "dns_short_message");
        for packet in [response, vec![0; 11], Vec::new()] {
            let mut client = Client::of(&listener);
            client.send(&framed(&packet));
            assert!(client.closed(), "{}바이트", packet.len());
        }
        assert_eq!(handler.asked.load(Ordering::SeqCst), 0);
        assert!(error_count("do53-tcp", "dns_short_message") >= short + 2);
    }

    #[test]
    fn a_malformed_message_does_not_end_the_tcp_connection() {
        let listener = serve(Arc::new(Spot::ECHO));
        let mut client = Client::of(&listener);
        client.send(&framed(&unparsable(1)));
        assert_eq!(client.answered(), Some(1));
        assert!(client.asked(2));

        let listener = serve(Arc::new(EchoA::default()));
        let mut client = Client::of(&listener);
        client.send(&framed(&unparsable(1)));
        assert!(
            client.closed(),
            "답하지 않기로 한 메시지 뒤에 연결을 두었습니다"
        );
    }

    #[test]
    fn a_query_that_gets_no_answer_closes_its_connection() {
        let handlers: [(&str, Arc<dyn Handler>); 5] = [
            ("panic", Arc::new(Spot(|_, _, _| panic!("crafted query")))),
            ("at once", Arc::new(Spot::SILENT)),
            ("later", Arc::new(Script::new(Finish::Drop))),
            ("cut", Arc::new(Transfer(Vec::new(), false))),
            ("empty", Arc::new(Transfer(Vec::new(), true))),
        ];
        for (name, handler) in handlers {
            let listener = serve(handler);
            let mut client = Client::of(&listener);
            client.ask([1], "refused.example");
            assert!(client.closed(), "{name}");
        }
    }

    struct Transfer(Vec<&'static [u8]>, bool);

    impl Handler for Transfer {
        fn lane<'a>(&'a self, _: &'a Poller) -> Box<dyn Lane + 'a> {
            Box::new(EachQuery(|_: &[u8], _: &RequestCtx<'_>, _: &mut Writer| {
                LaneDisposition::Transfer
            }))
        }

        fn transfer(
            &self,
            _: &[u8],
            _: &RequestCtx<'_>,
            _: Instant,
            _: &mut Writer,
            emit: &mut dyn FnMut(&[u8]) -> bool,
        ) -> bool {
            self.0.iter().all(|message| emit(message)) && self.1
        }
    }

    #[test]
    fn a_transfer_sends_its_messages_in_order_and_leaves_the_connection_open() {
        let messages: [&[u8]; 3] = [b"first", b"second", b"last"];
        let listener = serve(Arc::new(Transfer(messages.into(), true)));
        let mut client = Client::of(&listener);
        for id in [1, 2] {
            client.ask([id], "transfer.example");
            for message in messages {
                assert_eq!(client.message().as_deref(), Some(message));
            }
        }
    }

    #[test]
    fn every_open_connection_is_answered_while_the_others_stay_open() {
        let listener = serve(Arc::new(EchoA::default()));
        let mut clients: Vec<_> = (0..64).map(|_| Client::of(&listener)).collect();
        for (id, client) in (0..).zip(&mut clients) {
            client.ask([id], "open.example");
        }
        for (id, client) in (0..).zip(&mut clients) {
            assert_eq!(client.answered(), Some(id));
        }
    }

    #[test]
    fn a_slow_query_holds_up_no_other_on_its_connection() {
        let handler = Arc::new(Slow::default());
        let listener = serve(handler.clone());
        let mut client = Client::of(&listener);
        client.ask([1], "slow.example");
        assert!(client.asked(2), "느린 질의가 다음 질의를 막았습니다");
        handler.open();
        assert_eq!(client.answered(), Some(1));
    }

    #[test]
    fn a_client_that_closed_its_half_still_gets_its_answers() {
        let handler = Arc::new(Slow::default());
        let listener = serve(handler.clone());
        let mut client = Client::of(&listener);
        client.ask([1], "slow.example");
        client.0.shutdown(Shutdown::Write).unwrap();
        wait_until("질의를 풀지 않았습니다", || {
            handler.entered.load(Ordering::SeqCst) == 1
        });
        std::thread::sleep(Duration::from_millis(50));
        handler.open();
        assert_eq!(client.answered(), Some(1));
        assert!(client.closed());
    }

    #[derive(Default)]
    struct Long {
        asked: AtomicUsize,
    }

    impl Handler for Long {
        fn lane<'a>(&'a self, _: &'a Poller) -> Box<dyn Lane + 'a> {
            Box::new(EachQuery(
                move |packet: &[u8], _: &RequestCtx<'_>, out: &mut Writer| {
                    self.asked.fetch_add(1, Ordering::SeqCst);
                    echo(packet, out);
                    out.push_bytes(&[0; 60_000]);
                    LaneDisposition::Respond
                },
            ))
        }
    }

    #[test]
    fn a_client_that_takes_no_answers_is_read_no_further() {
        const QUERIES: u16 = 1000;
        let handler = Arc::new(Long::default());
        let listener = serve(handler.clone());
        let mut client = Client::of(&listener);
        client.ask(0..QUERIES, "long.example");
        let mut asked = 0;
        loop {
            std::thread::sleep(Duration::from_millis(100));
            let before = std::mem::replace(&mut asked, handler.asked.load(Ordering::SeqCst));
            if asked > 0 && asked == before {
                break;
            }
        }
        assert!(
            asked < usize::from(QUERIES),
            "답을 받지 않는데 모두 물었습니다"
        );
        for id in 0..QUERIES {
            assert_eq!(client.answered(), Some(id));
        }
    }
}

mod session {
    use super::*;

    fn all(client: &mut Client) -> String {
        let mut bytes = Vec::new();
        client.0.read_to_end(&mut bytes).unwrap();
        String::from_utf8(bytes).unwrap()
    }

    fn take(client: &mut Client, count: usize) -> Vec<u8> {
        let mut bytes = vec![0; count];
        client.0.read_exact(&mut bytes).unwrap();
        bytes
    }

    #[test]
    fn each_round_goes_on_with_one_handshake() {
        const EACH: usize = 20;
        let handler = Arc::new(Script::new(Finish::Never));
        let listener = listen(&start(handler.clone(), 1), Commands::default());
        let mut clients = [(); 2].map(|()| Client::of(&listener));
        let rounds = handler.rounds();
        for client in &mut clients {
            client.send(&[b'h'; EACH]);
        }
        for client in &mut clients {
            assert_eq!(take(client, EACH), [b'H'; EACH]);
        }
        assert!(handler.rounds() - rounds >= 2 * EACH);
    }

    #[test]
    fn a_session_hears_why_it_ended_and_has_the_last_word() {
        let service = Commands::default();
        let mut listener = listen(&start(Arc::new(EchoA::default()), 1), service.clone());
        let ended = || service.cuts.lock().unwrap().pop();

        let mut client = Client::of(&listener);
        client.send(b"x");
        assert_eq!(all(&mut client), "bye");
        assert_eq!(ended(), Some(None), "세션이 끝냄");

        let mut client = Client::of(&listener);
        client.0.shutdown(Shutdown::Write).unwrap();
        assert_eq!(all(&mut client), "bye");
        assert_eq!(ended(), Some(Some(ErrorKind::UnexpectedEof)));

        let mut client = Client::of(&listener);
        client.send(b"d");
        assert_eq!(all(&mut client), "bye");
        assert_eq!(ended(), Some(Some(ErrorKind::TimedOut)));

        let mut client = Client::of(&listener);
        client.send(b"h");
        assert_eq!(take(&mut client, 1), b"H");
        listener.drain();
        assert_eq!(all(&mut client), "stopbye");
        assert_eq!(ended(), Some(None), "리스너가 멈춤");
    }

    #[test]
    fn a_connection_rests_as_long_as_its_service_says() {
        let streams = start(Arc::new(EchoA::default()), 1);
        let brief = Commands {
            idle: Duration::from_millis(50),
            ..Default::default()
        };
        let (brief, long) = (
            listen(&streams, brief),
            listen(&streams, Commands::default()),
        );
        let mut stays = Client::of(&long);
        assert_eq!(all(&mut Client::of(&brief)), "bye");
        stays.send(b"h");
        assert_eq!(take(&mut stays, 1), b"H");
    }

    fn promised(service: &Commands, client: &mut Client) -> Promise {
        client.send(b"p");
        let promises = &service.promises;
        wait_until("약속을 받지 못했습니다", || {
            !promises.lock().unwrap().is_empty()
        });
        let promise = promises.lock().unwrap().pop();
        promise.unwrap()
    }

    #[test]
    fn a_promise_answers_its_connection_or_closes_it() {
        let service = Commands::default();
        let listener = listen(&start(Arc::new(EchoA::default()), 1), service.clone());
        let promised = |client: &mut Client| promised(&service, client);
        let mut client = Client::of(&listener);
        promised(&mut client).keep(b"kept".to_vec());
        assert_eq!(take(&mut client, 4), b"kept");
        promised(&mut client).keep(Vec::new());
        assert_eq!(take(&mut client, 4), b"none", "답이 없어도 연결은 이어짐");
        promised(&mut client).keep(b"last".to_vec());
        assert_eq!(all(&mut client), "lastbye", "세션이 더 보낼 수 없음");
        assert_eq!(service.cuts.lock().unwrap().pop(), Some(None));

        let mut client = Client::of(&listener);
        drop(promised(&mut client));
        assert_eq!(all(&mut client), "bye");
    }

    #[test]
    fn a_promise_sends_what_more_follows() {
        let service = Commands::default();
        let listener = listen(&start(Arc::new(EchoA::default()), 1), service.clone());
        let mut client = Client::of(&listener);
        let promise = promised(&service, &mut client);
        let (tell, left) = mpsc::channel();
        for wire in [b"one ", b"two "] {
            let tell = tell.clone();
            promise.send(wire.to_vec(), move || tell.send(()).unwrap());
            assert_eq!(left.recv_timeout(WAIT), Ok(()));
        }
        assert_eq!(take(&mut client, 8), b"one two ");
        promise.keep(b"last".to_vec());
        assert_eq!(all(&mut client), "lastbye");

        let promise = promised(&service, &mut Client::of(&listener));
        wait_until("닫힌 연결에 계속 보냅니다", || {
            let (tell, left) = mpsc::channel();
            promise.send(b"late".to_vec(), move || tell.send(()).unwrap());
            left.recv_timeout(WAIT) == Err(mpsc::RecvTimeoutError::Disconnected)
        });
    }

    #[test]
    fn an_answer_in_parts_goes_on_once_each_has_left() {
        let service = Commands::default();
        let listener = listen(&start(Arc::new(EchoA::default()), 1), service.clone());
        let mut client = Client::of(&listener);
        promised(&service, &mut client).keep(b"parts".to_vec());
        assert_eq!(take(&mut client, 12), b"partpartpart");
        let promise = promised(&service, &mut client);
        client.0.shutdown(Shutdown::Write).unwrap();
        promise.keep(b"parts".to_vec());
        assert_eq!(all(&mut client), "partpartpartbye", "보내기만 닫음");
    }

    #[test]
    fn a_stopped_listener_lets_its_connections_answer_what_they_were_asked() {
        let service = Commands::default();
        let mut listener = listen(&start(Arc::new(EchoA::default()), 1), service.clone());
        let mut resting = Client::of(&listener);
        resting.send(b"h");
        assert_eq!(take(&mut resting, 1), b"H");
        let mut asked = Client::of(&listener);
        let promise = promised(&service, &mut asked);
        let started = Instant::now();
        listener.drain();
        assert!(
            started.elapsed() >= DRAIN_LIMIT,
            "연결을 기다리지 않았습니다"
        );
        assert!(!listener.drained());
        assert_eq!(all(&mut resting), "stopbye");
        assert_eq!(take(&mut asked, 4), b"stop");
        promise.keep(b"parts".to_vec());
        assert_eq!(all(&mut asked), "partpartpartbye");
        wait_until("답한 연결이 닫히지 않았습니다", || {
            listener.drained()
        });
    }

    #[test]
    fn a_connection_cut_at_the_end_has_the_last_word() {
        let service = Commands::default();
        let streams = start(Arc::new(EchoA::default()), 1);
        let listener = listen(&streams, service.clone());
        let [mut resting, mut asked] = [(); 2].map(|()| Client::of(&listener));
        let promise = promised(&service, &mut asked);
        drop(listener);
        let told = std::thread::scope(|scope| {
            let _kept_until_told = promise;
            scope.spawn(|| streams.end(Instant::now()));
            [&mut resting, &mut asked].map(all)
        });
        assert_eq!(told, ["stopbye"; 2]);
        let recorded = error_count(service.name(), "drain");
        assert_eq!(recorded, 1, "답하지 못한 질의를 기록하지 않았습니다");
    }

    #[test]
    fn a_stop_reaches_only_the_connections_of_its_listener() {
        let streams = start(Arc::new(EchoA::default()), 1);
        let [mut stopped, going] = [(); 2].map(|()| listen(&streams, Commands::default()));
        let mut other = Client::of(&going);
        other.send(b"h");
        assert_eq!(take(&mut other, 1), b"H");
        let mut resting = Client::of(&stopped);
        resting.send(b"h");
        assert_eq!(take(&mut resting, 1), b"H");
        stopped.stop_reading();
        assert_eq!(take(&mut resting, 4), b"stop");
        other.send(b"h");
        assert_eq!(take(&mut other, 1), b"H");
    }

    #[test]
    fn a_connection_dealt_out_before_the_stop_hears_of_it() {
        let streams = start(Arc::new(EchoA::default()), 1);
        let mut stopped = listen(&streams, Commands::default());
        let listener = stopped.listener.clone().unwrap();
        stopped.stop_reading();
        let mut client = deal_late(&streams, listener, Commands::default());
        assert_eq!(take(&mut client, 4), b"stop");
    }

    #[test]
    fn a_job_answers_its_connection_or_closes_it() {
        let listener = listen(&start(Arc::new(EchoA::default()), 1), Commands::default());
        let mut client = Client::of(&listener);
        client.send(b"j");
        assert_eq!(take(&mut client, 4), b"done");
        client.send(b"j");
        assert_eq!(take(&mut client, 4), b"done");
        client.send(b"q");
        assert_eq!(all(&mut client), "bye");
    }
}

mod lane {
    use super::*;

    #[test]
    fn an_idle_loop_runs_only_when_it_is_woken() {
        let script = Arc::new(Script::new(Finish::Answer));
        let streams = start(script.clone(), 1);
        streams.wake();
        wait_until("루프가 시작하지 않았습니다", || {
            script.rounds() > 0
        });
        let rounds = script.rounds();
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(script.rounds(), rounds, "할 일이 없는데 깨어났습니다");
        streams.wake();
        wait_until("깨웠는데 루프가 돌지 않았습니다", || {
            script.rounds() > rounds
        });
    }

    #[test]
    fn a_full_lane_lets_the_waiting_connections_in_by_turns() {
        for room in [1, 2] {
            let script = Arc::new(Script::new(Finish::Answer));
            script.room.store(0, Ordering::SeqCst);
            let listener = serve(script.clone());
            let full = |count| {
                wait_until("자리가 없는 질의를 묻지 않았습니다", || {
                    seen(&script.full).len() == count
                });
            };
            let mut greedy = Client::of(&listener);
            greedy.ask(1..=4, "miss.example");
            full(1);
            let mut other = Client::of(&listener);
            other.ask(5..=6, "miss.example");
            full(2);

            script.assert_only_retries();

            script.room.store(room, Ordering::SeqCst);
            assert!(
                Client::of(&listener).asked(9),
                "레인이 가득 차서 바로 답할 수 있는 질의가 기다렸습니다"
            );
            for id in 1..=4 {
                assert_eq!(greedy.answered(), Some(id));
            }
            for id in 5..=6 {
                assert_eq!(other.answered(), Some(id));
            }
            let taken: Vec<_> = seen(&script.taken).iter().map(|(id, _)| *id).collect();
            assert_eq!(taken, [1, 5, 2, 6, 3, 4], "자리 {room}개");
        }
    }

    #[test]
    fn a_waiting_connection_is_let_in_for_as_long_as_there_is_room() {
        const QUERIES: u16 = 10;
        let mut script = Script::new(Finish::Never);
        script.side = Some(onetdns_core::udp::bind(LOOPBACK).unwrap());
        script.room.store(0, Ordering::SeqCst);
        let script = Arc::new(script);
        let listener = serve(script.clone());
        let mut client = Client::of(&listener);
        client.ask(0..QUERIES, "miss.example");
        wait_until("자리가 없는 질의를 묻지 않았습니다", || {
            !seen(&script.full).is_empty()
        });
        script.room.store(QUERIES.into(), Ordering::SeqCst);
        wait_until("자리가 남았는데 질의가 기다립니다", || {
            seen(&script.taken).len() == QUERIES.into()
        });
    }

    #[test]
    fn a_transfer_keeps_the_time_its_query_came() {
        let script = Arc::new(Script::new(Finish::Never));
        script.transfers.store(true, Ordering::SeqCst);
        let listener = serve(script.clone());
        let mut client = Client::of(&listener);
        client.ask([1], "miss.example");
        assert_eq!(client.answered(), Some(1));
        assert!(client.asked(2));
        assert_eq!(seen(&script.sent), seen(&script.passed));
    }

    #[test]
    fn a_panic_closes_only_the_connection_that_caused_it() {
        let script = Arc::new(Script::new(Finish::Never));
        let listener = serve(script.clone());
        let mut client = Client::of(&listener);
        client.ask([1], "miss.example");
        let mut faulting = Client::of(&listener);
        faulting.ask([2], "miss.example");
        faulting.ask([3], "panic.example");
        assert!(faulting.closed());
        let mut next = Client::of(&listener);
        assert!(next.asked(4));

        script.crash.store(true, Ordering::SeqCst);
        wait_until("레인을 돌리지 않았습니다", || {
            !script.crash.load(Ordering::SeqCst)
        });
        script.finish(Finish::Answer);
        assert_eq!(client.answered(), Some(1));
        assert!(
            next.asked(5),
            "닫힌 연결의 답이 그 자리를 이은 연결로 갔습니다"
        );
    }
}

mod limit {
    use super::*;

    fn limited(loops: usize, connections: Arc<ConnectionLimiter>) -> Streams {
        let config = StreamConfig {
            connections,
            ..config(loops)
        };
        Streams::start(Arc::new(EchoA::default()), &config).unwrap()
    }

    fn with_room(loops: usize, max: usize) -> Streams {
        limited(loops, limiter(max))
    }

    #[test]
    fn connections_give_places_back_one_at_a_time() {
        const TCP: usize = 2 * CONNECTION_BYTES;
        static MEMORY: AtomicUsize = AtomicUsize::new(3 * TCP);
        let memory = || MEMORY.load(Ordering::SeqCst);
        let connections = Arc::new(ConnectionLimiter::new(|| usize::MAX, memory));
        let listener = listen(&limited(1, connections), Patient(PlainDns::new(None)));
        let connect = || {
            let mut client = Client::of(&listener);
            assert!(client.asked(1));
            client
        };
        let mut open: VecDeque<_> = (0..3).map(|_| connect()).collect();
        MEMORY.store(TCP, Ordering::SeqCst);
        for closed in [2, 2, 1, 1] {
            open.push_back(connect());
            for mut replaced in open.drain(..closed) {
                assert!(replaced.closed());
            }
            assert!(open.iter_mut().all(|client| client.asked(2)));
        }
    }

    #[test]
    fn a_new_connection_replaces_one_nobody_uses() {
        let listener = listen(&with_room(1, 2), Patient(PlainDns::new(None)));
        let mut used = Client::of(&listener);
        assert!(used.asked(1));
        let mut silent = Client::of(&listener);
        let limited = error_count("do53-tcp", "connection_limit");
        let mut new = Client::of(&listener);
        assert!(new.asked(2));
        assert!(silent.closed(), "묻지 않은 연결을 남겼습니다");
        assert!(error_count("do53-tcp", "connection_limit") > limited);
        assert!(used.asked(3), "쓰던 연결을 닫았습니다");

        assert!(new.asked(4));
        assert!(Client::of(&listener).asked(5));
        assert!(used.closed(), "모두 쓰는 중이면 먼저 온 연결의 차례입니다");
        assert!(new.asked(6));
    }

    #[test]
    fn a_new_connection_replaces_one_of_the_network_with_the_most() {
        let Ok(socket) = onetdns_core::listen::tcp("[::]:0".parse().unwrap()) else {
            return;
        };
        let port = socket.local_addr().unwrap().port();
        let sockets = vec![socket];
        let listener = with_room(1, 3).listen(sockets, Patient(PlainDns::new(None)));
        let _listener = listener.unwrap();
        let mut alone = Client::to(([0, 0, 0, 0, 0, 0, 0, 1], port).into());
        assert!(alone.asked(1));
        let mut many = [2, 3, 4].map(|id| {
            let mut client = Client::to(([127, 0, 0, 1], port).into());
            assert!(client.asked(id));
            client
        });
        assert!(many[0].closed());
        assert!(alone.asked(5), "하나뿐인 네트워크의 연결을 닫았습니다");
    }

    #[test]
    fn a_replaced_connection_has_the_last_word() {
        let service = Commands::default();
        let listener = listen(&with_room(1, 1), service.clone());
        let mut first = Client::of(&listener);
        first.send(b"h");
        let mut answer = [0; 1];
        first.0.read_exact(&mut answer).unwrap();
        let _second = Client::of(&listener);
        let mut last = String::new();
        first.0.read_to_string(&mut last).unwrap();
        assert_eq!(last, "bye");
        assert_eq!(service.cuts.lock().unwrap().pop(), Some(None));
    }

    #[test]
    fn a_transfer_there_is_no_memory_for_closes_its_connection() {
        let script = Arc::new(Script::new(Finish::Never));
        let connections = limiter(1);
        let config = StreamConfig {
            connections: connections.clone(),
            ..config(1)
        };
        let streams = Streams::start(script.clone(), &config).unwrap();
        let listener = listen(&streams, Patient(PlainDns::new(None)));
        let mut client = Client::of(&listener);
        assert!(client.asked(1));
        script.transfers.store(true, Ordering::SeqCst);
        let shares = [(); 2].map(|()| connections.share());
        assert!(shares[0].resize(0, shares[0].room()));
        assert!(shares[1].resize(0, 1));
        client.ask([2], "miss.example");
        assert!(client.closed());
        assert_eq!(seen(&script.passed).len(), 1);
    }

    #[test]
    fn a_loop_with_nothing_to_replace_refuses() {
        let streams = with_room(2, 1);
        let sockets = [0, 1].map(|_| TcpListener::bind(LOOPBACK).unwrap());
        let addrs = [0, 1].map(|at| sockets[at].local_addr().unwrap());
        let listener = streams.listen(sockets.into(), Patient(PlainDns::new(None)));
        let _listener = listener.unwrap();
        let mut first = Client::to(addrs[0]);
        assert!(first.asked(1));
        let limited = error_count("do53-tcp", "connection_limit");
        assert!(Client::to(addrs[1]).closed());
        assert!(error_count("do53-tcp", "connection_limit") > limited);
        assert!(first.asked(2));
        drop(first);
        wait_until(
            "닫힌 연결이 자리를 돌려주지 않았습니다",
            || Client::to(addrs[1]).asked(3),
        );
    }

    #[test]
    fn what_replaces_a_connection_is_not_dealt_out() {
        let listener = listen(&with_room(2, 2), Patient(PlainDns::new(None)));
        let mut dealt = Client::of(&listener);
        assert!(dealt.asked(1));
        let mut kept = Client::of(&listener);
        assert!(kept.asked(2));
        for id in 3..6 {
            let mut new = Client::of(&listener);
            assert!(new.asked(id), "{id}번째 연결을 받지 않았습니다");
            assert!(kept.closed());
            kept = new;
        }
        assert!(dealt.asked(6));
    }

    struct Idle(Duration);

    impl Handler for Idle {
        fn lane<'a>(&'a self, poller: &'a Poller) -> Box<dyn Lane + 'a> {
            Box::new(Rounds {
                idle: Some(self.0),
                ..Rounds::of(Spot::ECHO.lane(poller))
            })
        }
    }

    #[test]
    fn an_idle_connection_stays_as_long_as_the_handler_says() {
        let idle = Duration::from_millis(500);
        let listener = serve(Arc::new(Idle(idle)));
        wait_until("쉬기 전에 두 번 묻지 못했습니다", || {
            let mut client = Client::of(&listener);
            if !client.asked(1) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
            let asked = Instant::now();
            if !client.asked(2) {
                return false;
            }
            assert!(client.closed());
            let lasted = asked.elapsed();
            assert!(lasted >= idle, "{lasted:?} 만에 닫혔습니다");
            true
        });
    }
}

mod sockets {
    use super::*;

    #[test]
    fn every_socket_is_accepted_on() {
        for loops in [1, 3] {
            let streams = start(Arc::new(EchoA::default()), loops);
            let sockets = [0, 1].map(|_| TcpListener::bind(LOOPBACK).unwrap());
            let addrs = [0, 1].map(|at| sockets[at].local_addr().unwrap());
            let listener = streams.listen(sockets.into(), Patient(PlainDns::new(None)));
            let _listener = listener.unwrap();
            for addr in addrs {
                assert!(Client::to(addr).asked(1), "루프 {loops}개");
            }
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_socket_that_fails_is_tried_again_after_a_pause() {
        use std::os::fd::AsRawFd;

        use onetdns_core::listen::ACCEPT_RETRY;

        let listener = serve(Arc::new(EchoA::default()));
        let failures = || error_count("do53-tcp", "accept");
        let (before, started) = (failures(), Instant::now());
        for socket in listener.sockets().unwrap() {
            // SAFETY: the descriptor stays open for the call.
            let stopped = unsafe { libc::shutdown(socket.as_raw_fd(), libc::SHUT_RDWR) };
            assert_eq!(stopped, 0);
        }
        wait_until("다시 받아 보지 않았습니다", || {
            failures() >= before + 10
        });
        let pauses = (failures() - before - 1) as u32;
        assert!(started.elapsed() >= ACCEPT_RETRY * pauses);
    }

    #[test]
    fn another_listener_takes_over_the_sockets() {
        let streams = start(Arc::new(EchoA::default()), 1);
        let old = listen(&streams, Patient(PlainDns::new(None)));
        let addr = old.addr();
        let mut client = Client::to(addr);
        assert!(client.asked(1));
        let _new = streams.listen(old.sockets().unwrap(), Patient(PlainDns::new(None)));
        drop(old);
        assert!(Client::to(addr).asked(2));
        assert!(client.asked(3), "옛 리스너의 연결이 끊겼습니다");
    }

    #[derive(Default)]
    struct Threads(Mutex<HashSet<ThreadId>>);

    impl Handler for Threads {
        fn lane<'a>(&'a self, _: &'a Poller) -> Box<dyn Lane + 'a> {
            Box::new(EachQuery(
                move |packet: &[u8], _: &RequestCtx<'_>, out: &mut Writer| {
                    self.0.lock().unwrap().insert(std::thread::current().id());
                    echo(packet, out)
                },
            ))
        }
    }

    #[test]
    fn one_socket_feeds_every_loop() {
        let handler = Arc::new(Threads::default());
        let listener = listen(&start(handler.clone(), 3), Patient(PlainDns::new(None)));
        for id in 0..3 {
            assert!(Client::of(&listener).asked(id));
        }
        assert_eq!(handler.0.lock().unwrap().len(), 3);
    }
}

mod stop {
    use super::*;

    fn listen_on_its_own_address(streams: &Streams) -> StreamListener {
        let socket = TcpListener::bind("127.0.0.2:0").unwrap();
        let service = Patient(PlainDns::new(None));
        streams.listen(vec![socket], service).unwrap()
    }

    #[test]
    fn stopping_wakes_an_idle_acceptor_at_once() {
        let mut listener = serve(Arc::new(EchoA::default()));
        let mut client = Client::of(&listener);
        assert!(client.asked(1));
        let started = Instant::now();
        listener.stop_reading();
        let took = started.elapsed();
        assert!(took < WAIT, "멈추는 데 {took:?} 걸렸습니다");
    }

    #[test]
    fn stopping_answers_open_connections_then_closes_them_when_idle() {
        let streams = start(Arc::new(EchoA::default()), 1);
        let mut listener = listen_on_its_own_address(&streams);
        let (mut client, mut silent) = (Client::of(&listener), Client::of(&listener));
        assert!(silent.asked(1) && client.asked(1));
        listener.stop_reading();
        crate::bind_tcp(listener.addr(), 1).expect("멈춘 뒤에도 포트를 쥐고 있습니다");
        assert!(client.asked(2), "멈추는 중에 받은 질의에 답하지 않았습니다");
        assert!(!listener.drained());
        assert!(client.closed() && silent.closed());
        wait_until("닫힌 연결을 열린 것으로 셉니다", || {
            listener.drained()
        });
    }

    #[test]
    fn a_dropped_listener_closes_its_port() {
        let streams = start(Arc::new(EchoA::default()), 1);
        let addr = listen_on_its_own_address(&streams).addr();
        let refused = TcpStream::connect(addr).is_err();
        assert!(refused, "버려진 리스너가 연결을 받고 있습니다");
    }

    #[test]
    fn a_connection_dealt_after_the_stop_is_answered_and_closes() {
        let streams = start(Arc::new(EchoA::default()), 1);
        let mut listener = listen(&streams, Patient(PlainDns::new(None)));
        let shared = listener.listener.clone().unwrap();
        listener.stop_reading();
        let mut client = deal_late(&streams, shared, Patient(PlainDns::new(None)));
        assert!(client.asked(1));
        assert!(client.closed());
        listener.drain();
    }

    struct Endless;

    impl Handler for Endless {
        fn lane<'a>(&'a self, poller: &'a Poller) -> Box<dyn Lane + 'a> {
            Spot(|_, _, _| LaneDisposition::Transfer).lane(poller)
        }

        fn transfer(
            &self,
            _: &[u8],
            _: &RequestCtx<'_>,
            _: Instant,
            _: &mut Writer,
            emit: &mut dyn FnMut(&[u8]) -> bool,
        ) -> bool {
            while emit(&[0; 60_000]) {}
            false
        }
    }

    #[test]
    fn a_stop_leaves_a_transfer_to_the_client_that_takes_it() {
        let handler = Arc::new(Endless);
        let mut listener = serve(handler.clone());
        let mut client = Client::of(&listener);
        client.ask([1], "transfer.example");
        assert!(client.message().is_some());
        let started = Instant::now();
        listener.drain();
        let took = started.elapsed();
        assert!(took < WAIT, "멈추는 데 {took:?} 걸렸습니다");
        drop(listener);
        for _ in 0..1_000 {
            assert!(client.message().is_some(), "전송이 끊겼습니다");
        }
        drop(client);
        wait_until(
            "전송을 만들던 스레드가 끝나지 않았습니다",
            || Arc::strong_count(&handler) == 1,
        );
    }

    #[test]
    fn the_loops_end_with_the_last_connection() {
        let handler = Arc::new(EchoA::default());
        let listener = listen(&start(handler.clone(), 2), Patient(PlainDns::new(None)));
        let mut client = Client::of(&listener);
        assert!(client.asked(1));
        drop(listener);
        assert!(client.asked(2), "루프가 연결보다 먼저 끝났습니다");
        drop(client);
        wait_until("루프가 끝나지 않았습니다", || {
            Arc::strong_count(&handler) == 1
        });
    }

    fn owing_an_answer() -> (Arc<Script>, Streams, Client) {
        let handler = Arc::new(Script::new(Finish::Never));
        let streams = start(handler.clone(), 1);
        let listener = listen(&streams, Patient(PlainDns::new(None)));
        let mut client = Client::of(&listener);
        client.ask([1], "miss.example");
        wait_until("질의를 받지 않았습니다", || {
            !seen(&handler.taken).is_empty()
        });
        (handler, streams, client)
    }

    #[test]
    fn an_end_waits_for_the_answers_still_owed() {
        let (handler, streams, mut client) = owing_an_answer();
        let began = Instant::now();
        let answered = std::thread::scope(|scope| {
            scope.spawn(|| streams.end(began + 2 * WAIT));
            std::thread::sleep(Duration::from_millis(50));
            handler.finish(Finish::Answer);
            client.answered()
        });
        assert_eq!(answered, Some(1), "답하기 전에 끊었습니다");
        let took = began.elapsed();
        assert!(took < WAIT, "끝난 루프를 {took:?} 기다렸습니다");
    }

    #[test]
    fn an_end_cuts_what_is_not_done_in_time() {
        let (handler, streams, mut client) = owing_an_answer();
        let cut = std::thread::scope(|scope| {
            scope.spawn(|| streams.end(Instant::now()));
            let cut = client.closed();
            handler.finish(Finish::Answer);
            cut
        });
        assert!(cut, "때가 지난 연결을 남겨 두었습니다");
    }

    struct Parting(Arc<AtomicBool>);

    impl Handler for Parting {}

    impl Drop for Parting {
        fn drop(&mut self) {
            std::thread::sleep(Duration::from_millis(50));
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn an_end_returns_once_the_loops_have_let_go_of_all() {
        for left in [Duration::ZERO, 2 * WAIT] {
            let gone = Arc::<AtomicBool>::default();
            start(Arc::new(Parting(gone.clone())), 1).end(Instant::now() + left);
            assert!(gone.load(Ordering::SeqCst), "{left:?}");
        }
    }

    #[derive(Default)]
    struct Dying(AtomicBool);

    impl Handler for Dying {
        fn lane<'a>(&'a self, _: &'a Poller) -> Box<dyn Lane + 'a> {
            Box::new(Rounds {
                ended: Box::new(|| {
                    assert!(!self.0.load(Ordering::SeqCst), "crafted round");
                }),
                ..Rounds::of(Box::new(()))
            })
        }
    }

    #[test]
    fn nobody_waits_for_a_loop_that_died() {
        let handler = Arc::new(Dying::default());
        let streams = start(handler.clone(), 1);
        let mut listener = listen(&streams, Patient(PlainDns::new(None)));
        let mut client = Client::of(&listener);
        handler.0.store(true, Ordering::SeqCst);
        client.send(&[0]);
        assert!(client.closed());
        wait_until("죽은 루프의 포트가 열려 있습니다", || {
            TcpStream::connect(listener.addr()).is_err()
        });
        let socket = TcpListener::bind(LOOPBACK).unwrap();
        let refused = streams.listen(vec![socket], Patient(PlainDns::new(None)));
        assert!(refused.is_err());
        listener.drain();
        streams.end(Instant::now() + 2 * WAIT);
    }
}

mod proxy_header {
    use super::*;
    use crate::proxy::V1_MAX;

    fn client_behind(header: &[u8], size: usize) -> Option<SocketAddr> {
        let sources = Arc::<Mutex<Vec<_>>>::default();
        let asked = sources.clone();
        let handler = Answering(move |request: &Message, ctx: &RequestCtx<'_>| {
            asked.lock().unwrap().push(ctx.src);
            Some(response_to(request))
        });
        let trusted = vec![IpNet::host(LOOPBACK.ip())];
        let listener = listen(
            &start(Arc::new(handler), 1),
            Patient(PlainDns::new(Some(trusted))),
        );
        let mut client = Client::of(&listener);
        let sent = [header, &framed(&query_wire(1, "proxied.example"))].concat();
        for piece in sent.chunks(size) {
            client.send(piece);
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(client.answered()?, 1);
        let sources = sources.lock().unwrap();
        assert_eq!(sources.len(), 1);
        Some(sources[0])
    }

    #[test]
    fn a_header_sent_at_once_is_read_without_the_query_after_it() {
        let header = b"PROXY TCP4 192.0.2.7 198.51.100.1 5300 53\r\n";
        let client = client_behind(header, usize::MAX);
        assert_eq!(client, "192.0.2.7:5300".parse().ok());
    }

    #[test]
    fn a_header_sent_in_pieces_is_still_read() {
        let header = b"PROXY TCP6 2001:db8::7 2001:db8::1 5300 53\r\n";
        assert_eq!(client_behind(header, 10), "[2001:db8::7]:5300".parse().ok());
        assert_eq!(
            client_behind(&v2_ipv4(0), 10),
            "192.0.2.7:5300".parse().ok()
        );
    }

    #[test]
    fn v2_tlvs_longer_than_what_is_parsed_are_skipped() {
        let header = v2_ipv4(4 * V1_MAX);
        for size in [usize::MAX, 40] {
            let client = client_behind(&header, size);
            assert_eq!(client, "192.0.2.7:5300".parse().ok(), "{size}바이트씩");
        }
    }

    #[test]
    fn a_v1_line_longer_than_the_specification_is_refused() {
        let mut line = b"PROXY TCP4 ".to_vec();
        line.resize(V1_MAX + 20, b'1');
        line.extend_from_slice(b"\r\n");
        let refused = error_count("do53-tcp", "proxy_header");
        assert_eq!(client_behind(&line, usize::MAX), None);
        assert!(error_count("do53-tcp", "proxy_header") > refused);
    }

    #[test]
    fn a_header_from_an_untrusted_address_is_refused() {
        let listener = listen(
            &start(Arc::new(Spot::ECHO), 1),
            Patient(PlainDns::new(Some(Vec::new()))),
        );
        let refused = error_count("do53-tcp", "untrusted_proxy");
        assert!(Client::of(&listener).closed());
        assert!(error_count("do53-tcp", "untrusted_proxy") > refused);
    }
}
