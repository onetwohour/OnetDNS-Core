use std::collections::HashSet;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::Mutex;
use std::thread::ThreadId;

use onetdns_core::poll::Poller;
use onetdns_core::tcp::{DRAIN_IDLE, DRAIN_LIMIT};
use onetdns_core::IpNet;
use onetdns_proto::wire::MAX_DNS_WIRE_LEN;
use onetdns_proto::{Message, Writer};

use super::inbox::Accepted;
use super::*;
use crate::testing::{
    echo, framed, id, query_wire, response_to, seen, unparsable, v2_ipv4, wait_until, EchoA,
    Finish, FormErr, Script, SlowFallback, LOOPBACK,
};
use crate::{Lane, LaneDisposition, Now, RequestCtx, Tag, Transport, WireDisposition};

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

fn listen(streams: &Streams, service: impl Service) -> StreamListener {
    let socket = TcpListener::bind(LOOPBACK).unwrap();
    streams.listen(vec![socket], service).unwrap()
}

fn serve(handler: Arc<dyn Handler>) -> StreamListener {
    listen(&start(handler, 1), PlainDns::new(None))
}

struct Client(TcpStream);

impl Client {
    fn of(listener: &StreamListener) -> Self {
        Self::to(listener.addr())
    }

    fn to(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).unwrap();
        stream.set_nodelay(true).unwrap();
        let timeout = Duration::from_secs(30);
        stream.set_read_timeout(Some(timeout)).unwrap();
        Self(stream)
    }

    /// The server may have closed the connection already.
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

    /// Sooner than for having rested. A connection closed with input left unread is reset.
    fn closed(&mut self) -> bool {
        let started = Instant::now();
        let closed = match self.0.read(&mut [0; 1]) {
            Ok(read) => read == 0,
            Err(error) => matches!(
                error.kind(),
                ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
            ),
        };
        closed && started.elapsed() < Duration::from_secs(5)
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

    struct WireOnly;

    impl Handler for WireOnly {
        fn handle(&self, _request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
            None
        }

        fn handle_wire(
            &self,
            packet: &[u8],
            ctx: &RequestCtx<'_>,
            out: &mut Writer,
            _now: Now,
        ) -> WireDisposition {
            assert_eq!(ctx.transport, Transport::Do53Tcp);
            echo(packet, out);
            WireDisposition::Respond
        }
    }

    #[test]
    fn tcp_wire_response_bypasses_message_parser_and_handler() {
        let listener = serve(Arc::new(WireOnly));
        assert!(Client::of(&listener).asked(1));
    }

    #[test]
    fn the_longest_message_arrives_over_many_reads() {
        let listener = serve(Arc::new(WireOnly));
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
        for packet in [response, vec![0; 11], Vec::new()] {
            let mut client = Client::of(&listener);
            client.send(&framed(&packet));
            assert!(client.closed(), "{}바이트", packet.len());
        }
        assert_eq!(handler.asked.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_malformed_message_does_not_end_the_tcp_connection() {
        let listener = serve(Arc::new(FormErr));
        let mut client = Client::of(&listener);
        client.send(&framed(&unparsable(1)));
        let answer = Message::parse(&client.message().unwrap()).unwrap();
        assert_eq!((answer.header.id, answer.header.rcode), (1, 1));
        client.ask([2], "ok.example");
        let answer = Message::parse(&client.message().unwrap()).unwrap();
        assert_eq!((answer.header.id, answer.header.rcode), (2, 0));

        let listener = serve(Arc::new(EchoA::default()));
        let mut client = Client::of(&listener);
        client.send(&framed(&unparsable(1)));
        let stays = client.asked(2) && client.asked(3);
        assert!(stays, "답하지 않은 메시지 뒤에 연결을 닫았습니다");
    }

    struct Silent(WireDisposition);

    impl Handler for Silent {
        fn handle(&self, _request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
            None
        }

        fn handle_wire(
            &self,
            _packet: &[u8],
            _ctx: &RequestCtx<'_>,
            _out: &mut Writer,
            _now: Now,
        ) -> WireDisposition {
            self.0
        }
    }

    struct Faulty;

    impl Handler for Faulty {
        fn handle(&self, _request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
            panic!("crafted query")
        }
    }

    #[test]
    fn a_query_that_gets_no_answer_closes_its_connection() {
        let handlers: [(&str, Arc<dyn Handler>); 4] = [
            ("panic", Arc::new(Faulty)),
            ("wire", Arc::new(Silent(WireDisposition::Drop))),
            ("pool", Arc::new(Silent(WireDisposition::Fallback))),
            ("lane", Arc::new(Script::new(Finish::Drop))),
        ];
        for (name, handler) in handlers {
            let listener = serve(handler);
            let mut client = Client::of(&listener);
            client.ask([1], "refused.example");
            assert!(client.closed(), "{name}");
        }
    }

    struct Triple;

    impl Handler for Triple {
        fn handle(&self, _request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
            None
        }

        fn handle_multi(&self, request: &Message, _ctx: &RequestCtx<'_>) -> Option<Vec<Message>> {
            let numbered = |rcode| {
                let mut message = response_to(request);
                message.header.rcode = rcode;
                message
            };
            Some((0..3).map(numbered).collect())
        }
    }

    #[test]
    fn tcp_multi_message_response() {
        let listener = serve(Arc::new(Triple));
        let mut client = Client::of(&listener);
        for id in [1, 2] {
            client.ask([id], "transfer.example");
            for number in 0..3 {
                let message = Message::parse(&client.message().unwrap()).unwrap();
                assert_eq!((message.header.id, message.header.rcode), (id, number));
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
        let handler = Arc::new(SlowFallback::default());
        let listener = serve(handler.clone());
        let mut client = Client::of(&listener);
        client.ask([1], "slow.example");
        assert!(client.asked(2), "느린 질의가 다음 질의를 막았습니다");
        handler.open();
        assert_eq!(client.answered(), Some(1));
    }

    #[test]
    fn a_client_that_closed_its_half_still_gets_its_answers() {
        let handler = Arc::new(SlowFallback::default());
        let listener = serve(handler.clone());
        let mut client = Client::of(&listener);
        client.ask([1], "slow.example");
        client.0.shutdown(Shutdown::Write).unwrap();
        wait_until("질의를 풀지 않았습니다", || {
            handler.entered.load(Ordering::SeqCst) == 1
        });
        // Long enough for the loop to see the end of the input first.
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
        fn handle(&self, _request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
            None
        }

        fn lane<'a>(&'a self, _: &'a Poller) -> Box<dyn Lane + 'a> {
            Box::new(self)
        }
    }

    impl Lane for &Long {
        fn submit(
            &mut self,
            packet: &[u8],
            _ctx: &RequestCtx<'_>,
            _tag: Tag,
            _received: Instant,
            _now: Now,
            out: &mut Writer,
        ) -> LaneDisposition {
            self.asked.fetch_add(1, Ordering::SeqCst);
            echo(packet, out);
            out.push_bytes(&[0; 60_000]);
            LaneDisposition::Respond
        }
    }

    #[test]
    /// The kernel buffers of a connection hold far fewer than these answers.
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

mod lane {
    use super::*;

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

            let rounds = script.rounds();
            std::thread::sleep(Duration::from_millis(200));
            let rounds = script.rounds() - rounds;
            assert!(rounds < 5, "자리를 기다리는 동안 {rounds}번 헛돌았습니다");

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
        // The lane then never wakes its loop by itself.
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
        assert!(Client::of(&listener).asked(99));
        wait_until("자리가 남았는데 질의가 기다립니다", || {
            seen(&script.taken).len() == QUERIES.into()
        });
    }

    #[test]
    fn what_the_lane_gives_back_is_resolved_by_the_pool() {
        let listener = serve(Arc::new(Script::new(Finish::GiveBack)));
        let mut client = Client::of(&listener);
        client.ask([1], "miss.example");
        assert_eq!(client.answered(), Some(1));
        assert!(client.asked(2));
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

    #[test]
    fn a_connection_over_the_limit_is_closed_at_once() {
        let connections = ConnectionLimiter::new(1);
        let config = StreamConfig {
            connections,
            ..config(1)
        };
        let streams = Streams::start(Arc::new(EchoA::default()), &config).unwrap();
        let listener = listen(&streams, PlainDns::new(None));
        let mut first = Client::of(&listener);
        assert!(first.asked(1));
        let refused = TcpDrop::ConnectionLimit.count();
        assert!(Client::of(&listener).closed());
        assert!(TcpDrop::ConnectionLimit.count() > refused);
        drop(first);
        wait_until(
            "닫힌 연결이 자리를 돌려주지 않았습니다",
            || Client::of(&listener).asked(2),
        );
    }

    struct Idle(Duration);

    impl Handler for Idle {
        fn handle(&self, request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
            Some(response_to(request))
        }

        fn stream_idle_timeout(&self) -> Option<Duration> {
            Some(self.0)
        }
    }

    #[test]
    fn an_idle_connection_stays_as_long_as_the_handler_says() {
        let idle = Duration::from_millis(500);
        let listener = serve(Arc::new(Idle(idle)));
        let mut client = Client::of(&listener);
        assert!(client.asked(1));
        std::thread::sleep(Duration::from_millis(50));
        assert!(client.asked(2));
        let answered = Instant::now();
        assert!(client.closed());
        let lasted = answered.elapsed();
        // The wait starts once the answer is sent, which can be before it is read.
        let earliest = idle - Duration::from_millis(50);
        assert!(
            lasted >= earliest && lasted < Duration::from_secs(5),
            "{idle:?} 동안 쉬게 했는데 {lasted:?} 뒤에 닫혔습니다"
        );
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
            let listener = streams.listen(sockets.into(), PlainDns::new(None));
            let _listener = listener.unwrap();
            for addr in addrs {
                assert!(Client::to(addr).asked(1), "루프 {loops}개");
            }
        }
    }

    #[test]
    fn another_listener_takes_over_the_sockets() {
        let streams = start(Arc::new(EchoA::default()), 1);
        let old = listen(&streams, PlainDns::new(None));
        let addr = old.addr();
        let mut client = Client::to(addr);
        assert!(client.asked(1));
        let _new = streams.listen(old.sockets().unwrap(), PlainDns::new(None));
        drop(old);
        assert!(Client::to(addr).asked(2));
        assert!(client.asked(3), "옛 리스너의 연결이 끊겼습니다");
    }

    #[derive(Default)]
    struct Threads(Mutex<HashSet<ThreadId>>);

    impl Handler for Threads {
        fn handle(&self, _request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
            None
        }

        fn lane<'a>(&'a self, _: &'a Poller) -> Box<dyn Lane + 'a> {
            Box::new(self)
        }
    }

    impl Lane for &Threads {
        fn submit(
            &mut self,
            packet: &[u8],
            _ctx: &RequestCtx<'_>,
            _tag: Tag,
            _received: Instant,
            _now: Now,
            out: &mut Writer,
        ) -> LaneDisposition {
            self.0.lock().unwrap().insert(std::thread::current().id());
            echo(packet, out)
        }
    }

    #[test]
    fn one_socket_feeds_every_loop() {
        let handler = Arc::new(Threads::default());
        let listener = listen(&start(handler.clone(), 3), PlainDns::new(None));
        for id in 0..3 {
            assert!(Client::of(&listener).asked(id));
        }
        assert_eq!(handler.0.lock().unwrap().len(), 3);
    }
}

mod stop {
    use super::*;

    #[test]
    fn stopping_wakes_an_idle_acceptor_at_once() {
        let mut listener = serve(Arc::new(EchoA::default()));
        // Answered, so the loop has gone back to waiting.
        assert!(Client::of(&listener).asked(1));
        let started = Instant::now();
        listener.stop_reading();
        let took = started.elapsed();
        assert!(took < DRAIN_IDLE, "멈추는 데 {took:?} 걸렸습니다");
    }

    #[test]
    fn stopping_answers_open_connections_then_closes_them_when_idle() {
        let mut listener = serve(Arc::new(EchoA::default()));
        let (mut client, mut silent) = (Client::of(&listener), Client::of(&listener));
        // The last one answered may not rest yet when the stop comes.
        assert!(silent.asked(1) && client.asked(1));
        listener.stop_reading();
        crate::bind_tcp(listener.addr(), 1).expect("멈춘 뒤에도 포트를 쥐고 있습니다");
        assert!(client.asked(2), "멈추는 중에 받은 질의에 답하지 않았습니다");
        assert!(!listener.drained());
        let answered = Instant::now();
        assert!(client.closed() && silent.closed());
        assert!(answered.elapsed() < DRAIN_LIMIT);
        wait_until("닫힌 연결을 열린 것으로 셉니다", || {
            listener.drained()
        });
    }

    #[test]
    fn a_dropped_listener_closes_its_port() {
        let streams = start(Arc::new(EchoA::default()), 1);
        let addr = listen(&streams, PlainDns::new(None)).addr();
        let refused = TcpStream::connect(addr).is_err();
        assert!(refused, "버려진 리스너가 연결을 받고 있습니다");
    }

    #[test]
    fn a_connection_dealt_after_the_stop_is_answered_and_closes() {
        let streams = start(Arc::new(EchoA::default()), 1);
        let mut listener = listen(&streams, PlainDns::new(None));
        let shared = listener.listener.clone().unwrap();
        listener.stop_reading();

        let accepting = TcpListener::bind(LOOPBACK).unwrap();
        let mut client = Client::to(accepting.local_addr().unwrap());
        let (stream, peer) = accepting.accept().unwrap();
        let place = ConnectionLimiter::new(1).try_acquire().unwrap();
        streams.0 .0[0].post(Event::Connection(Accepted {
            stream,
            peer,
            place,
            listener: shared,
        }));
        assert!(client.asked(1));
        assert!(client.closed());
        listener.drain();
    }

    struct Endless;

    impl Handler for Endless {
        fn handle(&self, _request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
            None
        }

        fn handle_preencoded_stream(
            &self,
            _request: &Message,
            _ctx: &RequestCtx<'_>,
            _out: &mut Writer,
            emit: &mut dyn FnMut(&[u8]) -> bool,
        ) -> Option<bool> {
            while emit(&[0; 60_000]) {}
            Some(false)
        }
    }

    #[test]
    fn a_stop_ends_a_transfer_the_client_stopped_reading() {
        let handler = Arc::new(Endless);
        let mut listener = serve(handler.clone());
        let mut client = Client::of(&listener);
        client.ask([1], "transfer.example");
        assert!(client.message().is_some());
        let started = Instant::now();
        listener.drain();
        let took = started.elapsed();
        assert!(
            took < DRAIN_LIMIT + Duration::from_secs(1),
            "멈춘 뒤에도 {took:?} 동안 보냈습니다"
        );
        drop(listener);
        wait_until(
            "전송을 만들던 스레드가 끝나지 않았습니다",
            || Arc::strong_count(&handler) == 1,
        );
    }

    #[test]
    fn the_loops_end_with_the_last_connection() {
        let handler = Arc::new(EchoA::default());
        let listener = listen(&start(handler.clone(), 2), PlainDns::new(None));
        let mut client = Client::of(&listener);
        assert!(client.asked(1));
        drop(listener);
        assert!(client.asked(2), "루프가 연결보다 먼저 끝났습니다");
        drop(client);
        wait_until("루프가 끝나지 않았습니다", || {
            Arc::strong_count(&handler) == 1
        });
    }

    #[derive(Default)]
    struct Dying(AtomicBool);

    impl Handler for Dying {
        fn handle(&self, _request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
            None
        }

        fn end_round(&self) {
            assert!(!self.0.load(Ordering::SeqCst), "crafted round");
        }
    }

    #[test]
    fn nobody_waits_for_a_loop_that_died() {
        let handler = Arc::new(Dying::default());
        let streams = start(handler.clone(), 1);
        let mut listener = listen(&streams, PlainDns::new(None));
        let mut client = Client::of(&listener);
        handler.0.store(true, Ordering::SeqCst);
        client.send(&[0]);
        assert!(client.closed());
        wait_until("죽은 루프의 포트가 열려 있습니다", || {
            TcpStream::connect(listener.addr()).is_err()
        });
        let socket = TcpListener::bind(LOOPBACK).unwrap();
        let refused = streams.listen(vec![socket], PlainDns::new(None));
        assert!(refused.is_err());
        listener.drain();
    }
}

mod proxy_header {
    use super::*;
    use crate::proxy::V1_MAX;

    #[derive(Default)]
    struct Sources(Mutex<Vec<SocketAddr>>);

    impl Handler for Sources {
        fn handle(&self, request: &Message, ctx: &RequestCtx<'_>) -> Option<Message> {
            self.0.lock().unwrap().push(ctx.src);
            Some(response_to(request))
        }
    }

    fn client_behind(header: &[u8], size: usize) -> Option<SocketAddr> {
        let handler = Arc::new(Sources::default());
        let trusted = vec![IpNet::host(LOOPBACK.ip())];
        let listener = listen(&start(handler.clone(), 1), PlainDns::new(Some(trusted)));
        let mut client = Client::of(&listener);
        let sent = [header, &framed(&query_wire(1, "proxied.example"))].concat();
        for piece in sent.chunks(size) {
            client.send(piece);
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(client.answered()?, 1);
        let sources = handler.0.lock().unwrap();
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
        let refused = TcpDrop::ProxyHeader.count();
        assert_eq!(client_behind(&line, usize::MAX), None);
        assert!(TcpDrop::ProxyHeader.count() > refused);
    }

    #[test]
    fn a_header_from_an_untrusted_address_is_refused() {
        let handler = Arc::new(Sources::default());
        let listener = listen(&start(handler, 1), PlainDns::new(Some(Vec::new())));
        let refused = TcpDrop::UntrustedProxy.count();
        assert!(Client::of(&listener).closed());
        assert!(TcpDrop::UntrustedProxy.count() > refused);
    }
}
