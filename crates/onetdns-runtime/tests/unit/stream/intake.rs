use super::*;

use std::collections::HashSet;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Condvar, Mutex};
use std::thread::ThreadId;
use std::time::Duration;

use onetdns_core::fuzz::Rng;
use onetdns_core::poll::{Poller, Ready};
use onetdns_core::tcp::DRAIN_LIMIT;
use onetdns_core::test_time::{wait_until, WAIT};
use onetdns_core::workers::Pool;
use onetdns_proto::{Message, Writer};

use crate::stream::batch::Outgoing;
use crate::stream::inbox::Inbox;
use crate::stream::spare::Spare;
use crate::stream::{EachQuery, Listener, PlainUdp, StreamListener, MAX_UDP_REQUEST, UDP_BATCH};
use crate::testing::{
    datagram_loops, datagrams, echo, error_count, id, loopback_client, query_wire, seen,
    unparsable, EchoA, Finish, Rounds, Script, Spot, LOOPBACK,
};
use crate::{Handler, Lane, LaneSink, Now, SERVER_UDP_MAX};

fn answered(client: &UdpSocket) -> Option<u16> {
    let mut wire = [0; 512];
    let (len, _) = client.recv_from(&mut wire).ok()?;
    (wire[2] & 0x80 != 0 && len >= 12).then(|| id(&wire))
}

fn hears_nothing(client: &UdpSocket) -> bool {
    let moment = Some(Duration::from_millis(200));
    client.set_read_timeout(moment).unwrap();
    client.recv_from(&mut [0; 512]).is_err()
}

mod query {
    use super::*;

    #[test]
    fn a_datagram_is_answered_where_it_came_from() {
        let (_listener, client, addr) = datagrams(Arc::new(EchoA::default()), 1);
        for id in [1, 2] {
            client.send_to(&query_wire(id, "a.example"), addr).unwrap();
            let mut wire = [0; 512];
            let (len, from) = client.recv_from(&mut wire).unwrap();
            assert_eq!(from, addr);
            let answer = Message::parse(&wire[..len]).unwrap();
            assert_eq!((answer.header.id, answer.answers.len()), (id, 1));
        }
    }

    #[test]
    fn a_lane_hears_how_long_an_answer_a_datagram_takes() {
        let handler = Spot(|packet, ctx, out| {
            assert_eq!(ctx.transport, Transport::Do53Udp);
            assert_eq!(out.limit(), SERVER_UDP_MAX);
            echo(packet, out)
        });
        let (_listener, client, addr) = datagrams(Arc::new(handler), 1);
        client.send_to(&query_wire(1, "a.example"), addr).unwrap();
        assert_eq!(answered(&client), Some(1));
        client.send_to(&unparsable(2), addr).unwrap();
        assert_eq!(answered(&client), Some(2));
    }

    #[test]
    fn what_is_no_query_never_reaches_the_lane() {
        let handler = Arc::new(Script::new(Finish::Answer));
        let (_listener, client, addr) = datagrams(handler.clone(), 1);
        let mut response = query_wire(1, "miss.example");
        response[2] |= 0x80;
        let mut long = query_wire(2, "miss.example");
        long.resize(MAX_UDP_REQUEST + 1, 0);
        for datagram in [response, long, vec![0; 11], Vec::new()] {
            client.send_to(&datagram, addr).unwrap();
        }
        let mut longest = query_wire(3, "miss.example");
        longest.resize(MAX_UDP_REQUEST, 0);
        client.send_to(&longest, addr).unwrap();
        wait_until("가장 긴 질의를 받지 않았습니다", || {
            !seen(&handler.taken).is_empty()
        });
        let taken: Vec<_> = seen(&handler.taken).iter().map(|query| query.0).collect();
        assert_eq!(taken, [3]);
    }

    #[test]
    fn a_query_the_lane_drops_gets_no_datagram() {
        let script = Arc::new(Script::new(Finish::Drop));
        let (_listener, client, addr) = datagrams(script.clone(), 1);
        client
            .send_to(&query_wire(1, "miss.example"), addr)
            .unwrap();
        wait_until("레인이 질의를 받지 않았습니다", || {
            !seen(&script.taken).is_empty()
        });
        client.send_to(&query_wire(2, "hit.example"), addr).unwrap();
        assert_eq!(answered(&client), Some(2));
    }

    #[test]
    fn a_panic_costs_only_the_query_that_caused_it() {
        let script = Arc::new(Script::new(Finish::Answer));
        script.crash.store(true, Ordering::SeqCst);
        let (_listener, client, addr) = datagrams(script.clone(), 1);
        client
            .send_to(&query_wire(1, "panic.example"), addr)
            .unwrap();
        wait_until("레인을 돌리지 않았습니다", || {
            !script.crash.load(Ordering::SeqCst)
        });
        client
            .send_to(&query_wire(2, "miss.example"), addr)
            .unwrap();
        assert_eq!(answered(&client), Some(2));
    }

    struct WaitsForTheClient {
        echo: EchoA,
        heard: Mutex<mpsc::Receiver<()>>,
    }

    impl Handler for WaitsForTheClient {
        fn lane<'a>(&'a self, poller: &'a Poller) -> Box<dyn Lane + 'a> {
            Box::new(Rounds {
                ended: Box::new(|| {
                    if self.echo.asked.load(Ordering::SeqCst) > 0 {
                        let _ = self.heard.lock().unwrap().recv_timeout(2 * WAIT);
                    }
                }),
                ..Rounds::of(self.echo.lane(poller))
            })
        }
    }

    #[test]
    fn answers_leave_before_the_round_ends() {
        let (hears, heard) = mpsc::channel();
        let handler = Arc::new(WaitsForTheClient {
            echo: EchoA::default(),
            heard: Mutex::new(heard),
        });
        let (_listener, client, addr) = datagrams(handler, 1);
        client.send_to(&query_wire(1, "a.example"), addr).unwrap();
        let answer = answered(&client);
        drop(hears);
        assert_eq!(answer, Some(1));
    }

    #[test]
    fn many_clients_each_get_their_own_answers() {
        let (_listener, _, addr) = datagrams(Arc::new(EchoA::default()), 2);
        std::thread::scope(|scope| {
            for number in 0..8 {
                scope.spawn(move || {
                    let client = loopback_client();
                    for id in (0..8).map(|query| number * 100 + query) {
                        client.send_to(&query_wire(id, "a.example"), addr).unwrap();
                        assert_eq!(answered(&client), Some(id));
                    }
                });
            }
        });
    }
}

mod room {
    use super::*;

    #[test]
    fn a_ready_socket_and_room_for_a_waiting_query_end_the_wait() {
        let side = onetdns_core::udp::bind(LOOPBACK).unwrap();
        let target = side.local_addr().unwrap();
        let script = Arc::new(Script {
            side: Some(side),
            room: AtomicUsize::new(1),
            ..Script::new(Finish::Never)
        });
        let (_listener, client, addr) = datagrams(script.clone(), 1);
        for (id, seen_by) in [(3, &script.taken), (4, &script.full)] {
            client
                .send_to(&query_wire(id, "miss.example"), addr)
                .unwrap();
            wait_until("레인이 질의를 받지 않았습니다", || {
                !seen(seen_by).is_empty()
            });
        }
        std::thread::sleep(Duration::from_millis(50));

        let written = Instant::now();
        client.send_to(&[0], target).unwrap();
        for (id, ready) in [(3, "레인의 소켓이 준비됐는데"), (4, "자리가 났는데")]
        {
            assert_eq!(answered(&client), Some(id));
            let took = written.elapsed();
            assert!(took < WAIT / 2, "{ready} {took:?} 뒤에야 답했습니다");
        }
        assert_eq!(
            script.strays.load(Ordering::SeqCst),
            0,
            "수신 소켓의 이벤트가 레인에 넘어갔습니다"
        );
    }

    #[test]
    fn a_full_lane_answers_the_rest_and_then_takes_the_newest_first() {
        let script = Arc::new(Script::new(Finish::Answer));
        script.room.store(0, Ordering::SeqCst);
        let (_listener, client, addr) = datagrams(script.clone(), 1);
        for id in 1..=3 {
            client
                .send_to(&query_wire(id, "miss.example"), addr)
                .unwrap();
            wait_until("자리가 없는 질의를 읽지 않았습니다", || {
                seen(&script.full).len() == usize::from(id)
            });
        }
        client.send_to(&query_wire(4, "hit.example"), addr).unwrap();
        assert_eq!(
            answered(&client),
            Some(4),
            "레인이 가득 찬 동안 바로 답할 수 있는 질의가 기다렸습니다"
        );
        script.assert_only_retries();

        script.room.store(usize::MAX, Ordering::SeqCst);
        let answers = [(); 3].map(|()| answered(&client));
        assert_eq!(answers, [Some(3), Some(2), Some(1)]);
        let mut full = seen(&script.full);
        full.reverse();
        assert_eq!(
            seen(&script.taken),
            full,
            "기다린 질의의 받은 시각이 바뀌었습니다"
        );
    }

    #[test]
    fn a_query_answered_at_once_after_waiting_is_sent() {
        let script = Arc::new(Script::new(Finish::Never));
        script.room.store(0, Ordering::SeqCst);
        let (_listener, client, addr) = datagrams(script.clone(), 1);
        client
            .send_to(&query_wire(1, "late.example"), addr)
            .unwrap();
        wait_until("자리가 없는 질의를 읽지 않았습니다", || {
            !seen(&script.full).is_empty()
        });
        script.room.store(usize::MAX, Ordering::SeqCst);
        assert_eq!(answered(&client), Some(1));
    }

    fn by_hand(
        script: &Arc<Script>,
        test: impl FnOnce(&mut Queue<PlainUdp>, &mut Engine<'_>, &mut Context<'_>),
    ) {
        let poller = Poller::new().unwrap();
        let spare = Spare {
            handler: script.clone(),
            answers: Arc::new(Inbox::new().unwrap()),
        };
        let spares = Pool::taking_turns("test-spare", spare, usize::MAX);
        let mut engine = Engine {
            lane: script.lane(&poller),
            writer: Writer::new(),
        };
        let mut cx = Context {
            poller: &poller,
            spares: &spares,
            connections: onetdns_core::quota::clients(),
            out: Vec::new(),
            landed: Vec::new(),
            outgoing: Outgoing::default(),
            now: Now::read(),
            idle: None,
        };
        let listener = Listener::new("full", Duration::MAX, mpsc::channel().0);
        let outlet = Outlet {
            socket: Arc::new(onetdns_core::udp::bind(LOOPBACK).unwrap()),
            listener: Arc::new(listener),
            batch: usize::MAX,
        };
        let mut queue = Queue {
            service: Arc::new(PlainUdp),
            outlet: Rc::new(outlet),
            tag: Tag::default(),
            asked: Asked::default(),
            waiting: VecDeque::new(),
            bytes: 0,
            capacity: usize::MAX,
        };
        test(&mut queue, &mut engine, &mut cx);
    }

    fn ask(
        queue: &mut Queue<PlainUdp>,
        ids: std::ops::Range<u16>,
        engine: &mut Engine<'_>,
        cx: &mut Context<'_>,
    ) {
        for id in ids {
            queue.take(&mut query_wire(id, "miss.example"), LOOPBACK, engine, cx);
        }
    }

    #[test]
    fn a_full_queue_drops_its_oldest() {
        let script = Arc::new(Script::new(Finish::Never));
        script.room.store(0, Ordering::SeqCst);
        by_hand(&script, |queue, engine, cx| {
            let length = query_wire(0, "miss.example").len();
            queue.capacity = 2 * (length + size_of::<Held<()>>());
            let dropped = error_count("full", "query_dropped");
            ask(queue, 1..4, engine, cx);
            assert_eq!(error_count("full", "query_dropped"), dropped + 1);
            queue.let_in(engine, cx);
            assert!(seen(&script.taken).is_empty() && queue.waits());

            script.room.store(usize::MAX, Ordering::SeqCst);
            queue.let_in(engine, cx);
            let taken: Vec<_> = seen(&script.taken).iter().map(|query| query.0).collect();
            assert_eq!(taken, [3, 2]);
            assert_eq!(queue.bytes, 0, "꺼낸 질의의 크기를 빼지 않았습니다");
            assert_eq!((queue.waits(), queue.owes()), (false, 2));
        });
    }

    struct TurnsAway;

    impl Lane for TurnsAway {
        fn submit(
            &mut self,
            _: &[u8],
            _: &RequestCtx<'_>,
            _: Tag,
            _: Instant,
            _: Now,
            _: &mut Writer,
        ) -> LaneDisposition {
            LaneDisposition::Full
        }

        fn has_room(&mut self) -> bool {
            true
        }

        fn next_wake(&self) -> Option<Instant> {
            None
        }

        fn advance(&mut self, _: &[Ready], _: Now, _: &mut Writer, _: &mut dyn LaneSink) {}
    }

    #[test]
    fn a_query_turned_away_again_keeps_its_place() {
        let script = Arc::new(Script::new(Finish::Never));
        by_hand(&script, |queue, engine, cx| {
            engine.lane = Box::new(TurnsAway);
            ask(queue, 1..3, engine, cx);
            let bytes = queue.bytes;
            queue.let_in(engine, cx);
            let waiting: Vec<_> = queue.waiting.iter().map(|(packet, _)| id(packet)).collect();
            assert_eq!((waiting, queue.bytes), (vec![1, 2], bytes));
        });
    }

    #[test]
    fn a_burst_leaves_little_room_behind() {
        let script = Arc::new(Script::new(Finish::Never));
        script.room.store(0, Ordering::SeqCst);
        by_hand(&script, |queue, engine, cx| {
            ask(queue, 0..1_000, engine, cx);
            script.room.store(usize::MAX, Ordering::SeqCst);
            queue.let_in(engine, cx);
            assert_eq!(queue.owes(), 1_000);
            assert!(queue.waiting.capacity() < 100);
            for stream in 0..1_000 {
                queue.answer(stream, &mut Vec::new(), cx);
            }
            assert_eq!(queue.owes(), 0);
            assert!(queue.asked.places.capacity() < 100 && queue.asked.free.capacity() < 100);
        });
    }

    #[test]
    fn a_query_that_panics_while_it_is_let_in_is_dropped() {
        let script = Arc::new(Script::new(Finish::Never));
        by_hand(&script, |queue, engine, cx| {
            let query = Query {
                client: LOOPBACK,
                received: cx.now.instant,
                limit: SERVER_UDP_MAX,
                envelope: (),
            };
            queue.keep((query_wire(1, "panic.example").into(), query));
            queue.let_in(engine, cx);
            assert_eq!(queue.owes(), 0);
        });
    }
}

#[test]
fn a_place_is_given_out_again_only_once_it_is_free() {
    let mut asked = Asked::default();
    let put = |asked: &mut Asked<char>, query| {
        let place = asked.next();
        asked.put(place, query);
        place
    };
    let places = ['a', 'b', 'c'].map(|query| put(&mut asked, query));
    assert_eq!(places, [0, 1, 2]);
    assert_eq!(asked.next(), 3);
    assert_eq!(
        (asked.take(1), asked.take(1), asked.take(9)),
        (Some('b'), None, None)
    );
    assert_eq!((put(&mut asked, 'd'), put(&mut asked, 'e')), (1, 3));
    assert_eq!(
        [0, 1, 2, 3].map(|place| asked.take(place)),
        ['a', 'd', 'c', 'e'].map(Some)
    );
    assert_eq!((put(&mut asked, 'f'), asked.count), (0, 1));
}

#[test]
fn no_two_queries_share_a_place() {
    let (mut asked, mut rng) = (Asked::default(), Rng::new(7));
    let mut held = Vec::new();
    for query in 0..10_000 {
        if held.is_empty() || rng.below(2) == 0 {
            let place = asked.next();
            asked.put(place, query);
            held.push((place, query));
        } else {
            let (place, query) = held.swap_remove(rng.below(held.len()));
            assert_eq!(asked.take(place), Some(query));
        }
        assert_eq!(asked.count, held.len());
    }
}

mod sockets {
    use super::*;

    #[test]
    fn every_socket_is_read() {
        for loops in [1, 3] {
            let sockets = [0, 1].map(|_| onetdns_core::udp::bind(LOOPBACK).unwrap());
            let addrs = [0, 1].map(|at| sockets[at].local_addr().unwrap());
            let streams = datagram_loops(Arc::new(EchoA::default()), loops);
            let _listener = streams.listen_queries(sockets.into(), PlainUdp).unwrap();
            let client = loopback_client();
            for (id, addr) in (0..).zip(addrs) {
                client.send_to(&query_wire(id, "a.example"), addr).unwrap();
                assert_eq!(answered(&client), Some(id), "루프 {loops}개");
            }
        }
    }

    type Loops = Mutex<HashSet<ThreadId>>;

    #[derive(Default)]
    struct RoundsByLoop {
        woken: Loops,
        read: Loops,
        ended: Loops,
        held: AtomicBool,
        moved: Condvar,
        gathers: AtomicBool,
        gathered: Condvar,
    }

    const TWO_LOOPS_FROM: u16 = 2 * UDP_BATCH as u16;

    fn note(loops: &Loops) {
        loops.lock().unwrap().insert(std::thread::current().id());
    }

    fn take(loops: &Loops) -> usize {
        std::mem::take(&mut *loops.lock().unwrap()).len()
    }

    impl RoundsByLoop {
        fn hold(&self, held: bool) {
            let _read = self.read.lock().unwrap();
            self.held.store(held, Ordering::Relaxed);
            self.moved.notify_all();
        }

        fn begin(&self) {
            note(&self.woken);
            self.gathered.notify_all();
            if self.gathers.load(Ordering::Relaxed) {
                let woken = self.woken.lock().unwrap();
                let alone = |woken: &mut HashSet<_>| woken.len() < 2;
                let limit = Duration::from_secs(1);
                drop(self.gathered.wait_timeout_while(woken, limit, alone));
            }
        }

        fn wait(&self, id: u16) {
            let read = self.read.lock().unwrap();
            let waits = |read: &mut HashSet<_>| {
                self.held.load(Ordering::Relaxed) || id >= TWO_LOOPS_FROM && read.len() < 2
            };
            drop(self.moved.wait_timeout_while(read, WAIT, waits));
        }
    }

    impl Handler for RoundsByLoop {
        fn lane<'a>(&'a self, _: &'a Poller) -> Box<dyn Lane + 'a> {
            let lane = EachQuery(move |packet: &[u8], _: &RequestCtx<'_>, out: &mut Writer| {
                note(&self.read);
                self.moved.notify_all();
                self.wait(id(packet));
                echo(packet, out)
            });
            Box::new(Rounds {
                began: Box::new(|| self.begin()),
                ended: Box::new(|| note(&self.ended)),
                ..Rounds::of(Box::new(lane))
            })
        }
    }

    #[test]
    fn a_datagram_wakes_one_loop_of_those_that_share_its_socket() {
        for sockets in [1, 2] {
            let loops = Arc::new(RoundsByLoop::default());
            let sockets = (0..sockets).map(|_| onetdns_core::udp::bind(LOOPBACK).unwrap());
            let sockets: Vec<_> = sockets.collect();
            let addrs = sockets.iter().map(|socket| socket.local_addr().unwrap());
            let addrs: Vec<_> = addrs.collect();
            let streams = datagram_loops(loops.clone(), 4);
            let _listener = streams.listen_queries(sockets, PlainUdp).unwrap();
            take(&loops.woken);
            let client = loopback_client();
            for (id, addr) in (0..).zip(&addrs) {
                client.send_to(&query_wire(id, "a.example"), addr).unwrap();
                assert_eq!(answered(&client), Some(id));
            }
            std::thread::sleep(Duration::from_millis(50));
            assert_eq!(take(&loops.woken), addrs.len());
        }
    }

    #[test]
    fn a_backlog_calls_the_other_loops_and_quiet_sends_them_off() {
        const QUERIES: u16 = 2 * TWO_LOOPS_FROM;
        let readers = Arc::new(RoundsByLoop::default());
        let (_listener, client, addr) = datagrams(readers.clone(), 2);
        let ask = |id| {
            client.send_to(&query_wire(id, "a.example"), addr).unwrap();
        };
        for id in 0..20 {
            ask(id);
            assert_eq!(answered(&client), Some(id));
        }
        assert_eq!(take(&readers.read), 1, "한가한데 여러 루프가 읽었습니다");

        readers.hold(true);
        for id in 0..QUERIES {
            ask(id);
        }
        wait_until("읽지 않았습니다", || {
            !readers.read.lock().unwrap().is_empty()
        });
        readers.hold(false);
        let mut answers: Vec<_> = (0..QUERIES).filter_map(|_| answered(&client)).collect();
        answers.sort_unstable();
        assert_eq!(answers, (0..QUERIES).collect::<Vec<_>>());
        assert_eq!(take(&readers.read), 2, "밀렸는데 한 루프만 읽었습니다");

        wait_until("한가해졌는데 여러 루프가 깹니다", || {
            take(&readers.woken);
            take(&readers.ended);
            readers.gathers.store(true, Ordering::Relaxed);
            ask(0);
            assert_eq!(answered(&client), Some(0));
            readers.gathers.store(false, Ordering::Relaxed);
            let woken = take(&readers.woken);
            wait_until(
                "깨어난 루프가 회차를 끝내지 않았습니다",
                || readers.ended.lock().unwrap().len() >= woken,
            );
            for id in 0..TWO_LOOPS_FROM {
                ask(id);
                assert_eq!(answered(&client), Some(id));
            }
            take(&readers.woken) == 1
        });
    }
}

mod stop {
    use super::*;

    fn asked(script: &Arc<Script>) -> (StreamListener<UdpSocket>, UdpSocket, SocketAddr) {
        let (listener, client, addr) = datagrams(script.clone(), 1);
        client
            .send_to(&query_wire(1, "miss.example"), addr)
            .unwrap();
        wait_until("레인이 질의를 묻지 않았습니다", || {
            !seen(&script.taken).is_empty() || !seen(&script.full).is_empty()
        });
        (listener, client, addr)
    }

    #[test]
    fn a_listener_that_owes_nothing_frees_its_port_at_once() {
        for loops in [1, 3] {
            let (listener, client, addr) = datagrams(Arc::new(EchoA::default()), loops);
            client.send_to(&query_wire(1, "a.example"), addr).unwrap();
            assert_eq!(answered(&client), Some(1));
            drop(listener);
            onetdns_core::udp::bind(addr).expect("버려진 리스너가 포트를 쥐고 있습니다");
        }
    }

    #[test]
    fn a_stop_waits_for_the_lane_and_no_longer() {
        wait_until("레인이 할 일을 끝냈는데 기다립니다", || {
            let script = Arc::new(Script::new(Finish::Never));
            let (mut listener, client, _) = asked(&script);
            let stopped = Instant::now();
            listener.stop_reading();
            assert!(!listener.drained());
            script.finish(Finish::Answer);
            listener.drain();
            let took = stopped.elapsed();
            assert_eq!(answered(&client), Some(1));
            took < DRAIN_LIMIT
        });
    }

    #[test]
    fn a_stopped_listener_leaves_new_datagrams_unread() {
        let script = Arc::new(Script::new(Finish::Never));
        let (mut listener, client, addr) = asked(&script);
        let successor = listener.sockets().unwrap().remove(0);
        listener.stop_reading();
        client
            .send_to(&query_wire(2, "miss.example"), addr)
            .unwrap();
        assert!(onetdns_core::poll::readable(&successor, WAIT).unwrap());
        std::thread::sleep(Duration::from_millis(100));
        let mut left = [0; 512];
        let read = successor.recv_from(&mut left);
        read.expect("멈춘 뒤에 온 질의를 읽어 버렸습니다");
        assert_eq!(id(&left), 2);
        script.finish(Finish::Answer);
        assert_eq!(answered(&client), Some(1));
    }

    #[test]
    fn a_drain_gives_what_waits_its_turn() {
        let script = Arc::new(Script::new(Finish::Answer));
        script.room.store(0, Ordering::SeqCst);
        let (mut listener, client, _) = asked(&script);
        listener.stop_reading();
        script.room.store(usize::MAX, Ordering::SeqCst);
        assert_eq!(answered(&client), Some(1));
        listener.drain();
        assert!(listener.drained());
    }

    #[test]
    fn a_stop_ends_only_its_own_listener() {
        let streams = datagram_loops(Arc::new(EchoA::default()), 1);
        let [stopped, going] = [(); 2].map(|()| {
            let socket = onetdns_core::udp::bind(LOOPBACK).unwrap();
            streams.listen_queries(vec![socket], PlainUdp).unwrap()
        });
        drop(stopped);
        let client = loopback_client();
        let query = query_wire(1, "a.example");
        client.send_to(&query, going.addr()).unwrap();
        assert_eq!(answered(&client), Some(1));
    }

    #[test]
    fn a_drain_ends_on_time_with_queries_unanswered() {
        let script = Arc::new(Script {
            side: Some(loopback_client()),
            ..Script::new(Finish::Never)
        });
        let (mut listener, client, addr) = asked(&script);
        let dropped = error_count("do53-udp", "drain");
        let stopped = Instant::now();
        listener.stop_reading();
        let shared = listener.streams.clone();
        drop(listener);
        wait_until(
            "기한이 지나도 소켓을 놓지 않았습니다",
            || onetdns_core::udp::bind(addr).is_ok(),
        );
        assert!(stopped.elapsed() >= DRAIN_LIMIT, "기다리지 않았습니다");
        assert!(error_count("do53-udp", "drain") > dropped);
        script.finish(Finish::Answer);
        shared.wake();
        assert!(hears_nothing(&client), "기한 뒤에 답했습니다");
    }

    #[test]
    fn the_loops_end_only_once_every_query_has_its_answer() {
        let script = Arc::new(Script::new(Finish::Never));
        let (listener, client, _) = asked(&script);
        drop(listener);
        std::thread::sleep(Duration::from_millis(100));
        script.finish(Finish::Answer);
        assert_eq!(answered(&client), Some(1));
        wait_until("루프가 끝나지 않았습니다", || {
            Arc::strong_count(&script) == 1
        });
    }
}
