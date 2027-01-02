use super::*;

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::ops::Range;
use std::sync::atomic::Ordering;

use onetdns_core::test_alloc;
use onetdns_core::test_sockets::query;
use onetdns_forward::odoh::{PublicConfig, TargetKey};
use onetdns_http2::ODOH_MEDIA_TYPE;
use onetdns_proto::RESPONSE_PADDING_BLOCK;
use onetdns_quic::{doq, h3};
use onetdns_runtime::stream::TestQueries;
use onetdns_tls::hpke::PrivateKey;

use crate::transport::doh3::Doh3;
use crate::transport::doq::Doq;
use crate::transport::oblivious::ObliviousDoh;
use crate::transport::testing::{
    certificate, client_config, h3_parts, h3_post, h3_request, handler, http_service, quic_client,
    quic_service, Taking, DNS_MEDIA_TYPE,
};

const PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 4433);

const PLENTY: usize = 16 << 20;

const SOCKET: usize = 1;

/// Longer than either side may hold an acknowledgment back.
const ROUND: Duration = Duration::from_millis(30);

struct Link<P: Protocol> {
    service: QuicService<P>,
    client: Connection,
    session: Option<(Route, Box<dyn DatagramSession>)>,
    queries: TestQueries,
    lane: Arc<Taking>,
    next: Next,
    start: Instant,
    full: bool,
    memory: usize,
    asked: u32,
    answered: u32,
    done: u32,
}

fn service<P: Protocol>(protocol: P, alpn: &[u8], reset: &ResetKey) -> QuicService<P> {
    let tls = certificate().with_alpn(vec![alpn.to_vec()]);
    quic_service(protocol, tls, handler(), reset, SOCKET + 1)
}

fn doq_client() -> Connection {
    quic_client(b"doq", b"CLIENTID", client_config())
}

fn doq_service(reset: &ResetKey) -> QuicService<Doq> {
    service(Doq, b"doq", reset)
}

fn doh3_service(oblivious: ObliviousDoh) -> QuicService<Doh3> {
    service(
        Doh3(http_service(handler(), oblivious)),
        b"h3",
        &ResetKey::derive(b"private key"),
    )
}

fn taking(later: bool) -> Taking {
    Taking {
        room: usize::MAX.into(),
        later,
    }
}

impl<P: Protocol> Link<P> {
    fn new(service: QuicService<P>, client: Connection, lane: Taking, memory: usize) -> Self {
        let lane = Arc::new(lane);
        Self {
            start: service.epoch,
            service,
            client,
            session: None,
            queries: TestQueries::new(lane.clone()),
            lane,
            next: Next::Input,
            full: false,
            memory,
            asked: 0,
            answered: 0,
            done: 0,
        }
    }

    fn session(&mut self) -> &mut dyn DatagramSession {
        &mut *self.session.as_mut().expect("연결이 없습니다").1
    }

    fn waiting(&self) -> u32 {
        if !self.lane.later {
            return 0;
        }
        let taken = usize::MAX - self.lane.room.load(Ordering::Relaxed);
        taken as u32 - self.answered
    }

    fn held(&self) -> usize {
        let session = self.session.as_ref();
        session.map_or(0, |(_, session)| session.held())
    }

    fn room(&self) -> usize {
        self.memory.saturating_sub(self.held())
    }

    fn close_seen(&self) -> Option<(u64, Option<u64>)> {
        let close = self.client.peer_close();
        close.map(|close| (close.error_code, close.frame_type))
    }

    fn pass(&mut self, time: Duration) {
        self.queries.wait(time);
        let now = self.queries.now();
        if let Some((_, session)) = &mut self.session {
            if session.due().is_some_and(|due| due <= now) {
                session.on_timeout(now);
            }
        }
    }

    fn arrive(&mut self, datagram: &mut [u8]) {
        let routes = self
            .service
            .routes(datagram, PEER)
            .map(|route| route.unwrap_or(0));
        let known = self.session.as_mut();
        if let Some((_, session)) = known.filter(|(route, _)| routes.contains(route)) {
            let queries = &mut self.queries;
            self.next = queries.with(|queries| session.receive(datagram, queries));
            return;
        }
        let mut reply = Vec::new();
        let (service, full) = (&self.service, self.full);
        match service.greet(SOCKET, datagram, PEER, full, &mut reply) {
            Greeting::Ignore => {}
            Greeting::Reply => {
                let _ = self.client.recv_datagram(&mut reply);
            }
            Greeting::Open { route, ticket } => {
                let (room, now) = (self.room(), self.queries.now());
                let session = service.open(SOCKET, route, ticket, PEER, room, now);
                self.session = Some((route, session));
                self.arrive(datagram);
            }
        }
    }

    fn client_sent(&mut self) -> Vec<Vec<u8>> {
        let now = (self.queries.now() - self.start).as_millis() as u64;
        self.client.set_now(now);
        self.client.on_timeout(now);
        let next = || {
            let mut datagram = Vec::new();
            self.client.next_datagram(&mut datagram).then_some(datagram)
        };
        std::iter::from_fn(next).collect()
    }

    fn send(&mut self) {
        for mut datagram in self.client_sent() {
            self.arrive(&mut datagram);
        }
    }

    fn sent(&mut self) -> Vec<Vec<u8>> {
        let now = self.queries.now();
        let next = || {
            let mut datagram = Vec::new();
            let any = self.session().transmit(now, &mut datagram);
            any.then_some(datagram)
        };
        std::iter::from_fn(next).collect()
    }

    fn settle(&mut self) {
        if self.session.is_none() {
            return;
        }
        let room = self.room();
        self.session().allow(room);
        let mut sent = self.sent();
        if self.held() > self.memory {
            let now = self.queries.now();
            self.session().close(Ending::Overload, now);
            sent.extend(self.sent());
        }
        for mut datagram in sent {
            let _ = self.client.recv_datagram(&mut datagram);
        }
    }

    fn exchange(&mut self) {
        self.pass(ROUND);
        self.send();
        self.settle();
    }

    fn resume(&mut self) {
        let (_, session) = self.session.as_mut().unwrap();
        self.next = self.queries.with(|queries| session.resume(queries));
        self.settle();
    }

    fn met(mut self) -> Self {
        for _ in 0..5 {
            self.exchange();
        }
        assert!(self.client.is_handshake_complete());
        self
    }

    fn answer(&mut self, wire: &[u8]) {
        while self.waiting() > 0 {
            let stream = self.answered;
            self.session().answer(stream, wire);
            self.answered += 1;
        }
    }

    fn answers(&mut self) -> Vec<(u64, Vec<u8>)> {
        std::iter::from_fn(|| self.client.next_stream_request()).collect()
    }
}

impl Link<Doq> {
    fn doq(lane: Taking, memory: usize) -> Self {
        let service = doq_service(&ResetKey::derive(b"private key"));
        Self::new(service, doq_client(), lane, memory).met()
    }

    fn ask(&mut self, query: &[u8], times: u32) {
        for _ in 0..times {
            let stream = u64::from(self.asked) * 4;
            self.client.send_dns_message(stream, query).unwrap();
            self.asked += 1;
        }
    }

    fn finish(&mut self, bytes: usize) {
        for _ in 0..1_000 {
            self.exchange();
            self.answer(&vec![0; bytes]);
            self.settle();
            self.done += self.answers().len() as u32;
            let lost = (self.close_seen(), self.client.next_reset());
            assert_eq!(lost, (None, None), "답 {bytes} 바이트");
            if self.done == self.asked {
                return;
            }
        }
        panic!("답 {bytes} 바이트: {}개 중 {}개", self.asked, self.done);
    }
}

impl Link<Doh3> {
    fn doh3(lane: Taking, memory: usize) -> Self {
        Self::serving(ObliviousDoh::default(), lane, memory)
    }

    fn serving(oblivious: ObliviousDoh, lane: Taking, memory: usize) -> Self {
        let mut client = quic_client(b"h3", b"CLIENTID", client_config());
        client.read_streams_as_they_arrive();
        Self::new(doh3_service(oblivious), client, lane, memory).met()
    }

    fn target(lane: Taking) -> (Self, PublicConfig) {
        let key = TargetKey::new(PrivateKey::generate());
        let config = PublicConfig::from_configs(&key.configs()).unwrap();
        (
            Self::serving(ObliviousDoh::target(key), lane, PLENTY),
            config,
        )
    }

    fn post(&mut self, stream: u64, media: &str, body: &[u8]) {
        let request = h3_request("POST", "/dns-query", media, body);
        self.client.send_stream(stream, &request, true).unwrap();
    }

    fn responses(&mut self) -> Vec<(u64, Vec<u8>)> {
        let mut responses = BTreeMap::<u64, Vec<u8>>::new();
        while let Some((stream, data, _)) = self.client.next_readable() {
            // The server opens odd streams of its own.
            if stream % 2 == 0 {
                responses.entry(stream).or_default().extend(data);
            }
        }
        let bodies = responses.into_iter().map(|(stream, response)| {
            let (fields, body) = h3_parts(&response);
            assert_eq!(fields.get(b":status"), Some(&b"200"[..]));
            (stream, body)
        });
        bodies.collect()
    }
}

fn busy_query() -> Vec<u8> {
    query(0, "busy.test")
}

fn first_datagram(client: &mut Connection) -> Vec<u8> {
    let mut datagram = Vec::new();
    assert!(client.next_datagram(&mut datagram));
    datagram
}

#[test]
fn each_datagram_of_a_hello_leads_to_one_connection() {
    let service = doq_service(&ResetKey::derive(b"private key"));
    let mut client = doq_client();
    let hello = [(); 2].map(|()| first_datagram(&mut client));
    let opened = |datagram: &[u8], client| {
        let greeting = service.greet(SOCKET, datagram, client, false, &mut Vec::new());
        match greeting {
            Greeting::Open { route, .. } => route,
            Greeting::Reply | Greeting::Ignore => panic!("연결을 열지 않았습니다"),
        }
    };
    let route = opened(&hello[0], PEER);
    for datagram in &hello {
        assert_eq!(opened(datagram, PEER), route);
        assert!(service.routes(datagram, PEER).contains(&Some(route)));
    }

    let elsewhere = SocketAddr::from(([192, 0, 2, 2], PEER.port()));
    let mut another = hello[0].clone();
    let id = another.windows(8).position(|bytes| bytes == b"SERVERID");
    another[id.unwrap()] = b'C';
    for (datagram, client) in [(&hello[0], elsewhere), (&another, PEER)] {
        assert_ne!(opened(datagram, client), route);
        assert!(!service.routes(datagram, client).contains(&Some(route)));
    }
}

#[test]
fn a_client_proves_its_address_first_only_when_too_many_have_not() {
    static UNVALIDATED: Places = Places::new();
    let limit = UNVALIDATED_PER_SOCKET * (SOCKET + 1);
    for (full, others, retried) in [
        (false, limit - 1, false),
        (false, limit, true),
        (true, 0, true),
    ] {
        let others: Vec<_> = (0..others).map(|_| UNVALIDATED.take(usize::MAX)).collect();
        let mut service = doq_service(&ResetKey::derive(b"private key"));
        service.unvalidated = &UNVALIDATED;
        let mut link = Link::new(service, doq_client(), taking(false), PLENTY);
        link.full = full;
        link.send();
        assert_eq!(link.session.is_none(), retried);
        let mut link = link.met();
        assert_eq!(UNVALIDATED.held(), others.len());
        link.ask(&busy_query(), 1);
        link.exchange();
        assert_eq!(link.answers(), [(0, busy_query())]);
    }
}

#[test]
fn a_connection_is_counted_until_the_client_proves_its_address() {
    static UNVALIDATED: Places = Places::new();
    for alpn in [b"doq", b"dot"] {
        let mut service = doq_service(&ResetKey::derive(b"private key"));
        service.unvalidated = &UNVALIDATED;
        let client = quic_client(alpn, b"CLIENTID", client_config());
        let mut link = Link::new(service, client, taking(false), PLENTY);
        link.exchange();
        assert_eq!(UNVALIDATED.held(), 1);
        link.exchange();
        let accepted = link.close_seen().is_none();
        assert_eq!(accepted, alpn == b"doq");
        assert_eq!(UNVALIDATED.held(), usize::from(!accepted));
        link.session = None;
        assert_eq!(UNVALIDATED.held(), 0);
    }
}

#[test]
fn an_initial_below_the_minimum_gets_no_answer() {
    let service = doq_service(&ResetKey::derive(b"private key"));
    let initial = first_datagram(&mut doq_client());
    let small = &initial[..onetdns_quic::MIN_INITIAL_DATAGRAM - 1];
    for full in [false, true] {
        let mut reply = Vec::new();
        let greeting = service.greet(0, small, PEER, full, &mut reply);
        assert!(matches!(greeting, Greeting::Ignore) && reply.is_empty());
        let greeting = service.greet(0, &initial, PEER, full, &mut reply);
        assert_eq!(matches!(greeting, Greeting::Open { .. }), !full);
        assert_eq!(matches!(greeting, Greeting::Reply), full);
        assert_eq!(reply.is_empty(), !full);
    }
}

#[test]
fn a_client_of_another_version_is_told_ours_with_or_without_room() {
    let service = doq_service(&ResetKey::derive(b"private key"));
    let mut initial = first_datagram(&mut doq_client());
    initial[1..5].copy_from_slice(&0x6b33_43cf_u32.to_be_bytes());
    let small = &initial[..onetdns_quic::MIN_INITIAL_DATAGRAM - 1];
    for full in [false, true] {
        for (datagram, told) in [(&initial[..], true), (small, false)] {
            let mut reply = Vec::new();
            let greeting = service.greet(SOCKET, datagram, PEER, full, &mut reply);
            assert_eq!(matches!(greeting, Greeting::Reply), told);
            assert_eq!(matches!(greeting, Greeting::Ignore), !told);
            assert_eq!(reply.ends_with(&1_u32.to_be_bytes()), told);
        }
    }
}

#[test]
fn a_retry_gives_an_id_no_one_can_foretell() {
    let service = doq_service(&ResetKey::derive(b"private key"));
    let [one, another] = [(); 2].map(|()| {
        let (mut client, mut retry) = (doq_client(), Vec::new());
        service.greet(0, &first_datagram(&mut client), PEER, true, &mut retry);
        client.recv_datagram(&mut retry).unwrap();
        let initial = first_datagram(&mut client);
        let given = packet::destination_connection_id(&initial, CID_LEN);
        given.unwrap().to_vec()
    });
    assert_ne!(one, another);
}

#[test]
fn a_retry_token_lasts_as_long_as_an_idle_connection() {
    let mut service = doq_service(&ResetKey::derive(b"private key"));
    let mut client = doq_client();
    let mut retry = Vec::new();
    service.greet(0, &first_datagram(&mut client), PEER, true, &mut retry);
    client.recv_datagram(&mut retry).unwrap();
    let with_token = first_datagram(&mut client);

    let issued = service.epoch;
    let millisecond = Duration::from_millis(1);
    let another = SocketAddr::from(([192, 0, 2, 2], PEER.port()));
    let (proven, as_without_one) = ([Some(true); 2], [None, Some(false)]);
    for (age, client, expected) in [
        (IDLE_TIMEOUT - Duration::from_secs(1), PEER, proven),
        (IDLE_TIMEOUT + millisecond, PEER, as_without_one),
        (Duration::ZERO, another, as_without_one),
    ] {
        service.epoch = issued.checked_sub(age).unwrap();
        let opened = [true, false].map(|full| {
            match service.greet(0, &with_token, client, full, &mut Vec::new()) {
                Greeting::Open { ticket, .. } => Some(!ticket.is_empty()),
                Greeting::Reply => None,
                Greeting::Ignore => panic!("{age:?} 지난 토큰을 {client} 가 내자 버렸습니다"),
            }
        });
        assert_eq!(opened, expected, "{age:?} 지난 토큰을 {client} 가 냈습니다");
    }
}

#[test]
fn restarted_listener_resets_a_connection_it_does_not_have() {
    let key = ResetKey::derive(b"private key");
    let mut link = Link::new(doq_service(&key), doq_client(), taking(false), PLENTY).met();
    link.session = None;
    for (key, resets) in [(ResetKey::derive(b"other key"), false), (key, true)] {
        link.service = doq_service(&key);
        link.ask(&busy_query(), 1);
        link.exchange();
        assert_eq!(link.client.reset_received(), resets);
        assert_eq!(link.client.is_closed(), resets);
    }
}

#[test]
fn only_a_short_header_draws_a_reset() {
    let service = doq_service(&ResetKey::derive(b"private key"));
    let mut datagram = first_datagram(&mut doq_client());
    for (handshake, short) in [(0xe0, false), (0x40, true)].map(|(first, short)| {
        datagram[0] = first;
        (datagram.clone(), short)
    }) {
        let mut reply = Vec::new();
        let greeting = service.greet(SOCKET, &handshake, PEER, false, &mut reply);
        assert_eq!(matches!(greeting, Greeting::Reply), short);
        assert_eq!(!reply.is_empty(), short);
    }
}

#[test]
fn doq_answers_client_with_zero_length_connection_id() {
    let client = quic_client(b"doq", b"", client_config());
    let service = doq_service(&ResetKey::derive(b"private key"));
    let mut link = Link::new(service, client, taking(false), PLENTY).met();
    link.ask(&busy_query(), 1);
    link.exchange();
    assert_eq!(link.answers(), [(0, busy_query())]);
}

#[test]
fn rejected_handshake_reaches_the_client() {
    let mut tls = certificate().with_alpn(vec![b"doq".to_vec()]);
    let ca = [tls.identity.chain()[0].as_slice()];
    tls.client_ca = Some(Arc::new(onetdns_tls::TrustStore::from_ders(ca)));
    let service = quic_service(
        Doq,
        tls,
        handler(),
        &ResetKey::derive(b"private key"),
        SOCKET + 1,
    );
    let mut link = Link::new(service, doq_client(), taking(false), PLENTY);
    for _ in 0..5 {
        link.exchange();
    }
    let (code, _) = link.close_seen().expect("종료 사유를 보내지 않았습니다");
    assert_eq!(
        code,
        0x100 + 116,
        "certificate_required 를 담은 CRYPTO_ERROR"
    );
}

#[test]
fn a_handshake_waits_for_its_turn() {
    let service = doq_service(&ResetKey::derive(b"private key"));
    let mut link = Link::new(service, doq_client(), taking(false), PLENTY);
    link.queries.turn = false;
    for _ in 0..5 {
        link.exchange();
    }
    assert_eq!(link.next, Next::Handshake);
    assert!(!link.client.can_send_app());
    link.queries.turn = true;
    link.resume();
    assert_eq!(link.next, Next::Input);
    assert!(link.met().client.is_handshake_complete());
}

#[test]
fn a_query_without_room_in_the_lane_waits_ahead_of_the_rest() {
    let mut link = Link::doq(Taking::default(), PLENTY);
    link.ask(&busy_query(), 3);
    link.exchange();
    assert_eq!(link.next, Next::Room);
    assert!(!link.session().is_delivered(), "기다리는 질의를 잊었습니다");
    for (room, next, streams) in [(1, Next::Room, &[0][..]), (9, Next::Input, &[4, 8])] {
        link.lane.room.store(room, Ordering::Relaxed);
        link.resume();
        assert_eq!(link.next, next);
        let answers = link.answers();
        let answered: Vec<u64> = answers.iter().map(|answer| answer.0).collect();
        assert_eq!(answered, streams);
        assert!(answers.iter().all(|answer| answer.1 == busy_query()));
    }
}

#[test]
fn doq_server_pto_retransmits_without_new_client_packets() {
    let mut link = Link::doq(taking(false), PLENTY);
    link.ask(&busy_query(), 1);
    link.pass(ROUND);
    link.send();
    assert!(!link.sent().is_empty());
    for _ in 0..5 {
        let due = link.session().due().unwrap();
        link.pass(due.saturating_duration_since(link.queries.now()));
        link.settle();
    }
    assert_eq!(link.answers(), [(0, busy_query())]);
}

#[test]
fn doq_datagrams_tell_only_how_many_padding_blocks_an_answer_fills() {
    let length_for = |answer: u16| {
        let mut link = Link::doq(taking(true), PLENTY);
        link.ask(&query(0, "allowed.test"), 1);
        link.send();
        link.answer(&vec![0; answer.into()]);
        let sent = link.sent();
        assert_eq!(sent.len(), 1, "답 {answer}바이트");
        sent[0].len()
    };
    let one_block = length_for(1);
    assert_eq!(length_for(RESPONSE_PADDING_BLOCK), one_block);
    let two_blocks = one_block + doq::stream_bytes(RESPONSE_PADDING_BLOCK);
    assert_eq!(length_for(RESPONSE_PADDING_BLOCK + 1), two_blocks);
}

#[test]
fn a_connection_is_idle_once_its_last_answer_is_acknowledged() {
    let mut link = Link::doq(taking(false), PLENTY);
    link.exchange();
    assert!(link.session().is_delivered());
    link.ask(&busy_query(), 1);
    link.exchange();
    assert_eq!(link.answers().len(), 1);
    assert!(!link.session().is_delivered());
    link.exchange();
    assert!(link.session().is_delivered());
}

#[test]
fn a_connection_is_first_allowed_what_it_has_room_for() {
    let stream = Connection::PEER_STREAM_BYTES
        + 2 * MAX_DNS_WIRE_LEN
        + Connection::sent_packets_bytes(MAX_DNS_WIRE_LEN);
    let one = doq::MAX_STREAM_BYTES as u64;
    let queries = |streams: u64| streams * MAX_DNS_WIRE_LEN as u64;
    for (room, first) in [
        (stream - 1, (1, one, 0)),
        (3 * stream - 1, (2, queries(2), 0)),
        (3 * stream, (3, queries(3), 0)),
    ] {
        let link = Link::doq(taking(false), room - QuicSession::<Doq>::SPARE);
        let allowed = link.client.peer_transport_params().map(|params| {
            (
                params.initial_max_streams_bidi,
                params.initial_max_data,
                params.initial_max_streams_uni,
            )
        });
        assert_eq!(allowed, Some(first), "자리 {room} 바이트");
    }
}

fn assert_small_messages_earn_streams<P: Protocol>(mut link: Link<P>, request: &[u8]) {
    let ask = |link: &mut Link<P>, streams: Range<u32>| {
        for stream in streams.map(|at| u64::from(at) * 4) {
            link.client.send_stream(stream, request, true).unwrap();
        }
        for _ in 0..20 {
            link.exchange();
        }
    };
    ask(&mut link, 0..1);
    link.answer(&busy_query());
    link.settle();
    let params = link.client.peer_transport_params().unwrap();
    let more = 4 * params.initial_max_streams_bidi as u32;
    ask(&mut link, 1..1 + more);
    let taken = link.waiting();
    assert_eq!(
        taken, more,
        "질의와 답 가운데 하나만 작다고 알면 두 배쯤에 그칩니다"
    );
}

#[test]
fn a_peer_with_room_gets_more_streams_than_it_was_first_allowed() {
    let query = doq::message(&busy_query()).unwrap();
    assert_small_messages_earn_streams(Link::doq(taking(true), PLENTY), &query);
    let request = h3_post("/dns-query", &busy_query());
    assert_small_messages_earn_streams(Link::doh3(taking(true), PLENTY), &request);
}

#[test]
fn a_busy_peer_waits_for_streams_instead_of_overrunning_the_budget() {
    for (answer, memory, queries) in [
        (60 << 10, 240 << 10, 16),
        (32 << 10, 256 << 10, 32),
        (8 << 10, 256 << 10, 128),
        (100, 64 << 10, 512),
    ] {
        let mut link = Link::doq(taking(true), memory);
        link.ask(&busy_query(), queries);
        link.finish(answer);
    }
}

#[test]
fn a_peer_waiting_for_answers_is_held_to_its_room() {
    let mut link = Link::doq(taking(true), 64 << 10);
    link.ask(&busy_query(), 1);
    link.finish(100);
    link.ask(&busy_query(), 511);
    for _ in 0..20 {
        link.exchange();
    }
    assert!((2..511).contains(&link.waiting()), "{}", link.waiting());
    link.finish(100);
}

fn largest_query() -> Vec<u8> {
    let mut query = onetdns_proto::Message::parse(&busy_query()).unwrap();
    query.edns = Some(onetdns_proto::Edns {
        pad_to: MAX_DNS_WIRE_LEN as u16,
        ..Default::default()
    });
    let wire = query.try_encode().unwrap();
    assert_eq!(wire.len(), MAX_DNS_WIRE_LEN);
    wire
}

#[test]
fn a_peer_sends_past_its_first_window_and_then_its_largest_query() {
    let mut link = Link::doq(taking(true), 256 << 10);
    link.ask(&busy_query(), 1);
    link.finish(100);
    let first = link
        .client
        .peer_transport_params()
        .unwrap()
        .initial_max_data;
    let stream = 2 + busy_query().len() as u64;
    link.ask(&busy_query(), (first / stream) as u32 + 1);
    link.finish(100);
    link.ask(&largest_query(), 1);
    link.finish(100);
}

#[test]
fn requests_held_back_by_their_last_byte_still_finish() {
    let mut link = Link::doq(taking(true), 320 << 10);
    link.ask(&busy_query(), 1);
    link.finish(100);
    let stream = doq::message(&largest_query()).unwrap();
    let (most, last) = stream.split_at(stream.len() - 1);
    let ids = [link.asked, link.asked + 1].map(|index| u64::from(index) * 4);
    for id in ids {
        link.client.send_stream(id, most, false).unwrap();
    }
    for _ in 0..40 {
        link.exchange();
    }
    assert!(
        link.client.is_delivered(),
        "끝나지 않은 요청이 요청 하나 분량을 채우자 더 받지 않았습니다"
    );
    for id in ids {
        link.client.send_stream(id, last, true).unwrap();
    }
    link.asked += 2;
    link.finish(100);
}

#[test]
fn an_unfinished_request_that_fills_the_room_earns_no_more_streams() {
    let mut link = Link::doq(taking(true), 8 << 10);
    link.ask(&busy_query(), 1);
    link.finish(100);
    let unfinished = [0xff; CONNECTION_BYTES];
    link.client.send_stream(4, &unfinished, false).unwrap();
    link.asked += 1;
    link.ask(&busy_query(), 256);
    for _ in 0..512 {
        link.pass(ROUND);
        link.send();
        while link.waiting() > 0 {
            link.answered += 1;
            let stream = link.answered;
            link.session().answer(stream, &[0; 100]);
        }
        link.session().allow(0);
        for mut datagram in link.sent() {
            let _ = link.client.recv_datagram(&mut datagram);
        }
    }
    let answered = link.answers().len();
    assert!((1..256).contains(&answered), "{answered}");
}

#[test]
fn unfinished_requests_fill_the_budget_and_then_close() {
    let mut link = Link::doq(taking(true), 256 << 10);
    link.ask(&busy_query(), 1);
    link.finish(100);
    let unfinished = [0xff; 4096];
    for index in 0..2 * link.memory / unfinished.len() {
        let id = (u64::from(link.asked) + index as u64) * 4;
        link.client.send_stream(id, &unfinished, false).unwrap();
    }
    for _ in 0..1_000 {
        link.exchange();
        if link.close_seen().is_some() {
            break;
        }
    }
    assert_eq!(link.close_seen(), Some((doq::EXCESSIVE_LOAD, None)));
}

#[test]
fn answers_a_peer_does_not_read_wait_on_its_connection() {
    let mut link = Link::doq(taking(true), PLENTY);
    link.ask(&busy_query(), 32);
    link.exchange();
    assert_eq!(link.waiting(), 32);
    let answer = vec![0x5a; MAX_DNS_WIRE_LEN];
    link.answer(&answer);
    assert!(link.held() >= 32 * answer.len() - CONNECTION_BYTES);
    for _ in 0..200 {
        link.exchange();
        link.done += link.answers().len() as u32;
    }
    assert_eq!((link.done, link.close_seen()), (32, None));
    assert!(link.held() < answer.len());
}

#[test]
fn an_idle_peer_may_always_ask_once_more() {
    let answer = 20_000;
    let mut link = Link::doq(taking(true), 4 * answer);
    link.ask(&busy_query(), 1);
    link.finish(answer);
    for _ in 0..3 {
        link.exchange();
    }
    link.memory = link.held() + answer / 2;
    for _ in 0..20 {
        link.ask(&busy_query(), 1);
        link.finish(100);
    }
}

fn leaves_one_unanswered<P: Protocol>(mut link: Link<P>, request: &[u8], error: u64) {
    for stream in [0, 4] {
        link.client.send_stream(stream, request, true).unwrap();
    }
    link.exchange();
    assert_eq!(link.waiting(), 2);
    link.session().answer(0, &[]);
    link.session().answer(1, &busy_query());
    link.settle();
    assert_eq!(link.client.next_reset(), Some((0, error)));
    assert_eq!(link.client.next_reset(), None);
    let streams = std::iter::from_fn(|| link.client.next_readable()).map(|data| data.0);
    let answered: Vec<u64> = streams.filter(|id| id % 2 == 0).collect();
    assert_eq!(answered, [4]);
    assert!(!link.client.is_closed());
}

#[test]
fn an_unanswered_query_resets_only_its_stream() {
    let query = busy_query();
    let request = doq::message(&query).unwrap();
    let link = Link::doq(taking(true), PLENTY);
    leaves_one_unanswered(link, &request, doq::UNSPECIFIED_ERROR);
    let request = h3_post("/dns-query", &query);
    let link = Link::doh3(taking(true), PLENTY);
    leaves_one_unanswered(link, &request, h3::H3_REQUEST_CANCELLED);
}

#[test]
fn late_answer_to_a_closed_stream_keeps_the_connection() {
    let mut link = Link::doq(taking(true), PLENTY);
    link.ask(&busy_query(), 2);
    link.exchange();
    link.client.abandon(0, 3);
    link.exchange();
    link.answer(&busy_query());
    link.settle();
    assert_eq!(link.answers(), [(4, busy_query())]);
    link.ask(&busy_query(), 1);
    link.exchange();
    assert_eq!((link.waiting(), link.close_seen()), (1, None));
}

#[test]
fn a_doq_query_that_breaks_the_rules_closes_its_connection() {
    let mut nonzero = busy_query();
    nonzero[1] = 1;
    let mut response = busy_query();
    response[2] |= 0x80;
    let short = busy_query()[..11].to_vec();
    let unreadable = busy_query()[..13].to_vec();
    for (query, breaks) in [
        (nonzero, true),
        (response, true),
        (short, true),
        (unreadable, false),
    ] {
        let mut link = Link::doq(taking(true), PLENTY);
        link.ask(&query, 1);
        link.ask(&busy_query(), 1);
        link.exchange();
        let error = breaks.then_some((doq::PROTOCOL_ERROR, None));
        assert_eq!(link.close_seen(), error, "{query:?}");
        assert_eq!(link.waiting(), if breaks { 0 } else { 2 });
    }
}

fn closed_with<P: Protocol>(mut link: Link<P>, why: Ending) -> Option<(u64, Option<u64>)> {
    let now = link.queries.now();
    link.session().close(why, now);
    link.settle();
    link.close_seen()
}

#[test]
/// DoQ codes are from RFC 9250, DoH3 codes from RFC 9114.
fn abandoned_connections_report_rfc_error_codes() {
    for (why, doq, h3) in [
        (Ending::Stopped, 0x0, 0x100),
        (Ending::Overload, 0x4, 0x107),
    ] {
        let link = Link::doq(taking(false), PLENTY);
        assert_eq!(closed_with(link, why), Some((doq, None)), "{why:?}");
        let link = Link::doh3(taking(false), PLENTY);
        assert_eq!(closed_with(link, why), Some((h3, None)), "{why:?}");
    }
}

#[test]
fn closed_connection_stays_until_its_closing_period_ends() {
    let mut link = Link::doq(taking(true), PLENTY);
    link.ask(&busy_query(), 1);
    link.exchange();
    let now = link.queries.now();
    link.session().close(Ending::Overload, now);
    assert_eq!(link.sent().len(), 1);
    let over = link.session().due().expect("종료 기간 없이 버렸습니다");
    assert!(over > now && over <= now + IDLE_TIMEOUT);

    link.answer(&busy_query());
    assert!(link.sent().is_empty(), "늦은 답을 실었습니다");
    link.ask(&busy_query(), 1);
    link.send();
    assert_eq!(link.waiting(), 0, "늦은 질의를 받았습니다");
    link.settle();
    assert_eq!(link.close_seen(), Some((doq::EXCESSIVE_LOAD, None)));

    let millisecond = Duration::from_millis(1);
    link.pass(over - now - millisecond);
    assert_eq!(link.session().due(), Some(over));
    link.pass(millisecond);
    assert_eq!(link.session().due(), None);
}

#[test]
fn a_closing_period_starts_when_the_connection_closes() {
    let mut link = Link::doq(Taking::default(), PLENTY);
    let mut nonzero = busy_query();
    nonzero[1] = 1;
    link.ask(&busy_query(), 1);
    link.ask(&nonzero, 1);
    link.exchange();
    assert_eq!(link.next, Next::Room);
    let waited = Duration::from_secs(5);
    link.queries.wait(waited);
    link.lane.room.store(1, Ordering::Relaxed);
    link.resume();
    assert_eq!(link.close_seen(), Some((doq::PROTOCOL_ERROR, None)));
    let now = link.queries.now();
    assert!(link.session().due().is_some_and(|over| over > now));
}

#[test]
fn a_session_goes_by_the_time_of_each_call() {
    let mut link = Link::doq(taking(true), PLENTY);
    link.exchange();
    let later = Duration::from_secs(5);

    link.queries.wait(later);
    link.ask(&busy_query(), 1);
    link.send();
    let now = link.queries.now();
    assert!(link.session().due() > Some(now), "받은 때");

    link.queries.wait(later);
    link.answer(&busy_query());
    link.sent();
    let now = link.queries.now();
    assert!(link.session().due() > Some(now), "보낸 때");

    link.queries.wait(later);
    let now = link.queries.now();
    link.session().close(Ending::Stopped, now);
    assert!(link.session().due() > Some(now), "닫은 때");
}

#[test]
fn a_closing_period_is_no_longer_than_an_idle_connection_is_kept() {
    let mut link = Link::doq(taking(false), PLENTY);
    link.ask(&busy_query(), 1);
    link.exchange();
    link.queries.wait(ROUND);
    let acknowledged = link.client_sent();
    link.queries.wait(IDLE_TIMEOUT / 2);
    for mut datagram in acknowledged {
        link.arrive(&mut datagram);
    }
    let now = link.queries.now();
    link.session().close(Ending::Overload, now);
    assert_eq!(link.session().due(), Some(now + IDLE_TIMEOUT));
}

#[test]
fn resets_do_not_pile_up() {
    let mut link = Link::doq(taking(false), PLENTY);
    let mut held_after = |rounds| {
        for _ in 0..rounds {
            for _ in 0..50 {
                let stream = u64::from(link.asked) * 4;
                link.client.send_stream(stream, b"\x00", false).unwrap();
                link.client.abandon(stream, 0);
                link.asked += 1;
            }
            link.exchange();
        }
        assert_eq!(link.close_seen(), None);
        link.held()
    };
    assert_eq!(held_after(10), held_after(50));
}

#[test]
fn a_query_without_room_is_held_until_the_connection_closes() {
    let mut link = Link::doq(Taking::default(), PLENTY);
    link.ask(&largest_query(), 1);
    while link.next != Next::Room {
        link.exchange();
    }
    assert!(link.held() > MAX_DNS_WIRE_LEN - CONNECTION_BYTES);
    let now = link.queries.now();
    link.session().close(Ending::Overload, now);
    let with = test_alloc::held();
    link.session = None;
    assert!(with - test_alloc::held() < MAX_DNS_WIRE_LEN as i64);
}

#[test]
fn quiet_peer_with_unfinished_streams_is_dropped_at_the_idle_deadline() {
    let mut link = Link::doq(taking(true), PLENTY);
    let unfinished = [0xff; 512];
    let params = link.client.peer_transport_params().unwrap();
    let streams = params.initial_max_streams_bidi;
    for index in 0..streams {
        let client = &mut link.client;
        client.send_stream(index * 4, &unfinished, false).unwrap();
    }
    let quiet = link.queries.now();
    for _ in 0..10 {
        link.exchange();
    }
    assert!(link.held() >= streams as usize * unfinished.len() - CONNECTION_BYTES);
    while let Some(due) = link.session().due() {
        let now = link.queries.now();
        assert!(due <= quiet + 2 * IDLE_TIMEOUT, "연결이 끝나지 않습니다");
        link.pass(due.saturating_duration_since(now));
        link.sent();
    }
    assert!(link.queries.now() >= quiet + IDLE_TIMEOUT);
    assert_eq!(link.held(), 0);
}

#[test]
fn sealed_queries_over_http3_are_opened_once_and_in_turns() {
    let (mut link, config) = Link::target(Taking::default());
    let query = busy_query();
    let pending = [0, 4].map(|stream| {
        let (message, pending) = config.seal_query(&query).unwrap();
        link.post(stream, ODOH_MEDIA_TYPE, &message);
        pending
    });
    link.queries.turn = false;
    link.exchange();
    assert_eq!(link.next, Next::Handshake);
    assert!(!link.session().is_delivered(), "기다리는 질의를 잊었습니다");

    link.queries.turn = true;
    link.resume();
    assert_eq!(link.next, Next::Room);

    link.queries.turn = false;
    link.lane.room.store(2, Ordering::Relaxed);
    link.resume();
    assert_eq!(link.next, Next::Handshake);
    let first = link.responses();
    link.queries.turn = true;
    link.resume();
    assert_eq!(link.next, Next::Input);
    let second = link.responses();
    for (stream, pending, answers) in [(0, &pending[0], first), (4, &pending[1], second)] {
        let [(answered, sealed)] = &answers[..] else {
            panic!("답이 {}개 왔습니다", answers.len());
        };
        assert_eq!(*answered, stream);
        assert_eq!(pending.open_response(sealed).unwrap(), query);
    }
}

#[test]
fn a_late_answer_is_sealed_only_for_the_stream_that_asked_so() {
    let (mut link, config) = Link::target(taking(true));
    let query = busy_query();
    link.post(0, DNS_MEDIA_TYPE, &query);
    let (message, pending) = config.seal_query(&query).unwrap();
    link.post(4, ODOH_MEDIA_TYPE, &message);
    link.post(8, DNS_MEDIA_TYPE, &query);
    link.exchange();
    assert_eq!(link.waiting(), 3);
    link.answer(&query);
    link.settle();
    let answers = link.responses();
    let [(0, first), (4, sealed), (8, last)] = &answers[..] else {
        panic!("답이 {}개 왔습니다", answers.len());
    };
    assert_eq!((first, last), (&query, &query));
    assert_eq!(pending.open_response(sealed).unwrap(), query);
    link.exchange();
    assert!(link.session().is_delivered());
}

#[test]
fn a_connection_sends_what_it_has_while_a_query_waits_for_its_turn() {
    let (mut link, config) = Link::target(taking(true));
    let query = busy_query();
    link.post(0, DNS_MEDIA_TYPE, &query);
    link.exchange();
    link.queries.turn = false;
    let (message, _) = config.seal_query(&query).unwrap();
    link.post(4, ODOH_MEDIA_TYPE, &message);
    link.exchange();
    assert_eq!((link.next, link.waiting()), (Next::Handshake, 1));
    link.answer(&query);
    link.settle();
    assert_eq!(link.responses(), [(0, query)]);
}

#[test]
fn a_stopping_doh3_connection_refuses_new_requests() {
    let request = h3_post("/dns-query", &busy_query());
    let mut link = Link::doh3(taking(true), PLENTY);
    link.client.send_stream(0, &request, true).unwrap();
    link.exchange();
    let now = link.queries.now();
    link.session().stop(now);
    link.client.send_stream(4, &request, true).unwrap();
    link.exchange();
    assert_eq!(link.waiting(), 1);
    assert_eq!(link.client.next_reset(), Some((4, 0x10b)));
    link.answer(&busy_query());
    link.settle();
    let answered = std::iter::from_fn(|| link.client.next_readable()).any(|data| data.0 == 0);
    assert!(answered && link.close_seen().is_none());
}

#[test]
fn a_doh3_connection_stopped_in_its_handshake_closes() {
    let client = quic_client(b"h3", b"CLIENTID", client_config());
    let mut link = Link::new(
        doh3_service(ObliviousDoh::default()),
        client,
        taking(false),
        PLENTY,
    );
    link.queries.turn = false;
    // The first round proves its address.
    link.exchange();
    link.exchange();
    let now = link.queries.now();
    link.session().stop(now);
    link.next = Next::Input;
    link.settle();
    assert!(link.client.is_closed());
}

fn allocations_for<P: Protocol>(mut link: Link<P>, request: &[u8], rested: bool) -> u64 {
    link.client.send_stream(0, request, true).unwrap();
    link.exchange();
    if rested {
        link.exchange();
    }
    link.client.send_stream(4, request, true).unwrap();
    let mut sent = link.client_sent();
    let mut answer = Vec::with_capacity(onetdns_quic::MIN_INITIAL_DATAGRAM);
    let (now, room) = (link.queries.now(), link.room());
    let (_, session) = link.session.as_mut().unwrap();
    let spent = link.queries.with(|queries| {
        let before = test_alloc::allocations();
        for datagram in &mut sent {
            session.receive(datagram, queries);
        }
        session.allow(room);
        assert!(session.transmit(now, &mut answer));
        test_alloc::allocations() - before
    });
    assert!(answer.len() > request.len());
    spent
}

#[test]
fn a_query_answered_at_once_allocates_its_messages_alone() {
    let query = busy_query();
    for (rested, expected) in [(false, (2, 2)), (true, (2 + 5, 2 + 4))] {
        let request = doq::message(&query).unwrap();
        let doq = allocations_for(Link::doq(taking(false), PLENTY), &request, rested);
        let request = h3_post("/dns-query", &query);
        let doh3 = allocations_for(Link::doh3(taking(false), PLENTY), &request, rested);
        assert_eq!((doq, doh3), expected, "쉼: {rested}");
    }
}

fn assert_charged<P: Protocol>(mut link: Link<P>, request: &[u8], rounds: usize) -> usize {
    for index in 0..8 {
        let client = &mut link.client;
        client.send_stream(index * 4, request, true).unwrap();
    }
    for _ in 0..rounds {
        link.exchange();
    }
    let over = link.held();
    let charged = CONNECTION_BYTES + over;
    let with = test_alloc::held();
    link.session = None;
    let held = (with - test_alloc::held()) as usize;
    assert!(held <= charged, "{held} / {charged}");
    if over > 0 {
        assert!(held >= charged - charged / 10, "{held} / {charged}");
    }
    over
}

#[test]
fn a_connection_is_charged_what_it_holds() {
    let query = busy_query();
    for (rounds, rests) in [(1, false), (5, true)] {
        let request = doq::message(&query).unwrap();
        let doq = assert_charged(Link::doq(taking(false), PLENTY), &request, rounds);
        let request = h3_post("/dns-query", &query);
        let doh3 = assert_charged(Link::doh3(taking(false), PLENTY), &request, rounds);
        assert_eq!([doq == 0, doh3 == 0], [rests; 2], "{doq} {doh3}");
    }
}
