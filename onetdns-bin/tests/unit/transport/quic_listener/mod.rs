use super::*;

use onetdns_proto::wire::MAX_DNS_WIRE_LEN;
use onetdns_proto::{Message, Name, RecordType, Writer};
use onetdns_tls::ClientConfig;

use crate::transport::doq::Doq;

mod budget;
use crate::testing::error_count;

#[test]
fn a_validated_path_takes_no_packets_from_another_port() {
    assert!(!same_validated_path(
        "127.0.0.1:1000".parse().unwrap(),
        "127.0.0.1:1001".parse().unwrap()
    ));
}

/// What [`conn_table`] charges its connection when it opens.
const OPENING: usize = ConnEntry::<Connection>::OPENING;

/// Also the destination connection ID the client picks.
const SERVER_KEY: ConnKey = *b"SERVERID";

fn server_config(alpn: &[u8]) -> Arc<ServerConfig> {
    let (certs, key) = onetdns_transport::self_signed_material("dns.test").unwrap();
    let cfg = ServerConfig::from_pkcs8(certs[0].clone(), &key)
        .expect("ECDSA P-256 서명자")
        .with_alpn(vec![alpn.to_vec()]);
    Arc::new(cfg)
}

fn pump(client: &mut Connection, server: &mut Connection) {
    for _ in 0..20 {
        let mut moved = false;
        let mut datagram = Vec::new();
        while client.next_datagram(&mut datagram) {
            server.recv_datagram(&mut datagram).unwrap();
            moved = true;
        }
        let mut datagram = Vec::new();
        while server.next_datagram(&mut datagram) {
            client.recv_datagram(&mut datagram).unwrap();
            moved = true;
        }
        if !moved {
            break;
        }
    }
}

fn requests(conn: &mut Connection) -> Vec<(u64, Vec<u8>)> {
    std::iter::from_fn(|| conn.next_stream_request()).collect()
}

/// Skips certificate checks and has sent nothing yet.
fn client_connection(alpn: &[u8]) -> Connection {
    let client_cfg = ClientConfig {
        server_name: "dns.test".into(),
        verify_name: false,
        roots: None,
        insecure_verifier: Some(
            onetdns_tls::InsecureVerifier::dangerously_disable_certificate_verification(),
        ),
        alpn: vec![alpn.to_vec()],
        ..Default::default()
    };
    Connection::new_client(
        client_cfg,
        SERVER_KEY.to_vec(),
        b"CLIENTID".to_vec(),
        TransportParams::server_defaults(),
    )
    .unwrap()
}

/// The first datagram a new DoQ client sends.
fn client_initial() -> Vec<u8> {
    let mut initial = Vec::new();
    assert!(
        client_connection(b"doq").next_datagram(&mut initial),
        "클라이언트가 첫 패킷을 만들지 않았습니다"
    );
    initial
}

fn handshaked_pair(alpn: &[u8]) -> (Connection, Connection) {
    let mut server = Connection::new_server(
        server_config(alpn),
        SERVER_KEY.to_vec(),
        TransportParams::server_defaults(),
    );
    let mut client = client_connection(alpn);
    pump(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
    (client, server)
}

#[derive(Default)]
/// Answers and closes like DoQ and counts dispatch calls. Its own name keeps its errors out of
/// the DoQ error counts other tests read.
struct Probe {
    dispatched: std::cell::Cell<usize>,
}

impl qworker::Codec for Probe {
    fn refusal(request: &Message) -> Option<qworker::Refusal> {
        Doq::refusal(request)
    }
    fn frame(head: &mut Vec<u8>, dns: &mut [u8], max_age: u32) -> bool {
        Doq::frame(head, dns, max_age)
    }
}

impl QuicService for Probe {
    type Conn = Connection;
    const NAME: &'static str = "quic-probe";
    fn dispatch(&self, _conn: &mut Connection, _intake: &mut Intake<'_, Self>) {
        self.dispatched.set(self.dispatched.get() + 1);
    }
    fn send_answer(
        conn: &mut Connection,
        stream_id: u64,
        answer: Vec<u8>,
    ) -> Result<(), QuicError> {
        Doq::send_answer(conn, stream_id, answer)
    }
    fn refuse(
        conn: &mut Connection,
        stream_id: u64,
        reason: &'static str,
    ) -> Result<(), QuicError> {
        Doq::refuse(conn, stream_id, reason)
    }
    fn cancel(conn: &mut Connection, stream_id: u64) -> Result<(), QuicError> {
        Doq::cancel(conn, stream_id)
    }
    fn abandon(conn: &mut Connection, why: Abandon) {
        Doq::abandon(conn, why);
    }
}

/// Takes queries and never answers them, for a server that recurses when the field is set.
struct Idle(bool);

impl qworker::Resolve for Idle {
    fn resolve(&self, _: &QueryJob, _: &Message, _: &mut Writer) -> Option<u32> {
        None
    }

    fn recursion_available(&self, opcode: u8) -> bool {
        self.0 && opcode == 0
    }
}

/// Holds its worker on the first query it takes until the sender of `release` is dropped, so the
/// queries behind it wait in the queue. Reports on `taken` once it holds the query.
struct Held {
    taken: std::sync::Mutex<std::sync::mpsc::Sender<()>>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl qworker::Resolve for Held {
    fn resolve(&self, _: &QueryJob, _: &Message, _: &mut Writer) -> Option<u32> {
        let _ = self.taken.lock().unwrap().send(());
        let _ = self.release.lock().unwrap().recv();
        None
    }

    fn recursion_available(&self, _: u8) -> bool {
        false
    }
}

/// What a worker hands back for a query on the connection [`conn_table`] makes.
fn done_for<S: QuicService>(
    table: &ConnTable<S>,
    stream_id: u64,
    dns: Option<Vec<u8>>,
) -> QueryDone {
    QueryDone {
        conn_key: SERVER_KEY,
        epoch: 7,
        stream_id,
        outcome: dns.map_or(qworker::Outcome::Unanswered, answered::<S>),
        charge: QueryCharge::new(table.conns[&SERVER_KEY].memory.clone()),
    }
}

/// Answer `dns` as a worker of `S` frames it.
fn answered<S: QuicService>(mut dns: Vec<u8>) -> qworker::Outcome {
    let mut answer = Vec::new();
    assert!(
        S::frame(&mut answer, &mut dns, 0),
        "답의 틀을 짜지 못했습니다"
    );
    answer.extend_from_slice(&dns);
    qworker::Outcome::Answer(answer)
}

/// The connection's epoch is 7.
fn conn_table<S: QuicService<Conn = Connection>>(
    server: Connection,
    peer: SocketAddr,
    budget: Arc<Budget>,
    inflight: usize,
) -> ConnTable<S> {
    let mut table = ConnTable::<S>::new();
    table.insert(
        SERVER_KEY,
        ConnEntry {
            state: ConnState::Open(Box::new(server)),
            peer,
            last: Instant::now(),
            epoch: 7,
            inflight,
            flow: Flow::default(),
            memory: QuicMemoryLease::try_new(budget, OPENING).unwrap(),
            largest: Largest::default(),
        },
    );
    table
}

/// Workers never answer the queries they take.
fn listener_with<S: QuicService>(service: S, table: ConnTable<S>) -> Listener<S> {
    Listener {
        service,
        socket: Socket::new(onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap()),
        tls: Arc::new(onetdns_core::SnapshotCell::new(server_config(b"doq"))),
        pool: WorkerPool::new(Arc::new(Idle(false)), 1, None).unwrap(),
        wake_source: "127.0.0.1:9".parse().unwrap(),
        drops: Box::new(|_| false),
        control: QuicRunControl::new(
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            crate::transport::testing::quic_budget(),
        ),
        table,
        base_tp: TransportParams::server_defaults(),
        retry_key: RetryKey::generate(),
        reset_key: ResetKey::generate(),
        next_epoch: 0,
        clock: Instant::now(),
        last_timer: Instant::now(),
        last_sweep: Instant::now(),
        draining_until: None,
    }
}

fn close_of(client: &Connection) -> Option<(u64, Option<u64>)> {
    client
        .peer_close()
        .map(|close| (close.error_code, close.frame_type))
}

fn delivered_close<C: ServerConn>(
    server: &mut C,
    client: &mut Connection,
) -> Option<(u64, Option<u64>)> {
    let mut datagram = Vec::new();
    while server.next_datagram(&mut datagram) {
        let _ = client.recv_datagram(&mut datagram);
    }
    close_of(client)
}

fn received_close(socket: &UdpSocket, client: &mut Connection) -> Option<(u64, Option<u64>)> {
    let wait = RecvWait::new(Duration::from_millis(50));
    wait.install(socket).unwrap();
    let mut buf = [0u8; 2048];
    let deadline = Instant::now() + Duration::from_secs(5);
    while client.peer_close().is_none() && Instant::now() < deadline {
        if let Ok((n, _)) = wait.recv_from(socket, &mut buf) {
            let _ = client.recv_datagram(&mut buf[..n]);
        }
    }
    close_of(client)
}

#[test]
/// Uses a stream that already answered to produce the same error STOP_SENDING causes; that
/// STOP_SENDING produces it is tested in onetdns-quic.
fn late_answer_to_a_closed_stream_keeps_the_connection() {
    let (mut client, mut server) = handshaked_pair(b"doq");
    let mut answer = Message::query(0, Name::from_str("late.test").unwrap(), RecordType::A);
    answer.header.response = true;
    let answer = answer.try_encode().unwrap();
    client.send_dns_message(0, &answer).unwrap();
    client.send_dns_message(4, &answer).unwrap();
    pump(&mut client, &mut server);
    assert_eq!(requests(&mut server).len(), 2);
    server.send_dns_message(0, &answer).unwrap();
    pump(&mut client, &mut server);
    assert_eq!(requests(&mut client).len(), 1);

    let mut socket = Socket::new(onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap());
    let client_socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let mut table = conn_table::<Doq>(
        server,
        client_socket.local_addr().unwrap(),
        crate::transport::testing::quic_budget(),
        2,
    );
    let mut done: VecDeque<QueryDone> = [0, 4]
        .into_iter()
        .map(|stream_id| done_for(&table, stream_id, Some(answer.clone())))
        .collect();
    table.apply_completions(&mut socket, &mut done, 0);
    let entry = table
        .conns
        .get(&SERVER_KEY)
        .expect("끝난 스트림에 실을 수 없는 답 하나 때문에 연결을 버렸습니다");
    assert_eq!(entry.inflight, 0);

    let wait = RecvWait::new(Duration::from_millis(50));
    wait.install(&client_socket).unwrap();
    let mut buf = [0u8; 2048];
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut answered = Vec::new();
    while answered.is_empty() && Instant::now() < deadline {
        if let Ok((n, _)) = wait.recv_from(&client_socket, &mut buf) {
            client.recv_datagram(&mut buf[..n]).unwrap();
        }
        answered = requests(&mut client);
    }
    assert_eq!(
        answered,
        vec![(4, answer)],
        "같은 연결에 실린 다른 질의의 답이 나가야 합니다"
    );
}

#[test]
/// A draining listener closes a connection once its last answer is acknowledged, not once the
/// worker hands the answer over: the close would take an answer the network lost with it.
fn a_draining_connection_stays_until_its_last_answer_is_acknowledged() {
    let (mut client, mut server) = handshaked_pair(b"doq");
    let query = Message::query(0, Name::from_str("last.test").unwrap(), RecordType::A);
    let mut answer = query.clone();
    answer.header.response = true;
    client
        .send_dns_message(0, &query.try_encode().unwrap())
        .unwrap();
    pump(&mut client, &mut server);
    assert_eq!(requests(&mut server).len(), 1);

    let mut socket = Socket::new(onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap());
    let client_socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let mut table = conn_table::<Doq>(
        server,
        client_socket.local_addr().unwrap(),
        crate::transport::testing::quic_budget(),
        1,
    );
    let answer = answer.try_encode().unwrap();
    let mut done = VecDeque::from([done_for(&table, 0, Some(answer.clone()))]);
    table.apply_completions(&mut socket, &mut done, 0);
    assert!(
        table.close_finished(&mut socket, 0),
        "답에 대한 확인 응답을 받기 전에 연결을 닫았습니다"
    );

    let wait = RecvWait::new(Duration::from_millis(50));
    wait.install(&client_socket).unwrap();
    let mut buf = [0u8; 2048];
    let mut answered = Vec::new();
    // The flush already sent every datagram, so the first quiet wait ends them.
    while let Ok((n, _)) = wait.recv_from(&client_socket, &mut buf) {
        client.recv_datagram(&mut buf[..n]).unwrap();
        answered.extend(requests(&mut client));
    }
    assert_eq!(answered, vec![(0, answer)]);
    let Some(ConnState::Open(server)) = table.conns.get_mut(&SERVER_KEY).map(|e| &mut e.state)
    else {
        panic!("확인 응답을 기다리던 연결이 사라졌습니다");
    };
    let mut ack = Vec::new();
    while client.next_datagram(&mut ack) {
        server.recv_datagram(&mut ack).unwrap();
    }
    assert!(
        !table.close_finished(&mut socket, 0),
        "마지막 답에 대한 확인 응답을 받은 연결을 닫지 않았습니다"
    );
    assert!(received_close(&client_socket, &mut client).is_some());
}

#[test]
/// A query the server leaves unanswered ends its stream alone, which frees the stream, and the
/// connection goes on.
fn an_unanswered_query_resets_only_its_stream() {
    let (mut client, mut server) = handshaked_pair(b"doq");
    let query = Message::query(0, Name::from_str("dropped.test").unwrap(), RecordType::A);
    client
        .send_dns_message(0, &query.try_encode().unwrap())
        .unwrap();
    pump(&mut client, &mut server);
    assert_eq!(requests(&mut server).len(), 1);

    let mut socket = Socket::new(onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap());
    let client_socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let mut table = conn_table::<Doq>(
        server,
        client_socket.local_addr().unwrap(),
        crate::transport::testing::quic_budget(),
        1,
    );
    let mut done = VecDeque::from([done_for(&table, 0, None)]);
    table.apply_completions(&mut socket, &mut done, 0);
    assert_eq!(
        table.conns.get(&SERVER_KEY).map(|entry| entry.inflight),
        Some(0)
    );

    let wait = RecvWait::new(Duration::from_millis(50));
    wait.install(&client_socket).unwrap();
    let mut buf = [0u8; 2048];
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut resets = Vec::new();
    while resets.is_empty() && Instant::now() < deadline {
        if let Ok((n, _)) = wait.recv_from(&client_socket, &mut buf) {
            client.recv_datagram(&mut buf[..n]).unwrap();
        }
        resets.extend(std::iter::from_fn(|| client.next_reset()));
    }
    assert_eq!(resets, vec![(0, onetdns_quic::doq::UNSPECIFIED_ERROR)]);
    assert!(!client.is_closed());
}

#[test]
/// Workers refuse what breaks the transport's rules, and DoQ makes that fatal to the connection.
fn a_refused_doq_query_closes_its_connection() {
    let (mut client, server) = handshaked_pair(b"doq");
    let mut socket = Socket::new(onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap());
    let client_socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let mut table = conn_table::<Doq>(
        server,
        client_socket.local_addr().unwrap(),
        crate::transport::testing::quic_budget(),
        1,
    );
    let refused = QueryDone {
        outcome: qworker::Outcome::Refused("DNS message ID over QUIC must be zero"),
        ..done_for(&table, 0, None)
    };
    table.apply_completions(&mut socket, &mut VecDeque::from([refused]), 0);
    assert_eq!(
        received_close(&client_socket, &mut client),
        Some((onetdns_quic::doq::PROTOCOL_ERROR, None))
    );
}

fn query_job<S: QuicService>(intake: &Intake<'_, S>, stream_id: u64) -> QueryJob {
    QueryJob {
        conn_key: intake.key(),
        epoch: intake.epoch(),
        stream_id,
        query: busy_query(),
        peer: intake.peer(),
        transport: onetdns_runtime::Transport::DoQ,
        auth_identity: None,
        token: None,
        charge: intake.charge(),
    }
}

#[test]
/// DoQ codes are from RFC 9250, DoH3 codes from RFC 9114; both are application closes, so no
/// frame type.
fn abandoned_connections_report_rfc_error_codes() {
    let cases = [
        (Abandon::Shutdown, 0x0, 0x100),
        (Abandon::Internal, 0x1, 0x102),
        (Abandon::ExcessiveLoad, 0x4, 0x107),
    ];
    for (why, doq_code, h3_code) in cases {
        let (mut client, mut server) = handshaked_pair(b"doq");
        Doq::abandon(&mut server, why);
        assert_eq!(
            delivered_close(&mut server, &mut client),
            Some((doq_code, None)),
            "{why:?} 에 맞는 DoQ 오류 코드가 아닙니다"
        );

        let (mut client, server) = handshaked_pair(b"h3");
        let mut server = H3Connection::new(server);
        crate::transport::doh3::Doh3::abandon(&mut server, why);
        assert_eq!(
            delivered_close(&mut server, &mut client),
            Some((h3_code, None)),
            "{why:?} 에 맞는 HTTP/3 오류 코드가 아닙니다"
        );
    }
}

#[test]
fn failed_answer_decides_whether_the_connection_survives() {
    let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let (_client, mut server) = handshaked_pair(b"doq");
    assert!(connection_survives::<Doq>(
        &mut server,
        peer,
        Err(QuicError::StreamClosed)
    ));
    assert!(
        !server.is_closed(),
        "끝난 스트림 하나 때문에 연결을 닫았습니다"
    );

    let (mut client, mut server) = handshaked_pair(b"doq");
    assert!(!connection_survives::<Doq>(
        &mut server,
        peer,
        Err(QuicError::StreamState)
    ));
    assert_eq!(
        delivered_close(&mut server, &mut client),
        Some((0x1, None)),
        "실을 수 없는 답은 DoQ 내부 오류로 닫아야 합니다"
    );
}

#[test]
/// Answers a peer does not read wait on its connection, charged to its lease, for as long as the
/// budget has room. No fixed size closes the connection and loses them.
fn answers_a_peer_does_not_read_wait_on_its_connection() {
    let (mut client, mut server) = handshaked_pair(b"doq");
    let query = Message::query(0, Name::from_str("unread.test").unwrap(), RecordType::A);
    let query = query.try_encode().unwrap();
    let streams: Vec<u64> = (0..32).map(|n| n * 4).collect();
    for &id in &streams {
        client.send_dns_message(id, &query).unwrap();
    }
    pump(&mut client, &mut server);
    assert_eq!(requests(&mut server).len(), streams.len());

    let mut socket = Socket::new(onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap());
    let client_socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let budget = crate::transport::testing::quic_budget();
    let peer = client_socket.local_addr().unwrap();
    let mut table = conn_table::<Doq>(server, peer, budget.clone(), streams.len());
    let before = budget.used();
    let answer = vec![0x5a; usize::from(u16::MAX)];
    let mut done: VecDeque<QueryDone> = streams
        .iter()
        .map(|&id| done_for(&table, id, Some(answer.clone())))
        .collect();
    table.apply_completions(&mut socket, &mut done, 0);

    assert!(
        table
            .conns
            .get(&SERVER_KEY)
            .is_some_and(|entry| matches!(entry.state, ConnState::Open(_))),
        "읽지 않는 상대에게 쌓인 답 때문에 연결을 닫았습니다"
    );
    let waiting = streams.len() * answer.len();
    assert!(
        budget.used() - before >= waiting,
        "기다리는 답 {waiting} 바이트를 연결에 청구하지 않았습니다"
    );
}

#[test]
/// The state is boxed, so the period's slot does not keep it.
fn closed_connection_stays_until_its_closing_period_ends() {
    let (_client, mut server) = handshaked_pair(b"doq");
    Doq::abandon(&mut server, Abandon::Internal);
    let mut socket = Socket::new(onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap());
    let client_socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let budget = crate::transport::testing::quic_budget();
    let mut table = conn_table::<Doq>(
        server,
        client_socket.local_addr().unwrap(),
        budget.clone(),
        0,
    );

    table.drive_timeouts(&mut socket, 0);
    let entry = table
        .conns
        .get(&SERVER_KEY)
        .expect("closing 기간이 끝나기 전에 연결을 버렸습니다");
    assert!(
        matches!(entry.state, ConnState::Closing(_)),
        "닫힌 연결의 키와 버퍼를 closing 기간에도 쥐고 있습니다"
    );
    let ConnState::Closing(period) = &entry.state else {
        unreachable!()
    };
    assert_eq!(
        budget.used(),
        ConnEntry::<Connection>::KEPT + period.retained_bytes(),
        "closing 기간의 연결이 항목과 종료 데이터그램보다 많은 몫을 쥐고 있습니다"
    );

    table.drive_timeouts(&mut socket, 60_000);
    assert!(
        table.conns.is_empty(),
        "closing 기간이 끝난 연결이 남았습니다"
    );
    assert_eq!(budget.used(), 0, "버린 연결의 메모리 몫이 남았습니다");
}

#[test]
fn late_answer_to_a_closed_connection_keeps_its_closing_period() {
    let (_client, mut server) = handshaked_pair(b"doq");
    Doq::abandon(&mut server, Abandon::Internal);
    let mut socket = Socket::new(onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap());
    let client_socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let mut table = conn_table::<Probe>(
        server,
        client_socket.local_addr().unwrap(),
        crate::transport::testing::quic_budget(),
        1,
    );
    let mut answer = Message::query(0, Name::from_str("late.test").unwrap(), RecordType::A);
    answer.header.response = true;
    let mut done = VecDeque::from([done_for(&table, 0, Some(answer.try_encode().unwrap()))]);
    table.apply_completions(&mut socket, &mut done, 0);
    let entry = table
        .conns
        .get(&SERVER_KEY)
        .expect("늦은 응답 때문에 closing 기간이 끝나기 전에 연결을 버렸습니다");
    assert_eq!(entry.inflight, 0);
    assert_eq!(
        error_count(Probe::NAME, "send_response"),
        0,
        "닫힌 연결에 응답을 실으려 했습니다"
    );
}

#[test]
/// A client that lost the first close learns of it only from this repeat.
fn late_packet_to_a_closing_connection_gets_the_close_again() {
    let (mut client, mut server) = handshaked_pair(b"doq");
    Doq::abandon(&mut server, Abandon::Internal);
    let mut lost = Vec::new();
    while server.next_datagram(&mut lost) {}

    let client_socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let peer = client_socket.local_addr().unwrap();
    let mut listener = listener_with(
        Probe::default(),
        conn_table(server, peer, crate::transport::testing::quic_budget(), 0),
    );
    let query = Message::query(0, Name::from_str("late.test").unwrap(), RecordType::A)
        .try_encode()
        .unwrap();
    client.send_dns_message(0, &query).unwrap();
    let mut datagram = Vec::new();
    while client.next_datagram(&mut datagram) {
        listener.on_datagram(&mut datagram, peer, &mut None);
    }

    assert!(
        listener.table.conns.contains_key(&SERVER_KEY),
        "closing 기간 중인 연결을 버렸습니다"
    );
    assert_eq!(
        listener.service.dispatched.get(),
        0,
        "닫힌 연결에 실려 온 질의를 서비스에 넘겼습니다"
    );
    assert_eq!(
        received_close(&client_socket, &mut client),
        Some((0x1, None)),
        "늦게 온 패킷에 종료를 다시 알리지 않았습니다"
    );
}

/// Delivers what `client` sends to `listener` and what comes back on `socket` to `client`.
fn exchange_once<S: QuicService>(
    client: &mut Connection,
    listener: &mut Listener<S>,
    socket: &UdpSocket,
    wait: &RecvWait,
) {
    let peer = socket.local_addr().unwrap();
    let mut datagram = Vec::new();
    while client.next_datagram(&mut datagram) {
        listener.on_datagram(&mut datagram, peer, &mut None);
    }
    let mut buf = [0u8; 2048];
    while let Ok((n, _)) = wait.recv_from(socket, &mut buf) {
        let _ = client.recv_datagram(&mut buf[..n]);
    }
}

#[test]
/// A client of a connection from before a restart learns at once that it is gone, instead of
/// waiting for its idle timeout. A reset made with another key is not accepted.
fn restarted_listener_resets_a_connection_it_does_not_have() {
    let client_socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let wait = RecvWait::new(Duration::from_millis(50));
    wait.install(&client_socket).unwrap();
    let key = ResetKey::generate();
    let mut before = listener_with(Probe::default(), ConnTable::new());
    before.reset_key = key.clone();
    let mut client = client_connection(b"doq");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !client.is_handshake_complete() && Instant::now() < deadline {
        exchange_once(&mut client, &mut before, &client_socket, &wait);
    }
    assert!(
        client.is_handshake_complete(),
        "리스너와 핸드셰이크하지 못했습니다"
    );
    drop(before);

    let query = Message::query(0, Name::from_str("restart.test").unwrap(), RecordType::A)
        .try_encode()
        .unwrap();
    let mut other_key = listener_with(Probe::default(), ConnTable::new());
    client.send_dns_message(0, &query).unwrap();
    exchange_once(&mut client, &mut other_key, &client_socket, &wait);
    assert!(
        !client.reset_received() && !client.is_closed(),
        "다른 키로 만든 reset 을 받아들였습니다"
    );

    let mut after = listener_with(Probe::default(), ConnTable::new());
    after.reset_key = key;
    client.send_dns_message(4, &query).unwrap();
    exchange_once(&mut client, &mut after, &client_socket, &wait);
    assert!(
        client.reset_received() && client.is_closed(),
        "다시 시작한 리스너가 모르는 연결을 reset 하지 않았습니다"
    );
}

/// The next datagram `sender` sends to `socket` within `wait`. Others are skipped: another test's
/// server may still send to a port this socket took over.
fn datagram_from(socket: &UdpSocket, sender: &UdpSocket, wait: Duration) -> Option<Vec<u8>> {
    let sender = sender.local_addr().unwrap();
    let until = Instant::now() + wait;
    let mut buf = [0u8; 2048];
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        let wait = RecvWait::new(left);
        wait.install(socket).unwrap();
        match wait.recv_from(socket, &mut buf) {
            Ok((n, from)) if from == sender => return Some(buf[..n].to_vec()),
            Ok(_) => {}
            Err(_) => return None,
        }
    }
}

/// `None` after 5 s.
fn next_datagram_on(socket: &UdpSocket, sender: &UdpSocket) -> Option<Vec<u8>> {
    datagram_from(socket, sender, Duration::from_secs(5))
}

/// Answers every query with that many bytes, each once it can take the gate.
struct Answers {
    bytes: usize,
    gate: Arc<std::sync::Mutex<()>>,
}

impl qworker::Resolve for Answers {
    fn resolve(&self, _: &QueryJob, _: &Message, out: &mut Writer) -> Option<u32> {
        drop(self.gate.lock());
        out.buf.resize(self.bytes, 0);
        Some(0)
    }

    fn recursion_available(&self, _: u8) -> bool {
        false
    }
}

fn busy_query() -> Vec<u8> {
    Message::query(0, Name::from_str("busy.test").unwrap(), RecordType::A)
        .try_encode()
        .unwrap()
}

/// A DoQ client asking queries of a listener whose one worker answers with `answer` bytes.
struct Busy {
    client: Connection,
    listener: Listener<Doq>,
    socket: UdpSocket,
    wait: RecvWait,
    answer: usize,
    asked: u64,
    answered: u64,
}

impl Busy {
    fn new(answer: usize, gate: Arc<std::sync::Mutex<()>>, budget: usize) -> Self {
        let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let wait = RecvWait::new(Duration::from_millis(50));
        wait.install(&socket).unwrap();
        let answers = Answers {
            bytes: answer,
            gate,
        };
        let listener = Listener {
            pool: WorkerPool::without_extras(Arc::new(answers), 1).unwrap(),
            control: QuicRunControl::new(
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(false)),
                Arc::new(Budget::new(budget)),
            ),
            ..listener_with(Doq, ConnTable::new())
        };
        Self {
            client: client_connection(b"doq"),
            listener,
            socket,
            wait,
            answer,
            asked: 0,
            answered: 0,
        }
    }

    fn ask(&mut self, queries: u64) {
        self.ask_with(&busy_query(), queries);
    }

    fn ask_with(&mut self, query: &[u8], queries: u64) {
        for _ in 0..queries {
            self.client.send_dns_message(self.asked * 4, query).unwrap();
            self.asked += 1;
        }
    }

    fn budget(&self) -> &Budget {
        self.listener.control.memory_budget()
    }

    /// The stream data the listener's connection holds and has not taken.
    fn unfinished(&self) -> u64 {
        self.listener
            .table
            .conns
            .values()
            .find_map(|entry| match &entry.state {
                ConnState::Open(conn) => Some(conn.untaken_stream_bytes()),
                _ => None,
            })
            .unwrap_or(0)
    }

    /// Moves packets once. Fails if the server closed the connection or dropped an answer.
    fn exchange(&mut self) {
        exchange_once(
            &mut self.client,
            &mut self.listener,
            &self.socket,
            &self.wait,
        );
        self.listener.maintain(false, &mut VecDeque::new());
        self.answered += requests(&mut self.client).len() as u64;
        let answer = self.answer;
        assert_eq!(
            close_of(&self.client),
            None,
            "답이 {answer} 바이트일 때 바쁜 상대의 연결이 닫혔습니다"
        );
        assert!(
            self.client.next_reset().is_none(),
            "답이 {answer} 바이트일 때 바쁜 상대의 답을 버렸습니다"
        );
    }

    fn finish(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while self.answered < self.asked && Instant::now() < deadline {
            self.exchange();
        }
        assert_eq!(self.answered, self.asked, "답을 받지 못한 질의가 있습니다");
    }
}

#[test]
/// A peer that keeps busy every stream it is allowed waits for streams instead of running its
/// connection past a full budget: with answers far larger than a stream's own state, many streams
/// to the budget or so few that what is kept besides them is one answer, and with answers so small
/// that a stream's own state is most of what it holds.
fn a_busy_peer_waits_for_streams_instead_of_overrunning_the_budget() {
    for (answer, budget, queries) in [
        (60 << 10, 240 << 10, 16),
        (32 << 10, 256 << 10, 32),
        (8 << 10, 256 << 10, 128),
        (100, 64 << 10, 512),
    ] {
        let mut busy = Busy::new(answer, Arc::default(), budget);
        busy.ask(queries);
        busy.finish();
    }
}

#[test]
/// A peer whose queries all wait on a slow upstream is held to the streams their places in the
/// workers' queue leave room for, instead of being closed as the budget fills.
fn a_peer_waiting_on_the_workers_is_held_to_its_room() {
    let gate = Arc::new(std::sync::Mutex::new(()));
    let mut busy = Busy::new(100, gate.clone(), 64 << 10);
    // An answer first, so streams are sized by the messages the connection has had.
    busy.ask(1);
    busy.finish();
    let held = gate.lock().unwrap();
    busy.ask(511);
    for _ in 0..20 {
        busy.exchange();
    }
    let waiting: usize = busy
        .listener
        .table
        .conns
        .values()
        .map(|entry| entry.inflight)
        .sum();
    assert!(
        waiting > 1,
        "대조군이 무효입니다. 질의가 작업자 큐에서 기다리지 않았습니다"
    );
    drop(held);
    busy.finish();
}

/// A query padded to the largest DNS message.
fn largest_query() -> Vec<u8> {
    let mut query = Message::query(0, Name::from_str("busy.test").unwrap(), RecordType::A);
    let opt = onetdns_proto::Edns::default().try_to_record().unwrap();
    query.additionals.push(opt);
    query.pad_to(MAX_DNS_WIRE_LEN).unwrap();
    let wire = query.try_encode().unwrap();
    assert_eq!(wire.len(), MAX_DNS_WIRE_LEN);
    wire
}

#[test]
/// What a peer's taken queries held comes back to it, so it may send more query bytes than it was
/// first allowed. Its window then follows queries far smaller than a DNS message can be, yet a
/// query as large as that still gets through.
fn a_peer_sends_past_its_first_window_and_then_its_largest_query() {
    let mut busy = Busy::new(100, Arc::default(), 256 << 10);
    busy.ask(1);
    busy.finish();
    let first = busy
        .client
        .peer_transport_params()
        .map(|params| params.initial_max_data)
        .unwrap();
    let stream = 2 + busy_query().len() as u64;
    busy.ask(first / stream + 1);
    busy.finish();
    busy.ask_with(&largest_query(), 1);
    busy.finish();
}

#[test]
/// A peer that sends all but the last byte of each request before any last byte leaves more data
/// unfinished than one request may carry, yet each request still finishes.
fn requests_held_back_by_their_last_byte_still_finish() {
    // Both requests fit whole however their buffers grow, and the lease has room for only one
    // stream of the largest kind when the connection opens, so its first window is one request.
    let mut busy = Busy::new(100, Arc::default(), 320 << 10);
    busy.ask(1);
    busy.finish();
    let query = largest_query();
    let mut stream = (query.len() as u16).to_be_bytes().to_vec();
    stream.extend_from_slice(&query);
    let (most, last) = stream.split_at(stream.len() - 1);
    let ids: Vec<u64> = (busy.asked..busy.asked + 2)
        .map(|index| index * 4)
        .collect();
    for &id in &ids {
        busy.client.send_stream(id, most, false).unwrap();
    }
    let unfinished = (most.len() * ids.len()) as u64;
    for _ in 0..40 {
        if busy.unfinished() == unfinished {
            break;
        }
        busy.exchange();
    }
    assert_eq!(
        busy.unfinished(),
        unfinished,
        "끝나지 않은 요청이 요청 하나 분량을 채우자 더 받지 않았습니다"
    );
    for &id in &ids {
        busy.client.send_stream(id, last, true).unwrap();
    }
    busy.asked += ids.len() as u64;
    busy.finish();
}

#[test]
/// A peer whose requests never end may always send one request more than it left unfinished, so
/// their data grows until the budget is full, and then its connection, past its part of the
/// budget, is closed with excessive load.
fn unfinished_requests_fill_the_budget_and_then_close() {
    let mut busy = Busy::new(100, Arc::default(), 256 << 10);
    busy.ask(1);
    busy.finish();
    // Each length prefix asks for more than follows, and together they are more than the budget.
    let unfinished = [0xff; 4096];
    let streams = (busy.budget().limit() / unfinished.len()) as u64 * 2;
    for index in 0..streams {
        let id = (busy.asked + index) * 4;
        busy.client.send_stream(id, &unfinished, false).unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    while close_of(&busy.client).is_none() && Instant::now() < deadline {
        exchange_once(
            &mut busy.client,
            &mut busy.listener,
            &busy.socket,
            &busy.wait,
        );
        busy.listener.maintain(false, &mut VecDeque::new());
    }
    assert_eq!(
        close_of(&busy.client),
        Some((onetdns_quic::doq::EXCESSIVE_LOAD, None)),
        "끝나지 않는 요청이 예산을 채운 연결을 과부하로 닫지 않았습니다"
    );
}

/// On loopback anything sent arrives at once.
fn stays_silent(socket: &UdpSocket, sender: &UdpSocket) -> bool {
    datagram_from(socket, sender, Duration::from_millis(300)).is_none()
}

#[test]
/// A Retry or ACK would reveal that a server is there.
fn dropped_peer_gets_no_datagram_and_loses_its_connection() {
    let client_socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let peer = client_socket.local_addr().unwrap();
    let initial = client_initial();

    let mut listener = listener_with(Probe::default(), ConnTable::new());
    listener.on_datagram(&mut initial.clone(), peer, &mut None);
    assert!(
        next_datagram_on(&client_socket, &listener.socket.udp).is_some(),
        "대조군이 무효입니다. 버리지 않는 주소의 첫 패킷에 Retry 가 나가지 않았습니다"
    );
    listener.drops = Box::new(|source| source.is_loopback());
    listener.on_datagram(&mut initial.clone(), peer, &mut None);
    assert!(
        stays_silent(&client_socket, &listener.socket.udp),
        "버리는 주소의 첫 패킷에 답했습니다"
    );

    let (mut client, server) = handshaked_pair(b"doq");
    let mut listener = listener_with(
        Probe::default(),
        conn_table(server, peer, crate::transport::testing::quic_budget(), 0),
    );
    listener.drops = Box::new(|source| source.is_loopback());
    let query = Message::query(0, Name::from_str("drop.test").unwrap(), RecordType::A)
        .try_encode()
        .unwrap();
    client.send_dns_message(0, &query).unwrap();
    let mut datagram = Vec::new();
    while client.next_datagram(&mut datagram) {
        listener.on_datagram(&mut datagram, peer, &mut None);
    }
    assert!(
        stays_silent(&client_socket, &listener.socket.udp),
        "버리는 주소의 열린 연결에 답했습니다"
    );
    assert_eq!(
        listener.service.dispatched.get(),
        0,
        "버리는 주소의 질의를 서비스에 넘겼습니다"
    );
    assert!(
        listener.table.conns.is_empty(),
        "버리는 주소에 열려 있던 연결이 남았습니다"
    );
}

#[test]
/// RFC 9000 has a server drop an Initial datagram smaller than its minimum, so a small spoofed
/// packet cannot draw a larger Retry.
fn an_initial_below_the_minimum_gets_no_retry() {
    let client_socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let peer = client_socket.local_addr().unwrap();
    let initial = client_initial();

    let mut listener = listener_with(Probe::default(), ConnTable::new());
    listener.on_datagram(
        &mut initial.clone()[..onetdns_quic::MIN_INITIAL_DATAGRAM - 1],
        peer,
        &mut None,
    );
    assert!(
        stays_silent(&client_socket, &listener.socket.udp),
        "최소 크기보다 작은 첫 패킷에 Retry 를 보냈습니다"
    );
    listener.on_datagram(&mut initial.clone(), peer, &mut None);
    assert!(
        next_datagram_on(&client_socket, &listener.socket.udp).is_some(),
        "대조군이 무효입니다. 온전한 첫 패킷에 Retry 가 나가지 않았습니다"
    );
}

#[test]
fn a_retry_token_lasts_as_long_as_an_idle_connection() {
    let client_socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let peer = client_socket.local_addr().unwrap();
    let mut client = client_connection(b"doq");
    let mut initial = Vec::new();
    assert!(client.next_datagram(&mut initial));
    let mut listener = listener_with(Probe::default(), ConnTable::new());
    listener.on_datagram(&mut initial, peer, &mut None);
    let mut retry = next_datagram_on(&client_socket, &listener.socket.udp)
        .expect("첫 패킷에 Retry 가 나가지 않았습니다");
    client.recv_datagram(&mut retry).unwrap();
    let mut with_token = Vec::new();
    assert!(client.next_datagram(&mut with_token));

    let issued = listener.clock;
    let aged = |age: Duration| issued.checked_sub(age).unwrap();
    listener.clock = aged(IDLE_TIMEOUT + Duration::from_millis(1));
    listener.on_datagram(&mut with_token.clone(), peer, &mut None);
    assert!(
        listener.table.conns.is_empty(),
        "연결을 두는 시간보다 오래된 토큰을 받았습니다"
    );
    listener.clock = aged(IDLE_TIMEOUT - Duration::from_secs(1));
    listener.on_datagram(&mut with_token, peer, &mut None);
    assert_eq!(
        listener.table.conns.len(),
        1,
        "연결을 두는 시간 안의 토큰을 받지 않았습니다"
    );
}

#[test]
/// A connection idle for IDLE_TIMEOUT goes with its memory share; one idle for just under it
/// stays.
fn idle_sweep_drops_stale_connections_with_all_their_state() {
    let budget = crate::transport::testing::quic_budget();
    let stale_peer: SocketAddr = "192.0.2.1:4433".parse().unwrap();
    let recent_peer: SocketAddr = "192.0.2.2:4433".parse().unwrap();
    let now = Instant::now();
    let ago = |idle: Duration| now.checked_sub(idle).expect("시계가 너무 이릅니다");

    let (_stale_client, stale) = handshaked_pair(b"doq");
    let mut table = conn_table::<Probe>(stale, stale_peer, budget.clone(), 0);
    table.conns.get_mut(&SERVER_KEY).unwrap().last = ago(IDLE_TIMEOUT);
    let (_recent_client, recent) = handshaked_pair(b"doq");
    table.insert(
        *b"RECENTID",
        ConnEntry {
            state: ConnState::Open(Box::new(recent)),
            peer: recent_peer,
            last: ago(IDLE_TIMEOUT - Duration::from_secs(1)),
            epoch: 8,
            inflight: 0,
            flow: Flow::default(),
            memory: QuicMemoryLease::try_new(budget.clone(), OPENING).unwrap(),
            largest: Largest::default(),
        },
    );

    table.evict_idle();
    assert_eq!(
        table.conns.keys().copied().collect::<Vec<_>>(),
        vec![*b"RECENTID"],
        "오래 쉰 연결만 버려야 합니다"
    );
    assert_eq!(budget.used(), OPENING, "버린 연결의 메모리 몫이 남았습니다");
}

#[test]
/// A peer that opens the streams it was first allowed, leaves each request unfinished and goes
/// quiet loses the connection at the idle deadline, with every share it held.
fn quiet_peer_with_unfinished_streams_is_dropped_at_the_idle_deadline() {
    let (mut client, server) = handshaked_pair(b"doq");
    let client_socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let peer = client_socket.local_addr().unwrap();
    let budget = crate::transport::testing::quic_budget();
    let mut listener = listener_with(
        Probe::default(),
        conn_table(server, peer, budget.clone(), 0),
    );
    let before = budget.used();

    // The length prefix asks for far more than follows.
    let unfinished = [0xff; 32];
    let streams = TransportParams::server_defaults().initial_max_streams_bidi;
    for index in 0..streams {
        client.send_stream(index * 4, &unfinished, false).unwrap();
    }
    let mut datagram = Vec::new();
    while client.next_datagram(&mut datagram) {
        listener.on_datagram(&mut datagram, peer, &mut None);
    }
    assert!(
        budget.used() >= before + streams as usize * unfinished.len(),
        "대조군이 무효입니다. 끝나지 않은 요청이 메모리 몫에 잡히지 않았습니다"
    );

    listener.table.drive_timeouts(&mut listener.socket, 60_000);
    assert!(
        listener.table.conns.is_empty(),
        "쉬는 시간이 지난 연결이 남았습니다"
    );
    assert_eq!(budget.used(), 0, "버린 연결의 메모리 몫이 남았습니다");
}
