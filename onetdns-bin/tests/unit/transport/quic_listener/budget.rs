//! What connections, their queries and their answers hold against the shared memory budget.

use super::*;

#[test]
/// However many queries wait for the one worker, each is taken and charged to its connection, and
/// the charge outlasts the connection until the queries are answered.
fn waiting_queries_hold_their_connections_charge_until_answered() {
    let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let (_client, server) = handshaked_pair(b"doq");
    let budget = crate::transport::testing::quic_budget();
    let mut table = conn_table::<Probe>(server, peer, budget.clone(), 0);
    let (taken, held) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    let resolver = Held {
        taken: taken.into(),
        release: released.into(),
    };
    // Otherwise each held query takes one of the extra worker places all tests share.
    let pool = WorkerPool::<Probe>::without_extras(Arc::new(resolver), 1).unwrap();
    let mut charged = 0;
    let entry = table.conns.get_mut(&SERVER_KEY).unwrap();
    let ConnState::Open(conn) = &mut entry.state else {
        unreachable!()
    };
    let connection = ConnEntry::<Connection>::holds(conn);
    let mut intake = Intake {
        key: SERVER_KEY,
        peer,
        epoch: 7,
        inflight: &mut entry.inflight,
        flow: &mut entry.flow,
        lease: &entry.memory,
        largest: &mut entry.largest,
        pool: &pool,
    };
    for stream_id in (0..512).map(|n| n * 4) {
        let job = query_job(&intake, stream_id);
        charged += job.held();
        assert!(intake.submit(conn, job), "질의를 받지 않았습니다");
        if stream_id == 0 {
            held.recv_timeout(Duration::from_secs(5)).unwrap();
        }
    }
    assert_eq!(entry.inflight, 512);
    assert_eq!(
        budget.used(),
        connection + charged,
        "기다리는 질의의 바이트가 연결에 청구되어야 합니다"
    );

    table.clear();
    assert_eq!(
        budget.used(),
        connection + charged,
        "연결이 없어져도 기다리는 질의가 쥔 몫은 남아야 합니다"
    );
    drop(release);
    let mut done = VecDeque::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while done.len() < 512 && Instant::now() < deadline {
        pool.drain_done(&mut done);
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(done.len(), 512, "기다린 질의마다 답이 나와야 합니다");
    drop(done);
    assert_eq!(
        budget.used(),
        0,
        "답이 모두 돌아온 뒤에도 연결의 몫이 남았습니다"
    );
}

#[test]
/// A query that would take its connection past its share of a full budget closes the connection,
/// as any other growth past it does.
fn a_query_past_its_share_of_a_full_budget_closes_the_connection() {
    let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let (mut client, server) = handshaked_pair(b"doq");
    let holds = ConnEntry::<Connection>::holds(&server);
    let budget = Arc::new(Budget::new(holds));
    let mut table = conn_table::<Probe>(server, peer, budget.clone(), 0);
    let pool = WorkerPool::<Probe>::new(Arc::new(Idle(false)), 1, None).unwrap();
    let entry = table.conns.get_mut(&SERVER_KEY).unwrap();
    let ConnState::Open(conn) = &mut entry.state else {
        unreachable!()
    };
    let mut intake = Intake {
        key: SERVER_KEY,
        peer,
        epoch: 7,
        inflight: &mut entry.inflight,
        flow: &mut entry.flow,
        lease: &entry.memory,
        largest: &mut entry.largest,
        pool: &pool,
    };
    let job = query_job(&intake, 0);
    assert!(!intake.submit(conn, job), "몫을 넘는 질의를 받았습니다");
    assert_eq!(entry.inflight, 0);
    assert_eq!(budget.used(), holds);
    assert_eq!(
        delivered_close(&mut **conn, &mut client),
        Some((onetdns_quic::doq::EXCESSIVE_LOAD, None))
    );
}

#[test]
/// A query leaves its connection when it is taken, so the job is taken by a budget that fits the
/// connection with the query, or without it and with the job, though not both.
fn a_query_taken_from_its_connection_is_charged_once() {
    let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let (mut client, mut server) = handshaked_pair(b"doq");
    client.send_dns_message(0, &[0; 4096]).unwrap();
    pump(&mut client, &mut server);
    let with_query = ConnEntry::<Connection>::holds(&server);
    let (stream_id, query) = requests(&mut server).pop().unwrap();
    let job_bytes = onetdns_core::workers::waiting_bytes::<QueryJob>() + query.capacity();
    let budget = Arc::new(Budget::new(with_query + job_bytes - 1));
    let mut table = conn_table::<Probe>(server, peer, budget, 0);
    let pool = WorkerPool::<Probe>::new(Arc::new(Idle(false)), 1, None).unwrap();
    let entry = table.conns.get_mut(&SERVER_KEY).unwrap();
    // As the last settle left it, before the query was taken.
    assert!(entry.memory.refresh(with_query));
    let ConnState::Open(conn) = &mut entry.state else {
        unreachable!()
    };
    let mut intake = Intake {
        key: SERVER_KEY,
        peer,
        epoch: 7,
        inflight: &mut entry.inflight,
        flow: &mut entry.flow,
        lease: &entry.memory,
        largest: &mut entry.largest,
        pool: &pool,
    };
    let job = QueryJob {
        query,
        ..query_job(&intake, stream_id)
    };
    assert_eq!(job.held(), job_bytes);
    assert!(
        intake.submit(conn, job),
        "연결에서 꺼낸 질의를 연결과 질의에 두 번 청구했습니다"
    );
}

#[test]
fn an_open_connection_is_charged_its_entry_its_state_and_its_buffers() {
    let (_client, server) = handshaked_pair(b"doq");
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
    let ConnState::Open(conn) = &table.conns[&SERVER_KEY].state else {
        panic!("열린 연결을 닫았습니다");
    };
    assert_eq!(
        budget.used(),
        ConnEntry::<Connection>::KEPT + size_of::<Connection>() + conn.retained_payload_bytes(),
        "열린 연결의 몫이 항목과 상태와 버퍼를 더한 것과 다릅니다"
    );
}

#[test]
fn memory_budget_overrun_keeps_only_the_closing_period() {
    let (mut client, server) = handshaked_pair(b"doq");
    let client_socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let peer = client_socket.local_addr().unwrap();
    let budget = Arc::new(Budget::new(OPENING));
    let mut listener = listener_with(
        Probe::default(),
        conn_table(server, peer, budget.clone(), 0),
    );

    listener.table.drive_timeouts(&mut listener.socket, 0);
    let close =
        next_datagram_on(&client_socket, &listener.socket.udp).expect("과부하를 알리지 않았습니다");
    let _ = client.recv_datagram(&mut close.clone());
    assert_eq!(
        close_of(&client),
        Some((0x4, None)),
        "과부하 코드가 아닙니다"
    );
    let entry = listener
        .table
        .conns
        .get(&SERVER_KEY)
        .expect("closing 기간이 끝나기 전에 연결을 버렸습니다");
    assert!(
        matches!(entry.state, ConnState::Closing(_)),
        "예산이 거절한 버퍼를 closing 기간에도 쥐고 있습니다"
    );

    let mut late = vec![0x40];
    late.extend_from_slice(&SERVER_KEY);
    late.resize(100, 0);
    listener.on_datagram(&mut late, peer, &mut None);
    assert_eq!(
        next_datagram_on(&client_socket, &listener.socket.udp),
        Some(close),
        "늦게 온 패킷에 종료를 다시 알리지 않았습니다"
    );

    listener.table.drive_timeouts(&mut listener.socket, 60_000);
    assert!(
        listener.table.conns.is_empty(),
        "closing 기간이 끝난 연결이 남았습니다"
    );
    assert_eq!(budget.used(), 0, "버린 연결의 메모리 몫이 남았습니다");
}

#[test]
/// Another listener's connection holds most of the budget.
fn a_full_budget_spares_a_connection_within_its_share() {
    let (_client, server) = handshaked_pair(b"doq");
    let client_socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let peer = client_socket.local_addr().unwrap();
    let budget = Arc::new(Budget::new(4 * (OPENING + server.retained_payload_bytes())));
    let mut listener = listener_with(
        Probe::default(),
        conn_table(server, peer, budget.clone(), 0),
    );
    let rest = budget.limit() - OPENING;
    let other = QuicMemoryLease::try_new(budget.clone(), rest).unwrap();

    listener.table.drive_timeouts(&mut listener.socket, 0);
    assert!(
        matches!(listener.table.conns[&SERVER_KEY].state, ConnState::Open(_)),
        "몫 안에서 자란 연결을 닫았습니다"
    );
    assert!(
        budget.used() > budget.limit(),
        "연결이 자라지 않아 예산을 넘기지 않았습니다"
    );
    assert!(
        !other.refresh(rest),
        "몫보다 많이 쥔 연결이 예산을 넘긴 채 남았습니다"
    );
}

const OTHER_KEY: ConnKey = *b"OTHER-ID";

/// `first` under [`SERVER_KEY`] and `second` under [`OTHER_KEY`], each with a query in flight and
/// charged what it holds, fill a budget that the returned lease spends one byte past, so both hold
/// more than their share.
fn past_their_share(
    first: Connection,
    second: Connection,
) -> (ConnTable<Doq>, Arc<Budget>, Arc<QuicMemoryLease>) {
    let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let holds = ConnEntry::<Connection>::holds(&first) + ConnEntry::<Connection>::holds(&second);
    let budget = Arc::new(Budget::new(holds));
    let mut table = conn_table::<Doq>(first, peer, budget.clone(), 1);
    table.insert(
        OTHER_KEY,
        ConnEntry {
            state: ConnState::Open(Box::new(second)),
            peer,
            last: Instant::now(),
            epoch: 8,
            inflight: 1,
            flow: Flow::default(),
            memory: QuicMemoryLease::try_new(budget.clone(), OPENING).unwrap(),
            largest: Largest::default(),
        },
    );
    for entry in table.conns.values() {
        let ConnState::Open(conn) = &entry.state else {
            unreachable!()
        };
        assert!(entry.memory.refresh(ConnEntry::<Connection>::holds(conn)));
    }
    let newcomer = QuicMemoryLease::try_new(budget.clone(), 1).unwrap();
    assert_eq!(budget.used(), budget.limit() + 1);
    (table, budget, newcomer)
}

fn is_open(table: &ConnTable<Doq>, key: ConnKey) -> bool {
    matches!(table.conns[&key].state, ConnState::Open(_))
}

#[test]
/// The timer closes one of the two, and what that gives back brings the budget within its limit,
/// so the other stays.
fn a_spent_budget_closes_only_the_connections_it_needs_to() {
    let (_first_client, first) = handshaked_pair(b"doq");
    let (_second_client, second) = handshaked_pair(b"doq");
    let (mut table, budget, _newcomer) = past_their_share(first, second);
    let mut socket = Socket::new(onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap());

    table.drive_timeouts(&mut socket, 0);
    assert_eq!(
        table.conns.len(),
        2,
        "닫은 연결의 closing 기간을 버렸습니다"
    );
    assert_eq!(
        usize::from(is_open(&table, SERVER_KEY)) + usize::from(is_open(&table, OTHER_KEY)),
        1,
        "넘친 예산을 되돌리는 데 필요한 것보다 많은 연결을 닫았습니다"
    );
    assert!(budget.used() <= budget.limit());
}

#[test]
/// The answer that takes the first connection past its share closes it, and the next is answered
/// within what that gave back.
fn answers_to_a_spent_budget_close_only_the_connections_they_need_to() {
    let query = Message::query(0, Name::from_str("spent.test").unwrap(), RecordType::A);
    let mut answer = query.clone();
    answer.header.response = true;
    let (query, answer) = (query.try_encode().unwrap(), answer.try_encode().unwrap());
    let asked = || {
        let (mut client, mut server) = handshaked_pair(b"doq");
        client.send_dns_message(0, &query).unwrap();
        pump(&mut client, &mut server);
        assert_eq!(requests(&mut server).len(), 1);
        (client, server)
    };
    let ((_first_client, first), (_second_client, second)) = (asked(), asked());
    let (mut table, budget, _newcomer) = past_their_share(first, second);
    let mut socket = Socket::new(onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap());
    let mut done: VecDeque<QueryDone> = [(SERVER_KEY, 7), (OTHER_KEY, 8)]
        .into_iter()
        .map(|(conn_key, epoch)| QueryDone {
            conn_key,
            epoch,
            stream_id: 0,
            outcome: answered::<Doq>(answer.clone()),
            charge: QueryCharge::new(table.conns[&conn_key].memory.clone()),
        })
        .collect();

    table.apply_completions(&mut socket, &mut done, 0);
    assert!(
        !is_open(&table, SERVER_KEY),
        "몫을 넘긴 첫 연결이 열려 있습니다"
    );
    assert!(
        is_open(&table, OTHER_KEY),
        "앞 연결이 돌려준 자리에 드는 답의 연결을 닫았습니다"
    );
    assert!(budget.used() <= budget.limit());
}

#[test]
/// What a connection opens with is its state and room for what a stream holds besides its query
/// and answer.
fn a_connection_opens_only_when_the_budget_covers_what_it_opens_with() {
    let least = OPENING + ConnEntry::<Connection>::STREAM;
    for (limit, opens) in [(least - 1, false), (least, true)] {
        let budget = Arc::new(Budget::new(limit));
        let mut listener = listener_with(Probe::default(), ConnTable::new());
        listener.control = QuicRunControl::new(
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            budget.clone(),
        );
        let peer = "127.0.0.1:9".parse().unwrap();
        assert_eq!(
            listener.open(SERVER_KEY, b"ORIGINAL".to_vec(), peer, Instant::now()),
            opens,
            "{limit} 바이트 예산에서 {least} 바이트로 여는 연결을 잘못 다뤘습니다"
        );
        assert_eq!(budget.used(), if opens { OPENING } else { 0 });
    }
}

#[test]
/// A connection is first allowed as many streams as its lease has room for once it holds what it
/// opens with, each with a query and an answer as large as a DNS message can be and the packets
/// that carry the answer, and at least one. It may send a query that large on each of them, and
/// never less than one DoQ stream can carry.
fn a_connection_is_first_allowed_what_its_lease_has_room_for() {
    let stream = ConnEntry::<Connection>::STREAM
        + 2 * MAX_DNS_WIRE_LEN
        + Connection::sent_packets_bytes(MAX_DNS_WIRE_LEN);
    let one = onetdns_quic::doq::MAX_STREAM_BYTES as u64;
    let queries = |streams: u64| streams * MAX_DNS_WIRE_LEN as u64;
    // DoQ carries everything on bidirectional streams, so the peer may open no other. A byte less
    // than three streams' worth allows two, so no part of a stream may go uncounted.
    for (room, first) in [
        (stream - 1, (1, one, 0)),
        (3 * stream - 1, (2, queries(2), 0)),
        (3 * stream, (3, queries(3), 0)),
    ] {
        let client_socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let wait = RecvWait::new(Duration::from_millis(50));
        wait.install(&client_socket).unwrap();
        let mut listener = Listener {
            control: QuicRunControl::new(
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(false)),
                Arc::new(Budget::new(OPENING + room)),
            ),
            ..listener_with(Probe::default(), ConnTable::new())
        };
        let mut client = client_connection(b"doq");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !client.is_handshake_complete() && Instant::now() < deadline {
            exchange_once(&mut client, &mut listener, &client_socket, &wait);
        }
        assert_eq!(
            client.peer_transport_params().map(|params| {
                (
                    params.initial_max_streams_bidi,
                    params.initial_max_data,
                    params.initial_max_streams_uni,
                )
            }),
            Some(first),
            "남은 자리 {room} 바이트에 처음 허락한 스트림 수와 데이터가 틀렸습니다"
        );
    }
}

#[test]
/// The streams a connection is allowed follow its lease, so a peer can have more queries waiting
/// for answers than it was first allowed.
fn a_peer_with_room_gets_more_streams_than_it_was_first_allowed() {
    let (mut client, server) = handshaked_pair(b"doq");
    let client_socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let wait = RecvWait::new(Duration::from_millis(50));
    wait.install(&client_socket).unwrap();
    let peer = client_socket.local_addr().unwrap();
    let budget = crate::transport::testing::quic_budget();
    let mut listener = listener_with(Probe::default(), conn_table(server, peer, budget, 0));
    let first = TransportParams::server_defaults().initial_max_streams_bidi;
    let query = Message::query(0, Name::from_str("streams.test").unwrap(), RecordType::A)
        .try_encode()
        .unwrap();
    for index in 0..2 * first {
        client.send_dns_message(index * 4, &query).unwrap();
    }

    let mut waiting = 0;
    let deadline = Instant::now() + Duration::from_secs(5);
    while waiting < 2 * first && Instant::now() < deadline {
        exchange_once(&mut client, &mut listener, &client_socket, &wait);
        let ConnState::Open(conn) = &mut listener.table.conns.get_mut(&SERVER_KEY).unwrap().state
        else {
            panic!("연결이 닫혔습니다");
        };
        waiting += requests(conn).len() as u64;
    }
    assert_eq!(
        waiting,
        2 * first,
        "처음 허락한 수보다 많은 질의가 답을 기다리지 못했습니다"
    );
}
