use super::*;
use std::sync::atomic::AtomicUsize;

/// Answers every framed message on a connection with `tag`.
fn tagging_listener(
    listener: TcpListener,
    tag: u8,
    limiter: Arc<ConnectionLimiter>,
) -> EncryptedTcpListener {
    EncryptedTcpListener::spawn(
        listener,
        "handover-test",
        AdmissionProtocol::Dnscrypt,
        limiter,
        |_| false,
        None,
        move |connection: AdmittedConnection| {
            thread::spawn(move || {
                let AdmittedConnection {
                    stream,
                    signals,
                    hold: _hold,
                    ..
                } = connection;
                let wait = Duration::from_secs(5);
                let mut stream = signals.watch(DeadlineTcp::new(stream, Instant::now() + wait));
                loop {
                    let mut len = [0u8; 2];
                    if stream.read_exact(&mut len).is_err() {
                        return;
                    }
                    let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
                    if stream.read_exact(&mut body).is_err() || stream.write_all(&[tag]).is_err() {
                        return;
                    }
                    stream.set_deadline(Instant::now() + wait);
                }
            });
        },
    )
    .unwrap()
}

/// Closes with a reset, so clients asking in a loop leave no port in TIME_WAIT.
fn ask(addr: SocketAddr) -> Option<u8> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).ok()?;
    onetdns_core::tcp::reset_on_close(&stream).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    stream.write_all(&[0, 4, b'p', b'i', b'n', b'g']).ok()?;
    let mut tag = [0u8; 1];
    stream.read_exact(&mut tag).ok()?;
    Some(tag[0])
}

#[test]
/// A stop rings the accept loop's bell, so it does not wait out the loop's idle wait.
fn stopping_an_idle_listener_returns_at_once() {
    let mut listener = tagging_listener(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        1,
        Arc::new(ConnectionLimiter::default()),
    );
    // Answered, so the accept loop has gone back to waiting.
    assert_eq!(ask(listener.addr()), Some(1));

    let started = Instant::now();
    listener.stop_reading();
    let stopped = started.elapsed();
    assert!(
        stopped < threads::SHUTDOWN_POLL / 2,
        "멈추라는 신호를 받은 accept 루프는 다음 확인 시각을 기다리지 않고 끝나야 합니다: {stopped:?}"
    );
}

#[test]
/// Connections keep being answered while a listener hands its socket to the next: on Unix the
/// next starts accepting before the first stops, on Windows after it stops reading. Either way
/// the first answers what it accepted, and the next answers what waits on the socket.
fn listener_hands_its_socket_over_without_dropping_connections() {
    let mut first = tagging_listener(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        1,
        Arc::new(ConnectionLimiter::default()),
    );
    let addr = first.addr();
    let stop = Arc::new(AtomicBool::new(false));
    let failed = Arc::new(AtomicUsize::new(0));
    let by_next = Arc::new(AtomicUsize::new(0));
    let clients: Vec<_> = (0..4)
        .map(|_| {
            let (stop, failed, by_next) = (stop.clone(), failed.clone(), by_next.clone());
            thread::spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    match ask(addr) {
                        Some(2) => {
                            by_next.fetch_add(1, Ordering::Relaxed);
                        }
                        Some(_) => {}
                        None => {
                            failed.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            })
        })
        .collect();

    thread::sleep(Duration::from_millis(300));
    let socket = first.socket().unwrap();
    if cfg!(windows) {
        first.stop_reading();
    }
    let next = tagging_listener(socket, 2, Arc::new(ConnectionLimiter::default()));
    drop(first);
    thread::sleep(Duration::from_millis(500));
    stop.store(true, Ordering::Release);
    for client in clients {
        client.join().unwrap();
    }
    drop(next);

    assert_eq!(
        failed.load(Ordering::Relaxed),
        0,
        "넘기는 동안 답을 받지 못한 연결이 있습니다"
    );
    assert!(
        by_next.load(Ordering::Relaxed) > 0,
        "넘겨받은 쪽이 답하지 않았습니다"
    );
}

#[test]
fn encrypted_connection_threads_have_an_explicit_stack_bound() {
    assert_eq!(CONNECTION_THREAD_STACK_BYTES, 1024 * 1024);
    let thread = spawn_bounded_connection_thread("bounded-connection-test", || {
        std::thread::current().name() == Some("bounded-connection-test")
    })
    .unwrap();
    assert!(thread.join().unwrap());
}

#[test]
fn detached_connection_threads_can_be_waited_without_retaining_handles() {
    let tracker = ConnectionTracker::new();
    let activity = tracker.track();
    let thread = spawn_bounded_connection_thread("detached-connection-test", move || {
        std::thread::sleep(Duration::from_millis(20));
        drop(activity);
    })
    .unwrap();
    drop(thread);

    tracker.wait_until_idle();
    let next = tracker.track();
    drop(next);
    tracker.wait_until_idle();
}

#[test]
fn listener_lifetime_wait_is_local_to_its_tracker() {
    let first = ConnectionTracker::new();
    let second = ConnectionTracker::new();
    let first_activity = first.track();
    let second_activity = second.track();

    drop(first_activity);
    first.wait_until_idle();
    drop(second_activity);
    second.wait_until_idle();
}

fn tls_record(payload: &[u8]) -> Vec<u8> {
    let mut record = vec![22, 3, 1];
    record.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    record.extend_from_slice(payload);
    record
}

#[test]
fn tls_admission_requires_a_complete_client_hello() {
    let hello = [1, 0, 0, 6, 3, 3, 0, 0, 0, 0];
    let mut frame = FirstFrame::new(AdmissionProtocol::Tls);
    let mut prefix = tls_record(&hello[..2]);
    assert_eq!(frame.state(&prefix).unwrap(), AdmissionState::Pending);
    prefix.extend_from_slice(&tls_record(&hello[2..]));
    assert_eq!(frame.state(&prefix).unwrap(), AdmissionState::Ready);
}

#[test]
fn tls_admission_rejects_oversized_lengths() {
    let tls = |prefix: &[u8]| FirstFrame::new(AdmissionProtocol::Tls).state(prefix);
    assert!(tls(&[22, 3, 1, 0x40, 0x01]).is_err());
    assert!(tls(&tls_record(&[1, 3, 0, 0])).is_err());
}

#[test]
fn dnscrypt_admission_requires_the_complete_bounded_frame() {
    let dnscrypt = |prefix: &[u8]| FirstFrame::new(AdmissionProtocol::Dnscrypt).state(prefix);
    assert_eq!(dnscrypt(&[0, 3, 1, 2]).unwrap(), AdmissionState::Pending);
    assert_eq!(dnscrypt(&[0, 3, 1, 2, 3]).unwrap(), AdmissionState::Ready);
    assert!(
        dnscrypt(&[0x20, 0x01]).is_err(),
        "8KiB를 넘는 선언은 본문을 기다리면 안 됩니다"
    );
}

#[test]
fn prefixed_tcp_replays_admission_bytes_before_the_socket() {
    use std::io::{Read, Write};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    client.write_all(b"tail").unwrap();

    let mut stream = PrefixedTcp::new(server, b"prefix-".to_vec(), None);
    let mut bytes = [0u8; 11];
    stream.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"prefix-tail");
}

#[test]
fn admitted_connections_send_without_waiting_for_acks() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, peer) = listener.accept().unwrap();
    assert!(
        !server.nodelay().unwrap(),
        "대조군: 받은 소켓은 Nagle 이 켜져 있습니다"
    );
    let limiter = ConnectionLimiter::new(1);
    let pending = PendingEncryptedConnection::admit(server, peer, &limiter, AdmissionProtocol::Tls)
        .unwrap()
        .unwrap();
    assert!(pending.stream.nodelay().unwrap());
}

#[test]
fn pending_connection_promotes_only_after_complete_frame() {
    use std::io::{Read, Write};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, peer) = listener.accept().unwrap();
    let limiter = ConnectionLimiter::new(1);
    let mut pending =
        PendingEncryptedConnection::admit(server, peer, &limiter, AdmissionProtocol::Dnscrypt)
            .unwrap()
            .unwrap();

    client.write_all(&[0, 3, 1, 2]).unwrap();
    assert_eq!(pending.read_available().unwrap(), AdmissionState::Pending);
    client.write_all(&[3]).unwrap();
    let ready_by = Instant::now() + Duration::from_secs(1);
    while pending.read_available().unwrap() != AdmissionState::Ready {
        assert!(Instant::now() < ready_by);
        thread::sleep(Duration::from_millis(5));
    }

    let (mut stream, promoted_peer, _guard) = pending.into_ready().unwrap();
    assert_eq!(promoted_peer, peer);
    let mut frame = [0u8; 5];
    stream.read_exact(&mut frame).unwrap();
    assert_eq!(frame, [0, 3, 1, 2, 3]);
}

#[test]
/// A silent peer's socket never turns readable, so the deadline must cut it unread.
fn pending_connection_observes_absolute_deadline() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, peer) = listener.accept().unwrap();
    let limiter = ConnectionLimiter::new(1);
    let mut pending = vec![PendingEncryptedConnection::with_deadline(
        server,
        peer,
        limiter.try_acquire().unwrap(),
        limiter.first_frame_share(),
        AdmissionProtocol::Tls,
        Instant::now(),
    )
    .unwrap()];

    let mut failure = None;
    poll_pending_encrypted_connections(
        &mut pending,
        |_| false,
        |_, _, _| panic!("받아들이면 안 되는 연결을 받아들였습니다"),
        |_, error| failure = Some(error),
    );
    assert_eq!(
        failure.expect("기한이 지난 연결을 끊지 않았습니다").kind(),
        io::ErrorKind::TimedOut
    );
    assert!(pending.is_empty());
}

/// Holds one pending connection on a single-slot limiter while `misbehave` drives the client,
/// polls until the connection fails, checks that the failure returned the slot, and returns
/// the error.
fn failed_admission(
    protocol: AdmissionProtocol,
    deadline: Duration,
    misbehave: impl FnOnce(&mut TcpStream) + Send + 'static,
) -> io::Error {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, peer) = listener.accept().unwrap();
    let limiter = ConnectionLimiter::new(1);
    let connection = PendingEncryptedConnection::with_deadline(
        server,
        peer,
        limiter.try_acquire().unwrap(),
        limiter.first_frame_share(),
        protocol,
        Instant::now() + deadline,
    )
    .unwrap();
    let mut pending = vec![connection];
    assert!(
        limiter.try_acquire().is_none(),
        "대조군이 무효입니다. 기다리는 연결이 자리를 잡지 않았습니다"
    );

    let client = thread::spawn(move || {
        misbehave(&mut client);
        client
    });
    let give_up = Instant::now() + Duration::from_secs(5);
    let mut failure = None;
    while failure.is_none() {
        assert!(
            Instant::now() < give_up,
            "기다리는 연결이 실패하지 않았습니다"
        );
        thread::sleep(Duration::from_millis(10));
        poll_pending_encrypted_connections(
            &mut pending,
            |_| true,
            |_, _, _| panic!("받아들이면 안 되는 연결을 받아들였습니다"),
            |_, error| failure = Some(error),
        );
    }
    drop(client.join().unwrap());
    assert!(pending.is_empty());
    assert!(
        limiter.try_acquire().is_some(),
        "실패한 연결이 자리를 돌려주지 않았습니다"
    );
    failure.unwrap()
}

#[test]
fn failed_admission_returns_its_connection_slot() {
    let long = Duration::from_secs(30);

    let closed = failed_admission(AdmissionProtocol::Dnscrypt, long, |client| {
        client.write_all(&[0, 3, 1]).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
    });
    assert_eq!(closed.kind(), io::ErrorKind::UnexpectedEof);

    let oversized = failed_admission(AdmissionProtocol::Dnscrypt, long, |client| {
        client.write_all(&[0x20, 0x01]).unwrap();
    });
    assert_eq!(
        oversized.to_string(),
        "DNSCrypt TCP frame length is out of range"
    );

    let long_hello = failed_admission(AdmissionProtocol::Tls, long, |client| {
        client.write_all(&tls_record(&[1, 3, 0, 0])).unwrap();
    });
    assert_eq!(
        long_hello.to_string(),
        "TLS ClientHello is longer than the protocol allows"
    );

    let silent = failed_admission(AdmissionProtocol::Tls, Duration::from_millis(100), |_| {});
    assert_eq!(silent.kind(), io::ErrorKind::TimedOut);
}

/// Polls until `done`, keeping who failed and why.
fn poll_until(
    pending: &mut Vec<PendingEncryptedConnection>,
    failed: &mut Vec<(SocketAddr, io::Error)>,
    done: impl Fn(&[PendingEncryptedConnection], &[(SocketAddr, io::Error)]) -> bool,
) {
    let give_up = Instant::now() + Duration::from_secs(5);
    while !done(pending, failed) {
        assert!(
            Instant::now() < give_up,
            "기다리는 연결이 기대한 상태에 이르지 않았습니다"
        );
        thread::sleep(Duration::from_millis(5));
        poll_pending_encrypted_connections(
            pending,
            |_| true,
            |_, _, _| panic!("받아들이면 안 되는 연결을 받아들였습니다"),
            |peer, error| failed.push((peer, error)),
        );
    }
}

#[test]
/// A waiting connection keeps its part of the memory for first frames however full that is,
/// and one keeping more is let go while it is overspent. A frame's memory comes back once the
/// frame is replayed.
fn waiting_connections_share_the_memory_for_first_frames() {
    // The largest DNSCrypt frame fits with room to spare, so growing to it needs no room past
    // the limit.
    let budget = Arc::new(onetdns_core::memory::Budget::new(MAX_TCP_QUERY + 2 + 1000));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let limiter = ConnectionLimiter::new(2);
    let open = || {
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, peer) = listener.accept().unwrap();
        let pending = PendingEncryptedConnection::with_deadline(
            server,
            peer,
            limiter.try_acquire().unwrap(),
            Share::new(budget.clone()),
            AdmissionProtocol::Dnscrypt,
            Instant::now() + Duration::from_secs(30),
        )
        .unwrap();
        (client, pending)
    };
    let (mut large, large_pending) = open();
    let (mut small, small_pending) = open();
    let large_peer = large_pending.peer();
    let mut pending = vec![large_pending, small_pending];
    let mut failed = Vec::new();

    // Claims the largest frame and holds back its last bytes, keeping more than half.
    large.write_all(&[0x20, 0x00]).unwrap();
    large.write_all(&[0; 8000]).unwrap();
    poll_until(&mut pending, &mut failed, |pending, _| {
        pending.iter().any(|waiting| waiting.prefix.len() == 8002)
    });
    assert!(failed.is_empty(), "남은 자리에서 자라는 연결을 놓았습니다");

    // Within its half, but past the room the large one left.
    small.write_all(&[0x0f, 0x9e]).unwrap();
    small.write_all(&[0; 1998]).unwrap();
    poll_until(&mut pending, &mut failed, |_, failed| !failed.is_empty());
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].0, large_peer, "몫 안에 있는 연결을 놓았습니다");
    assert_eq!(failed[0].1.kind(), io::ErrorKind::OutOfMemory);
    assert!(budget.used() <= budget.limit());

    small.write_all(&[0; 2000]).unwrap();
    let mut admitted = None;
    let give_up = Instant::now() + Duration::from_secs(5);
    while admitted.is_none() {
        assert!(
            Instant::now() < give_up,
            "완성된 프레임을 넘기지 않았습니다"
        );
        thread::sleep(Duration::from_millis(5));
        poll_pending_encrypted_connections(
            &mut pending,
            |_| true,
            |stream, _, guard| admitted = Some((stream, guard)),
            |_, error| panic!("몫 안에 있는 연결을 놓았습니다: {error}"),
        );
    }
    let (mut stream, _guard) = admitted.unwrap();
    assert!(
        budget.used() > 0,
        "대조군이 무효입니다. 넘긴 프레임이 몫을 쥐지 않았습니다"
    );
    let mut frame = [0u8; 4000];
    stream.read_exact(&mut frame).unwrap();
    assert_eq!(
        budget.used(),
        0,
        "다시 읽은 프레임의 메모리를 돌려주지 않았습니다"
    );
}

#[test]
/// A connection still waiting for its first frame holds its slot, so the listener refuses the
/// next one; the slot comes back when the waiting peer leaves, and again when a served
/// connection ends.
fn listener_refuses_at_the_cap_and_recovers() {
    let listener = tagging_listener(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        1,
        ConnectionLimiter::new(1),
    );
    let addr = listener.addr();
    let ask_until_answered = || {
        let give_up = Instant::now() + Duration::from_secs(5);
        while ask(addr).is_none() {
            assert!(Instant::now() < give_up, "상한에서 풀려나지 않았습니다");
            thread::sleep(Duration::from_millis(10));
        }
    };

    let waiting = TcpStream::connect(addr).unwrap();
    assert_eq!(
        ask(addr),
        None,
        "첫 프레임을 기다리는 연결이 자리를 차지하지 않았습니다"
    );
    drop(waiting);
    ask_until_answered();
    ask_until_answered();
    drop(listener);
}

/// What `pending_client` leaves unsent of its frame.
const REST_OF_FRAME: [u8; 5] = [4, b'p', b'i', b'n', b'g'];

/// Connects and sends the first byte of a frame, which leaves the connection pending.
fn pending_client(addr: SocketAddr) -> TcpStream {
    let mut client = TcpStream::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client.write_all(&[0]).unwrap();
    client
}

fn read_tag(client: &mut TcpStream) -> io::Result<u8> {
    let mut tag = [0u8; 1];
    client.read_exact(&mut tag)?;
    Ok(tag[0])
}

#[test]
/// Without its socket in the wait, a pending connection would be read only when the wait runs
/// out, which is bounded only for a lost ring.
fn a_first_frame_is_read_when_it_arrives() {
    let listener = tagging_listener(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        1,
        Arc::new(ConnectionLimiter::default()),
    );
    for _ in 0..3 {
        let mut client = pending_client(listener.addr());
        // The accept loop takes it and goes back to waiting.
        thread::sleep(Duration::from_millis(50));
        let sent = Instant::now();
        client.write_all(&REST_OF_FRAME).unwrap();
        assert_eq!(read_tag(&mut client).unwrap(), 1);
        assert!(
            sent.elapsed() < threads::SHUTDOWN_POLL / 5,
            "도착한 첫 프레임을 바로 읽지 않았습니다: {:?}",
            sent.elapsed()
        );
    }
}

#[test]
/// A wait reports pending connections by their place in the list, and admitting one moves
/// another into its place. Each must still be admitted, whichever completes first.
fn pending_connections_are_admitted_whichever_completes_first() {
    let listener = tagging_listener(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        1,
        Arc::new(ConnectionLimiter::default()),
    );
    let mut clients: Vec<TcpStream> = (0..3).map(|_| pending_client(listener.addr())).collect();
    thread::sleep(Duration::from_millis(100));
    for order in [[0, 2].as_slice(), &[1]] {
        for &i in order {
            clients[i].write_all(&REST_OF_FRAME).unwrap();
        }
        for &i in order {
            read_tag(&mut clients[i])
                .unwrap_or_else(|error| panic!("연결 {i} 이 답을 받지 못했습니다: {error}"));
        }
    }
}

#[test]
/// An admin request on a DoH address that changes the DoH settings lets go of the listener it
/// came on, and it ends only after that returns.
fn a_retired_listener_leaves_its_connections_to_end_on_their_own() {
    let held = Arc::new(Mutex::new(Vec::new()));
    let keep = held.clone();
    let listener = EncryptedTcpListener::spawn(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        "retire-test",
        AdmissionProtocol::Dnscrypt,
        Arc::new(ConnectionLimiter::default()),
        |_| false,
        None,
        move |connection| keep.lock_recover().push(connection),
    )
    .unwrap();
    let mut client = TcpStream::connect(listener.addr()).unwrap();
    client.write_all(&[0, 4, b'p', b'i', b'n', b'g']).unwrap();
    let sent = Instant::now();
    while held.lock_recover().is_empty() {
        assert!(sent.elapsed() < DRAIN_LIMIT, "연결을 받지 않았습니다");
        thread::sleep(Duration::from_millis(1));
    }

    let (done, retired) = mpsc::channel();
    thread::spawn(move || {
        listener.retire();
        let _ = done.send(());
    });
    assert!(
        retired.recv_timeout(threads::SHUTDOWN_POLL / 2).is_ok(),
        "리스너를 놓으면서 그 리스너의 요청이 끝나길 기다렸습니다"
    );
    held.lock_recover().clear();
}

#[test]
/// A listener that stopped reading goes on admitting what it accepted. A server stop meanwhile
/// must end that at once, not when the wait runs out.
fn a_server_stop_ends_the_drain_at_once() {
    let shutdown = Arc::new(AtomicBool::new(false));
    let mut listener = EncryptedTcpListener::spawn(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        "drain-test",
        AdmissionProtocol::Dnscrypt,
        Arc::new(ConnectionLimiter::default()),
        |_| false,
        Some(shutdown.clone()),
        drop,
    )
    .unwrap();
    // Its frame never completes, so it would stay in the drain until DRAIN_LIMIT.
    let _client = pending_client(listener.addr());
    thread::sleep(Duration::from_millis(50));
    listener.stop_reading();
    // The drain is waiting by now.
    thread::sleep(Duration::from_millis(20));

    let raised = Instant::now();
    threads::raise(&shutdown);
    while !listener.drained() {
        assert!(
            raised.elapsed() < DRAIN_LIMIT,
            "서버가 멈췄는데 드레인이 끝나지 않았습니다"
        );
        thread::sleep(Duration::from_millis(1));
    }
    assert!(
        raised.elapsed() < threads::SHUTDOWN_POLL / 2,
        "서버가 멈췄는데 드레인이 대기 시간이 다할 때까지 이어졌습니다: {:?}",
        raised.elapsed()
    );
}
