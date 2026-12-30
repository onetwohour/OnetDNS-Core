use super::*;
use std::io::{BufRead, BufReader};
use std::net::TcpListener;

use onetdns_core::tcp::DeadlineTcp;

use crate::api::serve::CONTROL_CONNECTION_STACK_BYTES;
use crate::api::testing::TEST_REQUEST_BYTES;

impl SharedTcp {
    pub(crate) fn write_deadline(&self) -> Option<Instant> {
        match &self.socket {
            RawTcp::Socket(socket) => *socket.write_deadline.lock_recover(),
            RawTcp::Relayed(_) => None,
        }
    }
}

#[test]
fn stream_slots_are_bounded_and_released() {
    let mut held = Vec::new();
    while let Some(g) = acquire_stream_slot() {
        held.push(g);
        assert!(
            held.len() <= MAX_CONTROL_STREAM_CONNECTIONS,
            "Concurrency limit reached; cannot acquire a slot"
        );
    }
    assert!(!held.is_empty());
    held.pop();
    assert!(
        acquire_stream_slot().is_some(),
        "A slot can be acquired again after release"
    );
}

#[test]
fn control_connection_slots_are_bounded_balanced_and_released() {
    assert_eq!(
        MAX_CONTROL_CONNECTIONS,
        MAX_CONTROL_STREAM_CONNECTIONS * 2,
        "Streaming at capacity still leaves 64 regular and Raft connections"
    );
    assert_eq!(CONTROL_CONNECTION_STACK_BYTES, 1024 * 1024);

    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut held = Vec::new();
    while let Some(guard) = acquire_connection_slot(&active) {
        held.push(guard);
    }
    assert_eq!(held.len(), MAX_CONTROL_CONNECTIONS);
    assert_eq!(
        active.load(std::sync::atomic::Ordering::Acquire),
        MAX_CONTROL_CONNECTIONS,
        "A rejected acquire does not increase the active connection count"
    );
    held.pop();
    assert!(acquire_connection_slot(&active).is_some());
}

#[test]
fn shared_tcp_clone_keeps_one_socket_owner() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    let mut shared = SharedTcp::new(client);
    let clone = shared.clone();

    assert!(std::ptr::eq(
        shared.socket().unwrap(),
        clone.socket().unwrap()
    ));
    shared.write_all(b"x").unwrap();
    let mut byte = [0u8; 1];
    server.read_exact(&mut byte).unwrap();
    assert_eq!(byte, *b"x");
    clone.shutdown(std::net::Shutdown::Both).unwrap();
}

#[test]
fn a_write_after_its_deadline_fails_at_once() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let mut writer = SharedTcp::new(server);
    writer.set_write_deadline(Instant::now() + Duration::from_secs(10));
    writer.write_all(b"in time").unwrap();
    writer.set_write_deadline(Instant::now());
    let late = writer.write_all(b"late");
    assert!(
        matches!(&late, Err(error) if error.kind() == std::io::ErrorKind::TimedOut),
        "기한이 지난 쓰기가 성공함: {late:?}"
    );
}

/// Windows loopback takes even 64 MiB into its buffers at once, so a writer never waits on a
/// slow reader there.
#[cfg(unix)]
mod slow_reader {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    use crate::api::testing::test_certificate;

    /// Reads 256 KiB every 25 ms until `done`: often enough that no single write waits long,
    /// slowly enough that a 64 MiB response takes seconds. Only a deadline on the whole
    /// response ends it in time.
    fn read_slowly(mut peer: TcpStream, done: Arc<AtomicBool>) {
        let mut chunk = vec![0u8; 256 * 1024];
        while !done.load(Ordering::Relaxed) && matches!(peer.read(&mut chunk), Ok(1..)) {
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    fn assert_write_ends_by_its_deadline(mut writer: SharedTcp, done: &AtomicBool) {
        let started = Instant::now();
        writer.set_write_deadline(started + Duration::from_millis(500));
        let written = writer.write_all(&vec![0u8; 64 * 1024 * 1024]);
        let took = started.elapsed();
        done.store(true, Ordering::Relaxed);
        assert!(
            written.is_err() && took < Duration::from_secs(3),
            "기한이 지나도 응답을 계속 씀: {written:?}, {took:?}"
        );
    }

    #[test]
    fn a_response_write_ends_by_its_deadline_however_the_client_reads() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let reader_done = done.clone();
        let reader = std::thread::spawn(move || read_slowly(client, reader_done));
        assert_write_ends_by_its_deadline(SharedTcp::new(server), &done);
        reader.join().unwrap();
    }

    #[test]
    /// The TLS layer writes a whole response in one call, a record at a time; every record
    /// still ends by the deadline.
    fn a_tls_response_write_ends_by_its_deadline_too() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        // Connected here, so a failed connect fails the test instead of leaving accept waiting.
        let mut tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let client_done = done.clone();
        let client = std::thread::spawn(move || {
            let config = onetdns_tls::ClientConfig {
                server_name: "admin.example.com".to_string(),
                verify_name: true,
                roots: None,
                insecure_verifier: Some(
                    onetdns_tls::InsecureVerifier::dangerously_disable_certificate_verification(),
                ),
                ..Default::default()
            };
            onetdns_tls::client_handshake(&mut tcp, &config).expect("TLS 핸드셰이크");
            read_slowly(tcp, client_done);
        });
        let (mut server, _) = listener.accept().unwrap();
        let conn = onetdns_tls::server_handshake(&mut server, &test_certificate())
            .expect("TLS 핸드셰이크");
        assert_write_ends_by_its_deadline(SharedTcp::new(server).with_tls(conn, &[]), &done);
        client.join().unwrap();
    }
}

#[test]
fn request_deadline_rejects_slow_drip_headers() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        for byte in b"GET / HTTP/1.1\r\n" {
            if stream.write_all(&[*byte]).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
    });

    let started = Instant::now();
    let stream = TcpStream::connect(addr).unwrap();
    let mut reader = BufReader::new(DeadlineTcp::new(
        SharedTcp::new(stream),
        started + Duration::from_millis(120),
    ));
    let mut line = String::new();
    let error = reader.read_line(&mut line).unwrap_err();
    assert!(matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ));
    assert!(started.elapsed() < Duration::from_millis(500));
    server.join().unwrap();
}

#[test]
fn control_admission_waits_for_the_complete_request() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, peer) = listener.accept().unwrap();
    server.set_nonblocking(true).unwrap();
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let budget = Arc::new(Budget::new(1 << 20));
    let mut pending = PendingControlConnection {
        stream: server,
        peer,
        accepted: Instant::now(),
        deadline: Instant::now() + Duration::from_secs(1),
        received: Buffer::new(Share::new(budget.clone())),
        guard: acquire_connection_slot(&active).unwrap(),
        awaiting: Awaiting::new(None),
    };
    let request = b"POST /v1/config/validate HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 4\r\n\r\n{}{}";
    let body_tail = 2;
    client
        .write_all(&request[..request.len() - body_tail])
        .unwrap();
    let mut scratch = [0u8; CONTROL_ADMISSION_READ_BYTES];
    // `write_all` only fills the send buffer; when bytes reach the receiver is up to the
    // kernel. Checking once before the first part arrives proves nothing about Pending, so wait
    // for it.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(matches!(
            control_admission_state(&mut pending, &mut scratch, TEST_REQUEST_BYTES).unwrap(),
            ControlAdmissionState::Pending
        ));
        if !pending.received.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "요청 앞부분이 도착하지 않았습니다"
        );
        std::thread::sleep(Duration::from_millis(1));
    }

    client
        .write_all(&request[request.len() - body_tail..])
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if matches!(
            control_admission_state(&mut pending, &mut scratch, TEST_REQUEST_BYTES).unwrap(),
            ControlAdmissionState::Ready
        ) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "요청 나머지가 도착하지 않았습니다"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        &*pending.received, request,
        "파서가 받을 요청이 보낸 것과 다릅니다"
    );
    assert_eq!(budget.used(), pending.received.share().held());
}

#[test]
fn control_admission_detects_close_after_partial_request() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, peer) = listener.accept().unwrap();
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut pending = PendingControlConnection {
        stream: server,
        peer,
        accepted: Instant::now(),
        deadline: Instant::now() + Duration::from_secs(1),
        received: Buffer::new(Share::new(request_budget())),
        guard: acquire_connection_slot(&active).unwrap(),
        awaiting: Awaiting::new(None),
    };
    pending.stream.set_nonblocking(true).unwrap();
    client.write_all(b"G").unwrap();
    drop(client);

    let mut scratch = [0u8; CONTROL_ADMISSION_READ_BYTES];
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if matches!(
            control_admission_state(&mut pending, &mut scratch, TEST_REQUEST_BYTES).unwrap(),
            ControlAdmissionState::Closed
        ) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "부분 요청 뒤 FIN을 감지해야 합니다"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(&*pending.received, b"G");
}

#[test]
/// A request keeps its part of the memory for requests however full that is, and is turned
/// away once it would need more with no room left.
fn a_request_keeps_its_part_of_a_full_budget() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, peer) = listener.accept().unwrap();
    server.set_nonblocking(true).unwrap();
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // Two shares make a part of 32 bytes, and the other share holds all 64.
    let budget = Arc::new(Budget::new(64));
    let other = Share::new(budget.clone());
    assert!(other.resize(0, 64));
    let mut pending = PendingControlConnection {
        stream: server,
        peer,
        accepted: Instant::now(),
        deadline: Instant::now() + Duration::from_secs(1),
        received: Buffer::new(Share::new(budget.clone())),
        guard: acquire_connection_slot(&active).unwrap(),
        awaiting: Awaiting::new(None),
    };
    let mut scratch = [0u8; CONTROL_ADMISSION_READ_BYTES];
    // `write_all` only fills the send buffer; a single read may still find the socket empty.
    let deadline = Instant::now() + Duration::from_secs(5);
    client.write_all(b"GET / HTTP/1.1\r\n").unwrap();
    while pending.received.len() < 16 {
        assert!(
            matches!(
                control_admission_state(&mut pending, &mut scratch, TEST_REQUEST_BYTES).unwrap(),
                ControlAdmissionState::Pending
            ),
            "찬 예산에서 몫 안의 요청을 돌려보냈습니다"
        );
        assert!(
            Instant::now() < deadline,
            "보낸 바이트가 받는 쪽에 도착하지 않았습니다"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    client.write_all(b"Host: localhost\r\nX: y\r\n").unwrap();
    loop {
        match control_admission_state(&mut pending, &mut scratch, TEST_REQUEST_BYTES).unwrap() {
            ControlAdmissionState::Overloaded => break,
            ControlAdmissionState::Pending => {}
            _ => panic!("몫을 넘는 요청을 돌려보내지 않았습니다"),
        }
        assert!(
            Instant::now() < deadline,
            "몫을 넘는 요청을 돌려보내지 않았습니다"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(
        pending.received.share().held() <= 32,
        "몫을 넘어 쥐었습니다"
    );
}

#[test]
fn control_admission_defers_malformed_framing_to_the_authoritative_parser() {
    let oversize = format!(
        "POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
        TEST_REQUEST_BYTES + 1
    );
    for request in [
        b"POST / HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\n".as_slice(),
        b"POST / HTTP/1.1\r\nContent-Length: nope\r\n\r\n".as_slice(),
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
        oversize.as_bytes(),
    ] {
        let header_end = request
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap()
            + 4;
        assert_eq!(
            control_request_required_bytes(request, header_end, TEST_REQUEST_BYTES),
            header_end
        );
    }
}

#[test]
/// Only new bytes are searched for the end of the head, so it must still be found when reads
/// split it; from then on the head gives the request's length.
fn a_request_head_split_across_reads_is_found() {
    let request =
        b"POST /v1/config/validate HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\n{}{}";
    let head_end = request.len() - 4;
    let mut scan = RequestScan::Head { searched: 0 };
    for end in 0..=request.len() {
        let expected = if end < head_end {
            TEST_REQUEST_BYTES
        } else {
            request.len()
        };
        assert_eq!(
            scan.required(&request[..end], TEST_REQUEST_BYTES),
            expected,
            "{end}바이트까지 받았을 때"
        );
    }
}
