mod proxy_header {
    use super::super::*;
    use crate::proxy::MAX_PARSED;
    use std::net::Shutdown;

    /// The server end reads with a short timeout, as a connection worker's does.
    fn connected() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client.set_nodelay(true).unwrap();
        let (server, _) = listener.accept().unwrap();
        server
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        (client, server)
    }

    /// Sends each piece in its own segment, then closes the sending side so the server reads to
    /// the end.
    fn send(mut client: TcpStream, pieces: &[&[u8]]) {
        for piece in pieces {
            client.write_all(piece).unwrap();
            std::thread::sleep(Duration::from_millis(20));
        }
        client.shutdown(Shutdown::Write).unwrap();
    }

    fn header_then_rest(pieces: Vec<Vec<u8>>) -> (Option<Option<SocketAddr>>, Vec<u8>) {
        let (client, mut server) = connected();
        let sender = std::thread::spawn(move || {
            let pieces: Vec<&[u8]> = pieces.iter().map(Vec::as_slice).collect();
            send(client, &pieces);
        });
        let header = read_proxy_header(&mut server, &AtomicBool::new(false));
        sender.join().unwrap();
        let mut rest = Vec::new();
        server
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let _ = server.read_to_end(&mut rest);
        (header, rest)
    }

    fn v2_ipv4(tlvs: usize) -> Vec<u8> {
        let mut header = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
        header.extend_from_slice(&[0x21, 0x11]);
        header.extend_from_slice(&u16::try_from(12 + tlvs).unwrap().to_be_bytes());
        header.extend_from_slice(&[192, 0, 2, 7, 198, 51, 100, 1]);
        header.extend_from_slice(&5300u16.to_be_bytes());
        header.extend_from_slice(&53u16.to_be_bytes());
        header.resize(header.len() + tlvs, 0x04);
        header
    }

    #[test]
    fn a_header_sent_at_once_is_read_without_the_query_after_it() {
        let mut sent = b"PROXY TCP4 192.0.2.7 198.51.100.1 5300 53\r\n".to_vec();
        sent.extend_from_slice(b"QUERY");
        let (header, rest) = header_then_rest(vec![sent]);
        assert_eq!(header, Some(Some("192.0.2.7:5300".parse().unwrap())));
        assert_eq!(
            rest, b"QUERY",
            "the query after the header must stay unread"
        );
    }

    #[test]
    fn a_header_sent_in_pieces_is_still_read() {
        let line = b"PROXY TCP6 2001:db8::7 2001:db8::1 5300 53\r\n";
        let mut pieces: Vec<Vec<u8>> = line.chunks(10).map(<[u8]>::to_vec).collect();
        pieces.push(b"QUERY".to_vec());
        let (header, rest) = header_then_rest(pieces);
        assert_eq!(header, Some(Some("[2001:db8::7]:5300".parse().unwrap())));
        assert_eq!(rest, b"QUERY");
    }

    #[test]
    /// TLVs are skipped by the length in the header, however long, without being buffered.
    fn v2_tlvs_longer_than_what_is_parsed_are_skipped() {
        let sent = v2_ipv4(4 * MAX_PARSED);
        // The TLVs arrive partly with the address and partly later.
        let (first, second) = sent.split_at(40);
        let mut second = second.to_vec();
        second.extend_from_slice(b"QUERY");
        let (header, rest) = header_then_rest(vec![first.to_vec(), second]);
        assert_eq!(header, Some(Some("192.0.2.7:5300".parse().unwrap())));
        assert_eq!(
            rest, b"QUERY",
            "the TLVs must be skipped and the query after them stay unread"
        );
    }

    #[test]
    /// A header that stops arriving is given up once the server stops, not at its deadline.
    fn a_stalled_header_ends_when_the_server_stops() {
        let (mut client, mut server) = connected();
        client.write_all(b"PROXY TCP4 192.0.2.7").unwrap();
        let abort = Arc::new(AtomicBool::new(false));
        let stopping = abort.clone();
        let stopper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            stopping.store(true, Ordering::Relaxed);
        });
        let started = Instant::now();
        assert_eq!(read_proxy_header(&mut server, &abort), None);
        let waited = started.elapsed();
        stopper.join().unwrap();
        drop(client);
        assert!(
            waited < PROXY_HEADER_DEADLINE / 2,
            "a stopping server must not wait out the deadline on an incomplete header: {waited:?}"
        );
    }

    #[test]
    fn a_v1_line_longer_than_the_specification_is_refused() {
        let mut line = b"PROXY TCP4 ".to_vec();
        line.resize(MAX_PARSED + 20, b'1');
        line.extend_from_slice(b"\r\n");
        let (header, _) = header_then_rest(vec![line]);
        assert_eq!(
            header, None,
            "a v1 line longer than the specification must be refused"
        );
    }
}

mod malformed {
    use super::super::*;
    use onetdns_proto::{Name, RecordType};

    /// FORMERR for unparsable messages, NOERROR for the rest.
    struct TwoAnswerHandler;

    impl Handler for TwoAnswerHandler {
        fn handle(&self, request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
            let mut response = Message::default();
            response.header.id = request.header.id;
            response.header.response = true;
            response.questions = request.questions.clone();
            Some(response)
        }

        fn handle_unparsable(&self, packet: &[u8], _ctx: &RequestCtx<'_>) -> Option<Message> {
            let mut response = Message::default();
            response.header.id = u16::from_be_bytes([packet[0], packet[1]]);
            response.header.response = true;
            response.header.rcode = 1;
            Some(response)
        }
    }

    fn send_frame(stream: &mut TcpStream, payload: &[u8]) {
        let mut framed = (payload.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(payload);
        stream.write_all(&framed).expect("Could not send the frame");
    }

    fn recv_frame(stream: &mut TcpStream) -> Option<Message> {
        let mut length = [0u8; 2];
        if stream.read_exact(&mut length).is_err() {
            return None;
        }
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(length))];
        stream.read_exact(&mut body).ok()?;
        Message::parse(&body).ok()
    }

    #[test]
    /// Breaking the connection would make a client that pipelines queries lose all of them over one
    /// broken message.
    fn a_malformed_message_does_not_end_the_tcp_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("Could not bind the listen address");
        let address = listener.local_addr().expect("Could not read the address");
        // Connected here, so a failed connect fails the test instead of leaving accept waiting.
        let mut stream = TcpStream::connect(address).expect("Could not connect");

        let client = std::thread::spawn(move || {
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("Could not set the deadline");

            // The header claims two questions but carries one.
            let mut broken = vec![0u8; 12];
            broken[0..2].copy_from_slice(&0x4321u16.to_be_bytes());
            broken[4..6].copy_from_slice(&2u16.to_be_bytes());
            broken.extend_from_slice(&[2, b'n', b's', 0, 0, 1, 0, 1]);
            assert!(Message::parse(&broken).is_err(), "Control case is invalid");
            send_frame(&mut stream, &broken);
            let first = recv_frame(&mut stream);

            let good = Message::query(0x1234, Name::from_str("ok.test").unwrap(), RecordType::A)
                .try_encode()
                .expect("Could not build the query");
            send_frame(&mut stream, &good);
            let second = recv_frame(&mut stream);
            (first, second)
        });

        let (stream, peer) = listener.accept().expect("Did not receive");
        let config = ConnectionConfig {
            poll: Duration::from_millis(200),
            proxy_protocol: false,
            trusted_proxies: Vec::new(),
        };
        handle_conn(
            stream,
            peer,
            &Arc::new(TwoAnswerHandler),
            &ConnectionStop::default(),
            &config,
        );

        let (first, second) = client.join().expect("Client died");
        let first = first.expect("Did not answer an unreadable message");
        assert_eq!(first.header.rcode, 1);
        assert_eq!(first.header.id, 0x4321);
        let second = second.expect("Closed the connection on a single unreadable message");
        assert_eq!(second.header.rcode, 0);
        assert_eq!(second.header.id, 0x1234);
    }
}

mod limit {
    use super::super::*;

    struct ShortVectoredWriter {
        bytes: Vec<u8>,
        first_limit: usize,
        vectored_calls: usize,
    }

    impl Write for ShortVectoredWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.bytes.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }

        fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
            self.vectored_calls += 1;
            let mut remaining = self.first_limit;
            let mut written = 0;
            for buf in bufs {
                let take = remaining.min(buf.len());
                self.bytes.extend_from_slice(&buf[..take]);
                written += take;
                remaining -= take;
                if remaining == 0 {
                    break;
                }
            }
            Ok(written)
        }
    }

    #[test]
    fn dns_frame_vectored_write_handles_short_prefix_and_body() {
        for first_limit in [1, 4, usize::MAX] {
            let mut writer = ShortVectoredWriter {
                bytes: Vec::new(),
                first_limit,
                vectored_calls: 0,
            };
            write_dns_frame(&mut writer, b"abcdef").unwrap();
            assert_eq!(writer.bytes, b"\0\x06abcdef");
            assert_eq!(writer.vectored_calls, 1);
        }
    }

    #[test]
    fn dns_frame_rejects_oversized_payload() {
        let mut writer = Vec::new();
        let error = write_dns_frame(&mut writer, &vec![0; usize::from(u16::MAX) + 1])
            .expect_err("oversized DNS/TCP frame");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(writer.is_empty());
    }

    #[test]
    /// The SERVFAIL keeps the RA the handler set, since it says what the server offers.
    fn an_unencodable_response_goes_out_as_servfail() {
        let request = Message::query(
            11,
            onetdns_proto::Name::from_str("invalid.example").unwrap(),
            onetdns_proto::RecordType::A,
        );
        for recursion_available in [false, true] {
            let mut response = request.clone();
            response.header.response = true;
            response.header.recursion_available = recursion_available;
            response.header.rcode = 0x1fff;
            let (mut writer, mut stream) = (Writer::new(), Vec::new());
            let mut out = Frames {
                request: &request,
                writer: &mut writer,
                send_frame: |wire: &[u8]| write_dns_frame(&mut stream, wire),
            };
            let wire = out
                .send(&response)
                .expect("the response went out unchanged instead of as SERVFAIL")
                .to_vec();
            let header = Message::parse(&wire).unwrap().header;
            assert_eq!(header.rcode, onetdns_proto::ResponseCode::ServFail.0);
            assert_eq!(
                header.recursion_available, recursion_available,
                "the SERVFAIL changed RA"
            );
            assert_eq!(
                &stream[2..],
                wire.as_slice(),
                "the handler was told other bytes than the ones sent"
            );
        }
    }

    /// Answers nothing; these tests look only at which connections are taken.
    struct Silent;

    impl Handler for Silent {
        fn handle(&self, _request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
            None
        }
    }

    fn config(poll: Duration) -> Arc<ConnectionConfig> {
        Arc::new(ConnectionConfig {
            poll,
            proxy_protocol: false,
            trusted_proxies: Vec::new(),
        })
    }

    #[test]
    fn idle_acceptor_serves_a_new_connection_without_poll_interval_delay() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let stop = ConnectionStop::default();
        let bell = Bell::new().unwrap();
        let ring_at = bell.addr();
        let worker = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                accept_worker(
                    listener,
                    bell,
                    stop,
                    ConnectionLimiter::new(8),
                    Arc::new(Silent),
                    config(Duration::from_millis(500)),
                )
            })
        };

        std::thread::sleep(Duration::from_millis(20));
        let started = Instant::now();
        let client = TcpStream::connect(address).unwrap();
        while stop.open() == 0 && started.elapsed() < Duration::from_millis(400) {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            stop.open(),
            1,
            "500ms poll interval must not delay a ready TCP listener"
        );
        drop(client);

        stop.shutdown.store(true, Ordering::Relaxed);
        onetdns_core::poll::ring(ring_at);
        worker.join().unwrap();
    }

    #[test]
    fn a_connection_over_the_limit_is_closed_at_once() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let limiter = ConnectionLimiter::new(1);
        let held = limiter.try_acquire().unwrap();
        let refused = TcpDrop::ConnectionLimit.count();
        let stop = ConnectionStop::default();
        let worker = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                accept_worker(
                    listener,
                    Bell::new().unwrap(),
                    stop,
                    limiter,
                    Arc::new(Silent),
                    config(Duration::from_millis(50)),
                )
            })
        };

        let mut client = TcpStream::connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let closed = client.read(&mut [0u8; 1]).is_ok_and(|read| read == 0);
        // Unrung, the acceptor sees the stop within its poll interval.
        stop.shutdown.store(true, Ordering::Relaxed);
        worker.join().unwrap();
        drop(held);

        assert!(
            closed,
            "A connection over the limit must be closed, not left waiting"
        );
        assert_eq!(
            stop.open(),
            0,
            "A connection over the limit must not be served"
        );
        assert!(
            TcpDrop::ConnectionLimit.count() > refused,
            "A connection over the limit must be counted"
        );
    }

    /// A connected pair whose server end reads with a short timeout, as a connection's does.
    fn connected() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        server
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        (client, server)
    }

    #[test]
    /// The idle timeout ends at the message's first byte, and the length and the body share the
    /// message's deadline counted from that byte.
    fn a_message_gets_its_deadline_at_its_first_byte() {
        let (mut client, mut server) = connected();
        // Only the ratios matter: the first byte comes within the idle timeout, the second after
        // both the idle timeout and the message time counted from the start, and the body after
        // the message deadline. Scale every value together so a slow machine cannot reorder them.
        let sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            client.write_all(&[0]).unwrap();
            std::thread::sleep(Duration::from_millis(300));
            client.write_all(&[1]).unwrap();
            std::thread::sleep(Duration::from_millis(400));
            let _ = client.write_all(&[0]);
        });
        let stop = ConnectionStop::default();
        let started = Instant::now();
        let mut wait = Wait::idle(Duration::from_millis(400), Duration::from_millis(400));
        let mut length = [0u8; 2];
        assert!(
            read_exact_until(&mut server, &mut length, &stop, &mut wait),
            "A message that started within the idle timeout must get its time from its first byte"
        );
        assert_eq!(u16::from_be_bytes(length), 1);
        assert!(
            !read_exact_until(&mut server, &mut [0u8; 1], &stop, &mut wait),
            "A body that came after the message deadline must not be taken"
        );
        assert!(started.elapsed() < Duration::from_millis(1200));
        sender.join().unwrap();
    }

    /// Answers every query, and keeps an idle connection for the time it holds.
    struct Idle(Duration);

    impl Handler for Idle {
        fn handle(&self, request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
            let mut response = request.clone();
            response.header.response = true;
            Some(response)
        }

        fn stream_idle_timeout(&self) -> Option<Duration> {
            Some(self.0)
        }
    }

    #[test]
    /// A client reuses a connection for as long as the server advertised in EDNS TCP Keepalive,
    /// so the connection stays open that long and no longer.
    fn an_idle_connection_stays_as_long_as_the_handler_says() {
        let (mut client, server) = connected();
        let peer = client.local_addr().unwrap();
        let idle = Duration::from_millis(300);
        let serving = std::thread::spawn(move || {
            let handler = Arc::new(Idle(idle));
            handle_conn(
                server,
                peer,
                &handler,
                &ConnectionStop::default(),
                &config(Duration::from_millis(50)),
            );
        });
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let name = onetdns_proto::Name::from_str("idle.test").unwrap();
        let query = Message::query(1, name, onetdns_proto::RecordType::A);
        write_dns_frame(&mut client, &query.try_encode().unwrap()).unwrap();
        let mut length = [0u8; 2];
        client.read_exact(&mut length).unwrap();
        let mut answer = vec![0u8; usize::from(u16::from_be_bytes(length))];
        client.read_exact(&mut answer).unwrap();
        let answered = Instant::now();
        let closed = client.read(&mut [0u8; 1]).is_ok_and(|read| read == 0);
        let lasted = answered.elapsed();
        serving.join().unwrap();
        assert!(
            closed,
            "An idle connection must close after its idle timeout"
        );
        // The server starts its wait once it has sent the answer, which can be before it is read.
        let earliest = idle - Duration::from_millis(50);
        assert!(
            lasted >= earliest && lasted < Duration::from_secs(2),
            "The idle timeout is {idle:?}, but the connection stayed open for {lasted:?}"
        );
    }

    /// Sends large frames until the client stops taking them, as a zone transfer does.
    struct Transfer;

    impl Handler for Transfer {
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
            let frame = vec![0u8; 60_000];
            while emit(&frame) {}
            Some(false)
        }
    }

    #[test]
    /// Each frame has its own deadline, so only the abort ends a transfer to a client that stopped
    /// reading.
    fn an_abort_ends_a_transfer_the_client_stopped_reading() {
        let (mut client, server) = connected();
        let peer = client.local_addr().unwrap();
        let stop = ConnectionStop::default();
        let serving = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let handler = Arc::new(Transfer);
                handle_conn(
                    server,
                    peer,
                    &handler,
                    &stop,
                    &config(Duration::from_millis(50)),
                );
            })
        };
        let name = onetdns_proto::Name::from_str("transfer.test").unwrap();
        let query = Message::query(1, name, onetdns_proto::RecordType::A);
        write_dns_frame(&mut client, &query.try_encode().unwrap()).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let aborted = Instant::now();
        stop.abort.store(true, Ordering::SeqCst);
        serving.join().unwrap();
        assert!(
            aborted.elapsed() < Duration::from_secs(1),
            "the transfer went on for {:?} after the abort",
            aborted.elapsed()
        );
        drop(client);
    }
}
