use super::*;
use std::io::Cursor;
use std::net::TcpListener;
use std::thread;

use onetdns_core::ml_dsa::{MlDsa44, MlDsa65, MlDsa87, ParameterSet};
use onetdns_core::test_sockets::{deadline_accept, deadline_connect};

use crate::config::ClientCert;
use crate::conn::io::{ALERT_USER_CANCELED, CHANGE_CIPHER_SPEC};
use crate::conn::testing::{
    converse, encrypted_records, records, talk, test_peer_crypto, test_tls13_connection, NoIo,
    OwnedRecord, Party,
};
use crate::handshake::HandshakeMsg;
use crate::keyschedule::Hash;
use crate::session::ClientResumption;
use crate::testing::{insecure_test_client, ml_dsa_cert, self_signed_server};
use crate::trust::TrustStore;

/// Reads the end of the input as a closed connection.
struct Scripted {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
}

impl Scripted {
    fn new(input: Vec<u8>) -> Self {
        Self {
            input: Cursor::new(input),
            output: Vec::new(),
        }
    }
}

impl Read for Scripted {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for Scripted {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.output.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn user_canceled_does_not_end_the_read() {
    let canceled = (ContentType::Alert, &[1, ALERT_USER_CANCELED][..]);
    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[
            canceled,
            (ContentType::Alert, &[1, 0]),
        ])),
        Err(TlsError::CloseNotify)
    );
    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[
            canceled,
            (ContentType::ApplicationData, b"dns"),
        ])),
        Ok(b"dns".to_vec())
    );
}

#[test]
/// Records that carry nothing upward are dropped however many come: RFC 8446 has a receiver drop
/// compatibility ChangeCipherSpec and allows zero-length application data as padding.
fn records_without_data_are_dropped_however_many_come() {
    let canceled = (ContentType::Alert, &[1, ALERT_USER_CANCELED][..]);
    let empty = (ContentType::ApplicationData, &[][..]);
    for nothing in [canceled, empty] {
        let mut records = vec![nothing; 1000];
        records.push((ContentType::ApplicationData, b"dns"));
        assert_eq!(
            test_tls13_connection().read_app(&mut encrypted_records(&records)),
            Ok(b"dns".to_vec())
        );
    }

    let mut client = Party::client(insecure_test_client("localhost"));
    let mut server = Party::server(self_signed_server("localhost"));
    server.take(&client.sent);
    client.take(&[CHANGE_CIPHER_SPEC.repeat(1000), server.sent].concat());
    client.connection();
}

#[test]
/// A client keeps only the newest ticket, and derives a PSK only for the one taken.
fn a_newer_ticket_replaces_the_one_before() {
    let mut conn = test_tls13_connection();
    conn.outcome.resumption = Some(ClientResumption::new(
        "example.test".to_string(),
        Hash::Sha256,
        TLS_AES_128_GCM_SHA256,
        vec![7; 32],
    ));
    let ticket = |id: u8| {
        let body = crate::msg::NewSessionTicket {
            lifetime_secs: 60,
            age_add: 7,
            nonce: vec![id],
            ticket: vec![id],
            extensions: vec![],
        };
        HandshakeMsg::new(HandshakeType::NewSessionTicket, body.encode()).encode()
    };
    let tickets = [ticket(1), ticket(2)].concat();
    assert_eq!(
        conn.read_app(&mut encrypted_records(&[
            (ContentType::Handshake, &tickets),
            (ContentType::ApplicationData, b"dns"),
        ])),
        Ok(b"dns".to_vec())
    );
    let session = conn
        .take_session()
        .expect("티켓으로 세션을 만들지 않았습니다");
    assert_eq!(
        session.ticket,
        [2],
        "새 티켓이 앞 티켓을 대신하지 않았습니다"
    );
    assert_eq!(
        session.psk,
        crate::keyschedule::resumption_psk(Hash::Sha256, &[7; 32], &[2])
    );
    assert!(conn.take_session().is_none(), "꺼낸 세션이 남아 있습니다");
}

#[test]
fn invalid_protected_content_types_fail_closed() {
    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[(ContentType(0xff), b"x")])),
        Err(TlsError::UnexpectedMessage)
    );
    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[(ContentType::Handshake, b"")])),
        Err(TlsError::UnexpectedMessage)
    );
    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[(
            ContentType::Alert,
            &[1, 0, 1, 0]
        )])),
        Err(TlsError::Decode)
    );
    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[(ContentType::Alert, &[])])),
        Err(TlsError::UnexpectedMessage)
    );
}

#[test]
fn post_handshake_ticket_is_validated_across_records() {
    let ticket = crate::msg::NewSessionTicket {
        lifetime_secs: 60,
        age_add: 7,
        nonce: vec![1],
        ticket: vec![2, 3],
        extensions: vec![],
    };
    let encoded = HandshakeMsg::new(HandshakeType::NewSessionTicket, ticket.encode()).encode();
    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[
            (ContentType::Handshake, &encoded[..3]),
            (ContentType::Handshake, &encoded[3..]),
            (ContentType::ApplicationData, b"dns"),
        ])),
        Ok(b"dns".to_vec())
    );

    let key_update = HandshakeMsg::new(HandshakeType::KeyUpdate, vec![2]).encode();
    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[(
            ContentType::Handshake,
            &key_update
        )])),
        Err(TlsError::IllegalParameter)
    );
    let long_key_update = HandshakeMsg::new(HandshakeType::KeyUpdate, vec![0, 0]).encode();
    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[(
            ContentType::Handshake,
            &long_key_update
        )])),
        Err(TlsError::Decode)
    );

    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[
            (
                ContentType::Handshake,
                &[HandshakeType::NewSessionTicket.0, 0, 0]
            ),
            (ContentType::ApplicationData, b"dns"),
        ])),
        Err(TlsError::UnexpectedMessage)
    );

    let valid_key_update = HandshakeMsg::new(HandshakeType::KeyUpdate, vec![0]).encode();
    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[
            (ContentType::Handshake, &valid_key_update[..2]),
            (ContentType::Handshake, &valid_key_update[2..]),
        ])),
        Err(TlsError::UnexpectedMessage)
    );
    let mut coalesced = valid_key_update.clone();
    coalesced.extend_from_slice(&valid_key_update);
    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[(
            ContentType::Handshake,
            &coalesced
        )])),
        Err(TlsError::UnexpectedMessage)
    );
}

#[test]
/// After the handshake a server takes only KeyUpdate, and a client also NewSessionTicket. The
/// header of another message, or of a longer one, ends the read before the next record.
fn post_handshake_messages_are_refused_on_their_header() {
    let server = TlsConnection {
        is_client: false,
        ..test_tls13_connection()
    };
    for (mut conn, header, expected) in [
        (
            server,
            [HandshakeType::NewSessionTicket.0, 0, 0, 8],
            TlsError::UnexpectedMessage,
        ),
        (
            test_tls13_connection(),
            [HandshakeType::Certificate.0, 0x10, 0, 0],
            TlsError::UnexpectedMessage,
        ),
        (
            test_tls13_connection(),
            [HandshakeType::NewSessionTicket.0, 0x10, 0, 0],
            TlsError::Decode,
        ),
    ] {
        assert_eq!(
            conn.read_app(&mut encrypted_records(&[(ContentType::Handshake, &header)])),
            Err(expected),
            "클라이언트={}, 헤더={header:?}",
            conn.is_client
        );
    }
}

#[test]
/// A fatal alert from the peer gets no reply, and a dropped connection is not marked failed.
fn fatal_alert_ends_the_connection() {
    let mut conn = test_tls13_connection();
    let mut wire = encrypted_records(&[(ContentType(0xff), b"x")]);
    let received = wire.get_ref().len();
    assert_eq!(conn.read_app(&mut wire), Err(TlsError::UnexpectedMessage));
    assert_eq!(
        test_peer_crypto().unseal(&wire.get_ref()[received..]),
        Ok((ContentType::Alert, vec![2, 10]))
    );
    assert_eq!(
        conn.write_app(&mut NoIo, b"dns"),
        Err(TlsError::UnexpectedMessage)
    );
    assert_eq!(
        conn.send_close_notify(&mut NoIo),
        Err(TlsError::UnexpectedMessage)
    );
    assert_eq!(conn.read_app(&mut NoIo), Err(TlsError::UnexpectedMessage));

    let mut conn = test_tls13_connection();
    let mut wire = encrypted_records(&[(ContentType::Alert, &[2, 40])]);
    let received = wire.get_ref().len();
    let peer_alert = TlsError::PeerAlert {
        level: 2,
        description: 40,
    };
    assert_eq!(conn.read_app(&mut wire), Err(peer_alert.clone()));
    assert_eq!(
        wire.get_ref().len(),
        received,
        "받은 치명 경고에 경고로 답했습니다"
    );
    assert_eq!(conn.write_app(&mut NoIo, b"dns"), Err(peer_alert));

    let mut conn = test_tls13_connection();
    assert_eq!(
        conn.read_app(&mut std::io::Cursor::new(Vec::new())),
        Err(TlsError::Eof)
    );
    let mut after = Vec::new();
    assert_eq!(conn.send_close_notify(&mut after), Ok(()));
    assert!(!after.is_empty(), "끊긴 연결을 실패 상태로 두었습니다");
}

#[test]
fn rejected_peer_certificate_sends_certificate_unknown() {
    let mut conn = test_tls13_connection();
    let mut wire = Vec::new();
    conn.reject_peer_certificate(&mut wire);
    assert_eq!(
        test_peer_crypto().unseal(&wire),
        Ok((ContentType::Alert, vec![2, 46]))
    );
    assert_eq!(
        conn.write_app(&mut NoIo, b"dns"),
        Err(TlsError::CertificateUnknown)
    );
    let mut again = Vec::new();
    conn.reject_peer_certificate(&mut again);
    assert!(again.is_empty(), "끝난 연결에 경고를 다시 보냈습니다");

    let mut late = encrypted_records(&[(ContentType::ApplicationData, b"dns")]).into_inner();
    let (record, _) = TlsRecord::parse(&mut late).unwrap().unwrap();
    assert_eq!(conn.open(record), Err(TlsError::CertificateUnknown));
}

#[test]
/// After a partial record, the peer would read the next record as its rest; a trailing
/// close_notify would show up as an authentication failure instead of a clean close.
fn unfinished_record_write_stops_later_writes() {
    /// Accepts a fixed number of bytes, then blocks.
    struct SendBuffer(usize);

    impl Write for SendBuffer {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            if self.0 == 0 {
                return Err(std::io::ErrorKind::WouldBlock.into());
            }
            let taken = data.len().min(self.0);
            self.0 -= taken;
            Ok(taken)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let blocked = Err(TlsError::Io(std::io::ErrorKind::WouldBlock));
    let mut conn = test_tls13_connection();
    assert_eq!(conn.write_app(&mut SendBuffer(10), b"dns answer"), blocked);
    assert_eq!(conn.send_close_notify(&mut NoIo), blocked);
    assert_eq!(conn.write_app(&mut NoIo, b"dns"), blocked);

    let mut conn = test_tls13_connection();
    assert_eq!(conn.send_close_notify(&mut SendBuffer(3)), blocked);
    assert_eq!(conn.write_app(&mut NoIo, b"dns"), blocked);
}

#[test]
fn application_writes_are_fragmented_to_tls_plaintext_limits() {
    let plaintext = vec![0x5a; MAX_FRAGMENT * 2 + 17];
    let mut wire = Vec::new();
    test_tls13_connection()
        .write_app(&mut wire, &plaintext)
        .unwrap();
    let mut receiver = test_peer_crypto();
    let fragments: Vec<Vec<u8>> = records(&wire)
        .iter()
        .map(|record| {
            let (content_type, fragment) = receiver.unseal(&record.encode()).unwrap();
            assert_eq!(content_type, ContentType::ApplicationData);
            fragment
        })
        .collect();
    let lengths: Vec<usize> = fragments.iter().map(Vec::len).collect();
    assert_eq!(lengths, [MAX_FRAGMENT, MAX_FRAGMENT, 17]);
    assert_eq!(fragments.concat(), plaintext);
}

#[test]
fn data_sealed_where_it_lies_reads_as_data_written() {
    let (mut client, mut server) = talk(
        Party::client(insecure_test_client("localhost")),
        Party::server(self_signed_server("localhost")),
    );
    let mut wire = b"before".to_vec();
    let mut finish = |client: &mut TlsConnection, data: &[u8]| {
        let start = client.begin(data.len(), &mut wire);
        let room = wire.capacity();
        wire.extend_from_slice(data);
        client.finish(start, &mut wire).unwrap();
        let one_record = data.len() <= MAX_FRAGMENT && data != b"new key";
        assert!(!one_record || wire.capacity() == room, "{}", data.len());
        wire.len()
    };
    let nothing = finish(&mut client, b"");
    assert_eq!(nothing, b"before".len(), "없는 데이터를 보냈습니다");

    let long = vec![0x5a; MAX_FRAGMENT + 1];
    finish(&mut client, b"first");
    finish(&mut client, &long[..MAX_FRAGMENT]);
    finish(&mut client, &long);
    let mut request = Vec::new();
    request_key_update(&mut server, &mut request);
    server.write_app(&mut request, b"ask").unwrap();
    let asked = client.read_app(&mut Cursor::new(request));
    assert_eq!(asked, Ok(b"ask".to_vec()));
    finish(&mut client, b"new key");

    let count = records(&wire[b"before".len()..]).len();
    assert_eq!(
        count,
        1 + 1 + 2 + 2,
        "KeyUpdate 가 데이터보다 앞서야 합니다"
    );
    let mut wire = Cursor::new(wire.split_off(b"before".len()));
    for expected in [
        b"first",
        &long[..MAX_FRAGMENT],
        &long[1..],
        b"Z",
        b"new key",
    ] {
        assert_eq!(server.read_app(&mut wire).unwrap(), expected);
    }
}

#[test]
fn plaintext_that_cannot_be_sealed_does_not_stay_in_the_buffer() {
    let mut conn = test_tls13_connection();
    conn.reject_peer_certificate(&mut Vec::new());
    let mut wire = b"before".to_vec();
    let start = conn.begin(6, &mut wire);
    wire.extend_from_slice(b"secret");
    let refused = Err(TlsError::CertificateUnknown);
    assert_eq!(conn.finish(start, &mut wire), refused);
    assert_eq!(wire, b"before");

    let mut layer = RecordLayer::Tls13(test_peer_crypto());
    let oversized = vec![0; MAX_FRAGMENT + 1];
    let refused = layer.seal_into(ContentType::ApplicationData, &oversized, &mut wire);
    assert_eq!(refused, Err(TlsError::Internal));
    assert_eq!(wire, b"before");
}

#[test]
fn full_tls13_handshake_over_tcp() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);
        let cfg = Arc::new(self_signed_server("localhost"));
        let mut conn = server_handshake(&mut s, cfg).expect("서버 핸드셰이크");
        assert_eq!(conn.read_app(&mut s), Ok(b"ping".to_vec()));
        conn.write_app(&mut s, b"pong").expect("응답 송신");
        conn.version()
    });

    let mut c = deadline_connect(addr);
    let mut conn =
        client_handshake(&mut c, insecure_test_client("localhost")).expect("클라이언트 핸드셰이크");
    conn.write_app(&mut c, b"ping").unwrap();
    assert_eq!(conn.read_app(&mut c), Ok(b"pong".to_vec()));
    assert_eq!((conn.version(), server.join().unwrap()), (TLS13, TLS13));
}

#[test]
fn each_flight_goes_out_in_one_write() {
    /// A stream to a peer in memory that takes each write as it comes.
    struct Counted {
        peer: Party,
        written: Vec<u8>,
        writes: usize,
        read: usize,
    }

    impl Counted {
        fn new(peer: Party) -> Self {
            Self {
                peer,
                written: Vec::new(),
                writes: 0,
                read: 0,
            }
        }
    }

    impl Read for Counted {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let read = (&self.peer.sent[self.read..]).read(buf)?;
            self.read += read;
            Ok(read)
        }
    }

    impl Write for Counted {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.writes += 1;
            self.written.extend_from_slice(buf);
            self.peer.take(&self.written);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let (client, server) = (
        insecure_test_client("localhost"),
        self_signed_server("localhost"),
    );
    let mut to_server = Counted::new(Party::server(server.clone()));
    client_handshake(&mut to_server, client.clone()).unwrap();
    assert_eq!(to_server.writes, 2, "클라이언트의 첫 hello 와 Finished");

    let mut to_client = Counted::new(Party::client(client));
    server_handshake(&mut to_client, Arc::new(server)).unwrap();
    assert_eq!(to_client.writes, 1, "ServerHello 부터 Finished 까지");
}

#[test]
fn a_configuration_that_does_not_fit_the_wire_sends_nothing() {
    let nameless = insecure_test_client("");
    assert_eq!(
        client_handshake(&mut NoIo, nameless).err(),
        Some(TlsError::Internal)
    );
    let mut bare = self_signed_server("localhost");
    bare.cert_chain.clear();
    assert_eq!(
        server_handshake(&mut NoIo, Arc::new(bare)).err(),
        Some(TlsError::Internal)
    );
}

#[test]
/// A dropped connection has nowhere to send, and nothing more goes out after a fatal alert.
fn a_failed_handshake_sends_an_alert_unless_the_peer_is_gone() {
    for (input, error, alert) in [
        (vec![22, 3, 3, 0, 1, 20], TlsError::UnexpectedMessage, true),
        (vec![22, 3, 3, 0xff, 0xff], TlsError::RecordOverflow, true),
        (Vec::new(), TlsError::Eof, false),
        (
            vec![22, 3, 3, 0, 10, 2],
            TlsError::Io(std::io::ErrorKind::UnexpectedEof),
            false,
        ),
        (
            vec![21, 3, 3, 0, 2, 2, 40],
            TlsError::PeerAlert {
                level: 2,
                description: 40,
            },
            false,
        ),
    ] {
        let mut stream = Scripted::new(input);
        let result = client_handshake(&mut stream, insecure_test_client("localhost"));
        let sent = records(&stream.output);
        assert_eq!(sent[0].content_type, ContentType::Handshake);
        let alert =
            alert.then(|| OwnedRecord::new(ContentType::Alert, vec![2, error.alert().unwrap()]));
        assert_eq!(sent.get(1), alert.as_ref(), "{error:?}");
        assert_eq!(result.err(), Some(error));
    }
}

/// Moves to the next write key and asks for the peer's, which only a peer does.
fn request_key_update(conn: &mut TlsConnection, out: &mut Vec<u8>) {
    let request = [HandshakeType::KeyUpdate.0, 0, 0, 1, 1];
    conn.write
        .seal_into(ContentType::Handshake, &request, out)
        .unwrap();
    let traffic = conn.traffic.as_mut().unwrap();
    (traffic.write, conn.write) = updated(&traffic.write).unwrap();
}

#[test]
/// RFC 8446 wants the answer ahead of the next application data, and one answer covers every
/// request that came before it.
fn key_update_requests_are_answered_once_ahead_of_the_next_data() {
    let (mut client, mut server) = talk(
        Party::client(insecure_test_client("localhost")),
        Party::server(self_signed_server("localhost")),
    );
    let mut to_client = Vec::new();
    for _ in 0..3 {
        request_key_update(&mut server, &mut to_client);
    }
    server.write_app(&mut to_client, b"query").unwrap();
    let mut stream = Scripted::new(to_client);
    assert_eq!(client.read_app(&mut stream), Ok(b"query".to_vec()));
    assert!(stream.output.is_empty(), "읽기만 하고 답을 보냈습니다");

    client.write_app(&mut stream, b"first").unwrap();
    client.write_app(&mut stream, b"second").unwrap();
    assert_eq!(
        records(&stream.output).len(),
        3,
        "KeyUpdate 하나와 데이터 둘이어야 합니다"
    );
    let mut to_server = Cursor::new(stream.output);
    assert_eq!(server.read_app(&mut to_server), Ok(b"first".to_vec()));
    assert_eq!(server.read_app(&mut to_server), Ok(b"second".to_vec()));
}

#[test]
fn tls13_key_update_rotates_both_directions() {
    let (mut client, mut server) = talk(
        Party::client(insecure_test_client("localhost")),
        Party::server(self_signed_server("localhost")),
    );
    let mut to_client = Vec::new();
    request_key_update(&mut server, &mut to_client);
    server.write_app(&mut to_client, b"generation-one").unwrap();
    let mut stream = Scripted::new(to_client);
    assert_eq!(client.read_app(&mut stream), Ok(b"generation-one".to_vec()));
    client.write_app(&mut stream, b"client-new-key").unwrap();
    assert_eq!(
        server.read_app(&mut Cursor::new(stream.output)),
        Ok(b"client-new-key".to_vec())
    );

    for layer in [&mut server.write, &mut client.read] {
        match layer {
            RecordLayer::Tls13(crypto) => crypto.move_to_last_encryption_for_test(),
            RecordLayer::Tls12(_) => panic!("TLS 1.3을 협상해야 합니다"),
        }
    }
    let mut to_client = Vec::new();
    server.write_app(&mut to_client, b"generation-two").unwrap();
    assert_eq!(
        records(&to_client).len(),
        2,
        "KeyUpdate 를 먼저 보내야 합니다"
    );
    assert_eq!(
        client.read_app(&mut Cursor::new(to_client)),
        Ok(b"generation-two".to_vec())
    );
    let mut to_server = Vec::new();
    client.write_app(&mut to_server, b"last").unwrap();
    assert_eq!(
        records(&to_server).len(),
        1,
        "답을 청하지 않은 KeyUpdate 에 답했습니다"
    );
}

#[test]
fn large_certificate_handshake_spans_tls13_records() {
    use rcgen::{CertificateParams, CustomExtension, KeyPair};

    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 55_555, 1],
            vec![0xa5; MAX_FRAGMENT],
        ));
    let certificate = params.self_signed(&key).unwrap().der().to_vec();
    assert!(certificate.len() > MAX_FRAGMENT);
    let server = ServerConfig::from_pkcs8(certificate, &key.serialize_der()).unwrap();
    talk(
        Party::client(insecure_test_client("localhost")),
        Party::server(server),
    );
}

#[test]
/// ML-DSA signs the certificates and CertificateVerify of both sides, and each side checks the
/// other's chain against an ML-DSA root of the same parameter set. TLS 1.2 defines no ML-DSA, so a
/// client offering only 1.2 is refused.
fn ml_dsa_certificates_serve_only_tls13() {
    fn handshakes<P: ParameterSet>(scheme: u16) {
        let ca_seed = [0x41; 32];
        let issuer = Some((ca_seed, "ca.test"));
        let (ca_der, _) = ml_dsa_cert::<P>(ca_seed, "ca.test", true, None);
        let (leaf_der, leaf_key) = ml_dsa_cert::<P>([0x42; 32], "dns.test", false, issuer);
        let (client_der, client_key) = ml_dsa_cert::<P>([0x43; 32], "client.test", false, issuer);
        let ca = || TrustStore::from_ders([ca_der.as_slice()]);
        let leaf = X509::parse(&leaf_der).unwrap();
        assert!(leaf
            .verify_signed_by(&X509::parse(&ca_der).unwrap())
            .is_ok());
        assert_eq!(
            leaf.verify_signed_by(&leaf),
            Err(TlsError::BadSignature),
            "다른 키로는 서명이 맞지 않아야 합니다"
        );

        let server = ServerConfig::from_pkcs8(leaf_der, &leaf_key).expect("ML-DSA 키");
        assert_eq!(server.sign_scheme, scheme);
        let client = ClientConfig {
            server_name: "dns.test".to_string(),
            roots: Some(Arc::new(ca())),
            client_cert: ClientCert::from_pkcs8(vec![client_der], &client_key),
            ..Default::default()
        };
        assert!(
            client.client_cert.is_some(),
            "ML-DSA 클라이언트 키를 읽어야 합니다"
        );
        let (_, mutual) = talk(
            Party::client(client.clone()),
            Party::server(server.clone().with_client_ca(ca())),
        );
        assert!(
            mutual.client_auth_identity().is_some(),
            "클라이언트 인증서를 확인해야 합니다"
        );

        let (_, server) = converse(Party::tls12_client(client), Party::server(server));
        assert_eq!(
            server.error(),
            Some(TlsError::HandshakeFailure),
            "1.2 만 제안한 클라이언트는 거부해야 합니다"
        );
    }
    handshakes::<MlDsa44>(MLDSA44);
    handshakes::<MlDsa65>(MLDSA65);
    handshakes::<MlDsa87>(MLDSA87);
}
