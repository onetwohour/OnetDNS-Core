use super::*;
use crate::config::{ClientConfig, InsecureVerifier, ServerConfig};
use crate::conn::{client_handshake, server_handshake};
use std::net::{TcpListener, TcpStream};

use onetdns_core::test_sockets::{deadline_accept, deadline_connect};
use std::time::Duration;

#[derive(Clone)]
struct Socket(Arc<TcpStream>);

impl Read for Socket {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        (&*self.0).read(buf)
    }
}

impl Write for Socket {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        (&*self.0).write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        (&*self.0).flush()
    }
}

/// A server stream and the client end with its TLS connection.
fn connected() -> (SharedTlsStream<Socket>, TcpStream, TlsConnection) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let config = ServerConfig::from_pkcs8(
        ck.cert.der().as_ref().to_vec(),
        &ck.key_pair.serialize_der(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut socket = deadline_accept(&listener);
        let conn = server_handshake(&mut socket, &config).expect("서버 핸드셰이크");
        SharedTlsStream::new(conn, Socket(Arc::new(socket)), &[])
    });
    let mut client = deadline_connect(addr);
    let config = ClientConfig {
        server_name: "localhost".to_string(),
        verify_name: true,
        roots: None,
        insecure_verifier: Some(InsecureVerifier::dangerously_disable_certificate_verification()),
        ..Default::default()
    };
    let conn = client_handshake(&mut client, &config).expect("클라이언트 핸드셰이크");
    (server.join().unwrap(), client, conn)
}

#[test]
fn a_reader_waiting_for_the_peer_does_not_hold_up_the_writer() {
    let (server, mut client, mut conn) = connected();
    let mut reader = server.clone();
    let reading = std::thread::spawn(move || {
        let mut buf = [0u8; 64];
        let n = reader.read(&mut buf).unwrap();
        buf[..n].to_vec()
    });
    std::thread::sleep(Duration::from_millis(100));
    let mut writer = server;
    // On its own thread: a writer stuck behind the reader then fails the read below instead of
    // hanging the test.
    std::thread::spawn(move || writer.write_all(b"from the server"));
    assert_eq!(
        conn.read_app(&mut client)
            .expect("읽는 쪽이 막혀 있어도 쓰기는 도착해야 합니다"),
        b"from the server"
    );
    conn.write_app(&mut client, b"from the client").unwrap();
    assert_eq!(reading.join().unwrap(), b"from the client");
}

#[test]
fn a_read_timeout_keeps_the_part_of_a_record_that_arrived() {
    let (mut server, mut client, mut conn) = connected();
    server
        .get_ref()
        .0
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let mut sealed = Vec::new();
    conn.write_app(&mut sealed, b"split record").unwrap();
    client.write_all(&sealed[..7]).unwrap();
    let mut buf = [0u8; 64];
    let error = server
        .read(&mut buf)
        .expect_err("레코드가 다 오기 전에는 읽을 것이 없습니다");
    assert!(matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ));
    client.write_all(&sealed[7..]).unwrap();
    let n = server.read(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"split record");
}

#[test]
fn close_notify_reads_as_the_end_of_the_stream() {
    let (mut server, mut client, mut conn) = connected();
    conn.send_close_notify(&mut client).unwrap();
    let mut buf = [0u8; 16];
    assert_eq!(server.read(&mut buf).unwrap(), 0);
}
