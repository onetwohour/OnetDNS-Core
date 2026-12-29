//! Fake upstreams over UDP, TCP, TLS and QUIC, and the queries the tests of several modules send
//! them.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_proto::{Message, Name, RData, Record, RecordType};

pub(crate) mod quic;
pub(crate) mod tls;

/// TLS-over-TCP upstream that reports its first read after the handshake, to see how the client
/// ended the connection: PeerAlert when it sent a fatal alert, another error when it closed without
/// one. Returns the server address, a trust store that trusts only the dns.test certificate, and a
/// receiver of each connection's first read.
pub(crate) fn tls_first_read_recorder(
    alpn: &[u8],
) -> (
    SocketAddr,
    Arc<onetdns_tls::TrustStore>,
    std::sync::mpsc::Receiver<Result<Vec<u8>, onetdns_tls::TlsError>>,
) {
    let ck = rcgen::generate_simple_self_signed(vec!["dns.test".to_string()]).unwrap();
    let cert_der = ck.cert.der().to_vec();
    let trust = Arc::new(onetdns_tls::TrustStore::from_ders([cert_der.as_slice()]));
    let (sign_scheme, sign) =
        onetdns_tls::signer_from_pkcs8_der(&ck.key_pair.serialize_der()).unwrap();
    let cfg = onetdns_tls::ServerConfig {
        cert_chain: vec![cert_der],
        sign_scheme,
        sign,
        alpn: vec![alpn.to_vec()],
        client_ca: None,
        resumption: None,
        key_exchange: Default::default(),
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (reads, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let Ok(mut conn) = onetdns_tls::server_handshake(&mut stream, &cfg) else {
                continue;
            };
            if reads.send(conn.read_app(&mut stream)).is_err() {
                return;
            }
        }
    });
    (addr, trust, received)
}

/// TCP upstream that reports the supported groups of each connection's ClientHello, then closes the
/// connection. The report comes first, so a client that sees the close finds it already sent.
pub(crate) fn client_hello_groups_recorder() -> (SocketAddr, std::sync::mpsc::Receiver<Vec<u16>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (groups, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let Some(hello) = read_client_hello(&mut stream) else {
                continue;
            };
            let offered = hello
                .ext(onetdns_tls::msg::consts::EXT_SUPPORTED_GROUPS)
                .and_then(onetdns_tls::Extension::as_supported_groups)
                .unwrap_or_default();
            if groups.send(offered).is_err() {
                return;
            }
        }
    });
    (addr, received)
}

fn read_client_hello(stream: &mut std::net::TcpStream) -> Option<onetdns_tls::ClientHello> {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut wire = Vec::new();
    let mut buf = [0; 4096];
    loop {
        if let Some((record, _)) = onetdns_tls::TlsRecord::parse(&wire).ok()? {
            let (message, _) = onetdns_tls::HandshakeMsg::parse(&record.fragment).ok()??;
            return onetdns_tls::ClientHello::from_handshake(&message).ok();
        }
        let read = stream.read(&mut buf).ok().filter(|read| *read > 0)?;
        wire.extend_from_slice(&buf[..read]);
    }
}

pub(crate) fn wait_until(timeout: Duration, condition: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if condition() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    condition()
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum AfterAnswer {
    AnswerAgain,
    Close,
    /// Keeps the connection open and reads later queries without answering them.
    Ignore,
}

/// TCP server answering queries with an empty response. Returns the address and the number of
/// connections accepted.
pub(crate) fn spawn_tcp_answerer(after: AfterAnswer) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = accepted.clone();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().map_while(Result::ok) {
            counter.fetch_add(1, Ordering::SeqCst);
            let mut answered = false;
            std::thread::spawn(move || loop {
                let mut len = [0u8; 2];
                if stream.read_exact(&mut len).is_err() {
                    return;
                }
                let mut wire = vec![0; u16::from_be_bytes(len) as usize];
                if stream.read_exact(&mut wire).is_err() {
                    return;
                }
                if answered && after == AfterAnswer::Ignore {
                    continue;
                }
                let request = Message::parse(&wire).unwrap();
                let mut response = Message::default();
                response.header.id = request.header.id;
                response.header.response = true;
                response.questions = request.questions.clone();
                let wire = response.try_encode().unwrap();
                let mut framed = (wire.len() as u16).to_be_bytes().to_vec();
                framed.extend_from_slice(&wire);
                if stream.write_all(&framed).is_err() || after == AfterAnswer::Close {
                    return;
                }
                answered = true;
            });
        }
    });
    (addr, accepted)
}

pub(crate) fn answer_for(req: &Message, ip: Ipv4Addr) -> Message {
    let mut m = Message::default();
    m.header.id = req.header.id;
    m.header.response = true;
    m.header.recursion_available = true;
    m.questions = req.questions.clone();
    if let Some(q) = req.questions.first() {
        m.answers
            .push(Record::new(q.name.clone(), 60, RData::A(ip)));
    }
    m
}

pub(crate) fn mock_udp(ip: Ipv4Addr) -> SocketAddr {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            if let Ok(req) = Message::parse(&buf[..n]) {
                let _ = sock.send_to(&answer_for(&req, ip).try_encode().unwrap(), from);
            }
        }
    });
    addr
}

/// Answers one query; the handle gives the address it came from.
pub(crate) fn answer_once(ip: Ipv4Addr) -> (SocketAddr, std::thread::JoinHandle<SocketAddr>) {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = sock.local_addr().unwrap();
    let asker = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let (n, from) = sock.recv_from(&mut buf).unwrap();
        let req = Message::parse(&buf[..n]).unwrap();
        sock.send_to(&answer_for(&req, ip).try_encode().unwrap(), from)
            .unwrap();
        from
    });
    (addr, asker)
}

pub(crate) fn assert_port_free(port: u16) {
    assert!(
        onetdns_core::udp::bind((Ipv4Addr::UNSPECIFIED, port)).is_ok(),
        "질의를 마친 소켓이 포트 {port} 를 쥐고 있습니다. 다음 질의가 공격자가 본 포트로 나갈 수 있습니다"
    );
}

pub(crate) fn query(name: &str) -> Message {
    Message::query(0xBEEF, Name::from_str(name).unwrap(), RecordType::A)
}

/// A TCP/UDP socket pair on one port. A port may be taken for either protocol, or on Windows
/// fall in a Hyper-V reserved range that spans hundreds of ports. Ports are drawn at random,
/// so such a range costs one attempt rather than its length.
fn tcp_udp_listeners() -> (TcpListener, UdpSocket, SocketAddr) {
    use std::io::ErrorKind;

    let taken = |error: &std::io::Error| {
        matches!(
            error.kind(),
            ErrorKind::AddrInUse | ErrorKind::PermissionDenied
        )
    };
    for _ in 0..64 {
        let port = 49152 + u16::from_ne_bytes(onetdns_core::random_array()) % 16384;
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let tcp = match TcpListener::bind(addr) {
            Ok(tcp) => tcp,
            Err(error) if taken(&error) => continue,
            Err(error) => panic!("TCP 바인딩 실패: {error}"),
        };
        match onetdns_core::udp::bind(addr) {
            Ok(udp) => return (tcp, udp, addr),
            Err(error) if taken(&error) => continue,
            Err(error) => panic!("TCP 와 같은 포트의 UDP 바인딩 실패: {error}"),
        }
    }
    panic!("TCP 와 UDP 가 함께 비어 있는 포트를 찾지 못했다");
}

/// Fake upstream answering over UDP and TCP on one port. `udp_reply` builds the UDP answer; TCP
/// always gives a full answer with 9.9.9.9.
pub(crate) fn spawn_udp_tcp_upstream(udp_reply: fn(&Message) -> Vec<u8>) -> SocketAddr {
    let (tcp, udp, addr) = tcp_udp_listeners();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = udp.recv_from(&mut buf) {
            if let Ok(req) = Message::parse(&buf[..n]) {
                let _ = udp.send_to(&udp_reply(&req), from);
            }
        }
    });
    std::thread::spawn(move || {
        for stream in tcp.incoming() {
            let mut s = match stream {
                Ok(s) => s,
                Err(_) => continue,
            };
            let mut lenb = [0u8; 2];
            if s.read_exact(&mut lenb).is_err() {
                continue;
            }
            let len = u16::from_be_bytes(lenb) as usize;
            let mut mbuf = vec![0u8; len];
            if s.read_exact(&mut mbuf).is_err() {
                continue;
            }
            let req = Message::parse(&mbuf).unwrap();
            let out = answer_for(&req, Ipv4Addr::new(9, 9, 9, 9))
                .try_encode()
                .unwrap();
            let _ = s.write_all(&(out.len() as u16).to_be_bytes());
            let _ = s.write_all(&out);
        }
    });
    addr
}
