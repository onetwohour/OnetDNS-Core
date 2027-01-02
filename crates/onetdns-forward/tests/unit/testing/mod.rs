use std::alloc::System;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::test_alloc::Counting;
use onetdns_core::test_sockets::udp_server;
use onetdns_proto::{Message, Name, RData, Record, RecordType, Writer, QUERY_PADDING_BLOCK};

use crate::UPSTREAM_UDP_PAYLOAD;

pub(crate) mod proxy;
pub(crate) mod quic;
pub(crate) mod reactor;
pub(crate) mod relay;
pub(crate) mod sealing;
pub(crate) mod tls;

#[global_allocator]
static ALLOCATOR: Counting<System> = Counting(System);

pub(crate) fn tls_first_read_recorder(
    alpn: &[u8],
) -> (
    SocketAddr,
    Arc<onetdns_tls::TrustStore>,
    std::sync::mpsc::Receiver<Result<Vec<u8>, onetdns_tls::TlsError>>,
) {
    let (cfg, trust) = tls::server_config(alpn);
    let cfg = Arc::new(cfg);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (reads, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let Ok(mut conn) = onetdns_tls::server_handshake(&mut stream, cfg.clone()) else {
                continue;
            };
            if reads.send(conn.read_app(&mut stream)).is_err() {
                return;
            }
        }
    });
    (addr, trust, received)
}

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
        if let Some((record, _)) = onetdns_tls::TlsRecord::parse(&mut wire).ok()? {
            let (message, _) = onetdns_tls::HandshakeMsg::parse(record.fragment).ok()??;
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
    Ignore,
}

pub(crate) fn spawn_tcp_answerer(after: AfterAnswer) -> (SocketAddr, Arc<AtomicUsize>) {
    tcp_upstream(move |asked, query| {
        let mut answer = answer_for(query, Ipv4Addr::LOCALHOST);
        answer.answers.clear();
        match after {
            AfterAnswer::Ignore if asked.earlier > 0 => TcpReply::Silence,
            AfterAnswer::Close => TcpReply::LastAnswer(answer),
            _ => TcpReply::Answer(answer),
        }
    })
}

pub(crate) enum TcpReply {
    Answer(Message),
    LastAnswer(Message),
    Silence,
}

pub(crate) struct Asked {
    pub(crate) connection: usize,
    pub(crate) earlier: usize,
}

pub(crate) fn tcp_upstream(
    reply: impl Fn(Asked, &Message) -> TcpReply + Send + Sync + 'static,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    (addr, serve_tcp(listener, reply))
}

fn serve_tcp(
    listener: TcpListener,
    reply: impl Fn(Asked, &Message) -> TcpReply + Send + Sync + 'static,
) -> Arc<AtomicUsize> {
    let accepted = Arc::new(AtomicUsize::new(0));
    let (counter, reply) = (accepted.clone(), Arc::new(reply));
    std::thread::spawn(move || {
        for mut stream in listener.incoming().map_while(Result::ok) {
            let connection = counter.fetch_add(1, Ordering::SeqCst);
            let reply = reply.clone();
            std::thread::spawn(move || {
                let mut earlier = 0;
                while let Some(query) = read_framed(&mut stream) {
                    let asked = Asked {
                        connection,
                        earlier,
                    };
                    earlier += 1;
                    let (answer, last) = match reply(asked, &query) {
                        TcpReply::Answer(answer) => (answer, false),
                        TcpReply::LastAnswer(answer) => (answer, true),
                        TcpReply::Silence => continue,
                    };
                    let wire = answer.try_encode().unwrap();
                    let len = u16::try_from(wire.len()).unwrap().to_be_bytes();
                    if stream.write_all(&[&len[..], &wire].concat()).is_err() || last {
                        return;
                    }
                }
            });
        }
    });
    accepted
}

pub(crate) fn read_framed(stream: &mut impl Read) -> Option<Message> {
    let mut len = [0; 2];
    stream.read_exact(&mut len).ok()?;
    let mut wire = vec![0; usize::from(u16::from_be_bytes(len))];
    stream.read_exact(&mut wire).ok()?;
    read_plain(&wire)
}

fn read(wire: &[u8]) -> Option<(Message, bool)> {
    let query = Message::parse(wire).ok()?;
    let padded = query.edns.as_ref().is_some_and(|edns| edns.pad_to > 0);
    Some((query, padded))
}

pub(crate) fn read_plain(wire: &[u8]) -> Option<Message> {
    let (query, padded) = read(wire)?;
    (!padded).then_some(query)
}

pub(crate) fn padded(query: &Message) -> Vec<u8> {
    let mut out = Writer::new();
    query.try_encode_into(&mut out).unwrap();
    out.pad_query(UPSTREAM_UDP_PAYLOAD);
    out.buf
}

pub(crate) fn read_padded(wire: &[u8]) -> Option<Message> {
    let (query, padded) = read(wire)?;
    let fills = wire.len() % usize::from(QUERY_PADDING_BLOCK) == 0;
    (padded && fills).then_some(query)
}

pub(crate) fn answer_for(req: &Message, ip: Ipv4Addr) -> Message {
    let mut m = Message::default();
    m.header.id = req.header.id;
    m.header.response = true;
    m.header.recursion_available = true;
    m.question = req.question.clone();
    if let Some(q) = req.question.as_ref() {
        m.answers
            .push(Record::new(q.name.clone(), 60, RData::A(ip)));
    }
    m
}

pub(crate) fn mock_udp(ip: Ipv4Addr) -> SocketAddr {
    udp_server(([127, 0, 0, 1], 0), move |req| answer_for(req, ip))
}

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

pub(crate) fn spawn_udp_tcp_upstream(udp_reply: fn(&Message) -> Vec<u8>) -> SocketAddr {
    let (tcp, udp, addr) = onetdns_core::test_sockets::tcp_udp_pair();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = udp.recv_from(&mut buf) {
            if let Ok(req) = Message::parse(&buf[..n]) {
                let _ = udp.send_to(&udp_reply(&req), from);
            }
        }
    });
    serve_tcp(tcp, |_, query| {
        let mut answer = answer_for(query, Ipv4Addr::new(9, 9, 9, 9));
        answer.header.truncated = true;
        TcpReply::Answer(answer)
    });
    addr
}
