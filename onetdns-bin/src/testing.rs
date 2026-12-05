//! Sockets, servers, and DNS clients that the tests of several modules share.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onetdns_core::MutexExt;

/// How many failed queries a load describes; the rest are only counted.
const DESCRIBED_FAILURES: usize = 8;

/// A TCP/UDP socket pair on one port. A port free for TCP may still fail for UDP: in use by
/// someone else, or on Windows a permission error inside a Hyper-V reserved range; either way
/// the next number is tried. Mismatched TCP sockets are held until success, or the OS would
/// hand out the same number again. Ephemeral ports come in order and reserved ranges are
/// contiguous, so the attempts must outnumber the longest range.
pub(crate) fn tcp_udp_test_listeners() -> (
    std::net::TcpListener,
    std::net::UdpSocket,
    std::net::SocketAddr,
) {
    use std::io::ErrorKind;

    // Enough attempts to walk past a contiguous reserved range.
    const ATTEMPTS: usize = 512;

    let mut taken = Vec::new();
    for _ in 0..ATTEMPTS {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        match std::net::UdpSocket::bind(address) {
            Ok(udp) => return (listener, udp, address),
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::AddrInUse | ErrorKind::PermissionDenied
                ) =>
            {
                taken.push(listener)
            }
            Err(error) => panic!("TCP와 함께 쓸 UDP 소켓을 열지 못했습니다: {error}"),
        }
    }
    panic!("TCP와 UDP가 함께 빈 테스트용 포트를 찾지 못했습니다");
}

pub(crate) fn secondary_xfr_admission_test_server(
    origin: String,
    stall_after_query: bool,
    observed: std::sync::mpsc::Sender<(String, std::time::Instant)>,
    soa_gate: Option<std::sync::mpsc::Receiver<()>>,
) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    use onetdns_proto::Message;

    let (listener, udp, address) = tcp_udp_test_listeners();
    let zone = onetdns_authority::parse_zone(
        &format!(
            "$ORIGIN {origin}.\n@ IN SOA ns admin 2 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.2\n"
        ),
        &origin,
    )
    .unwrap();
    let server = std::thread::spawn(move || {
        let mut wire = [0u8; 4096];
        let (length, peer) = udp.recv_from(&mut wire).unwrap();
        let soa_request = Message::parse(&wire[..length]).unwrap();
        let mut soa_response = Message::default();
        soa_response.header.id = soa_request.header.id;
        soa_response.header.response = true;
        soa_response.header.authoritative = true;
        soa_response.questions = soa_request.questions;
        soa_response
            .answers
            .push(zone.axfr_records_iter().next().unwrap());
        if let Some(gate) = soa_gate {
            gate.recv_timeout(Duration::from_secs(3)).unwrap();
        }
        udp.send_to(&soa_response.try_encode().unwrap(), peer)
            .unwrap();

        let (mut stream, _) = listener.accept().unwrap();
        let mut length = [0u8; 2];
        stream.read_exact(&mut length).unwrap();
        let mut query_wire = vec![0; u16::from_be_bytes(length) as usize];
        stream.read_exact(&mut query_wire).unwrap();
        observed
            .send((origin.clone(), std::time::Instant::now()))
            .unwrap();
        if stall_after_query {
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut byte = [0u8; 1];
            let _ = stream.read(&mut byte);
            return;
        }

        let query = Message::parse(&query_wire).unwrap();
        let mut response = Message::default();
        response.header.id = query.header.id;
        response.header.response = true;
        response.header.authoritative = true;
        response.questions = query.questions;
        response.answers = zone.axfr_records();
        let response_wire = response.try_encode().unwrap();
        stream
            .write_all(&(response_wire.len() as u16).to_be_bytes())
            .unwrap();
        stream.write_all(&response_wire).unwrap();
    });
    (address, server)
}

/// Answers every A query with `answer`, so a reply shows which handler produced it.
pub(crate) fn upstream_answering(answer: Ipv4Addr) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            let Ok(request) = onetdns_proto::Message::parse(&buf[..n]) else {
                continue;
            };
            let mut reply = onetdns_proto::Message::default();
            reply.header.id = request.header.id;
            reply.header.response = true;
            reply.header.recursion_available = true;
            reply.questions = request.questions.clone();
            if let Some(question) = request.questions.first() {
                reply.answers.push(onetdns_proto::Record::new(
                    question.name.clone(),
                    60,
                    onetdns_proto::RData::A(answer),
                ));
            }
            let _ = socket.send_to(&reply.try_encode().unwrap(), from);
        }
    });
    addr
}

pub(crate) fn query(id: u16, name: &str) -> Vec<u8> {
    onetdns_proto::Message::query(
        id,
        onetdns_proto::Name::from_str(name).unwrap(),
        onetdns_proto::RecordType::A,
    )
    .try_encode()
    .unwrap()
}

/// The address in the answer to query `id`, or why there is none.
fn answered_address(wire: &[u8], id: u16) -> Result<Ipv4Addr, String> {
    let reply = onetdns_proto::Message::parse(wire)
        .map_err(|error| format!("답을 해석하지 못했습니다: {error:?}"))?;
    if reply.header.id != id {
        return Err(format!("다른 질의({})의 답이 왔습니다", reply.header.id));
    }
    reply
        .answers
        .iter()
        .find_map(|record| match record.rdata {
            onetdns_proto::RData::A(addr) => Some(addr),
            _ => None,
        })
        .ok_or_else(|| format!("주소가 없는 답입니다 (rcode {})", reply.header.rcode))
}

/// Names the step at which an I/O error stopped a query.
fn failed_at(step: &'static str) -> impl Fn(std::io::Error) -> String {
    move |error| format!("{step}: {error:?}")
}

pub(crate) fn ask_udp(server: SocketAddr, id: u16, name: &str) -> Result<Ipv4Addr, String> {
    let client = UdpSocket::bind("127.0.0.1:0").map_err(failed_at("바인드"))?;
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(failed_at("제한 시간 설정"))?;
    client
        .send_to(&query(id, name), server)
        .map_err(failed_at("보내기"))?;
    let mut buf = [0u8; 4096];
    let (n, _) = client.recv_from(&mut buf).map_err(failed_at("받기"))?;
    answered_address(&buf[..n], id)
}

pub(crate) fn ask_tcp(server: SocketAddr, id: u16, name: &str) -> Result<Ipv4Addr, String> {
    let mut stream =
        TcpStream::connect_timeout(&server, Duration::from_secs(5)).map_err(failed_at("연결"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(failed_at("제한 시간 설정"))?;
    let wire = query(id, name);
    let mut framed = (wire.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&wire);
    stream.write_all(&framed).map_err(failed_at("보내기"))?;
    let mut len = [0u8; 2];
    stream
        .read_exact(&mut len)
        .map_err(failed_at("길이 받기"))?;
    let mut reply = vec![0u8; u16::from_be_bytes(len) as usize];
    stream
        .read_exact(&mut reply)
        .map_err(failed_at("답 받기"))?;
    answered_address(&reply, id)
}

/// The resolver public key and client magic in the certificate served at `addr`.
pub(crate) fn dnscrypt_resolver_key(addr: SocketAddr, provider_name: &str) -> Vec<u8> {
    let mut question = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in provider_name.split('.') {
        question.push(label.len() as u8);
        question.extend_from_slice(label.as_bytes());
    }
    question.extend_from_slice(&[0, 0, 16, 0, 1]);
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client.send_to(&question, addr).unwrap();
    let mut reply = [0u8; 4096];
    let (n, _) = client.recv_from(&mut reply).expect("no certificate");
    // The answer repeats the question, then a name pointer, type, class, TTL, length and the
    // string length come before the certificate; its signed part starts 72 bytes in.
    let signed = question.len() + 13 + 72;
    assert!(n >= signed + 40, "the certificate is cut short");
    reply[signed..signed + 40].to_vec()
}

/// Polls `done` until it holds, failing with `failure` after 30 seconds.
pub(crate) fn wait_until(failure: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(Instant::now() < deadline, "{failure}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Four clients asking a server over UDP and TCP in turn until finished. An answer is counted by
/// the address it carries; a query that gets another address or none is described, so a failed
/// test says when and how it failed. Dropping it stops the clients.
pub(crate) struct QueryLoad {
    stop: Arc<AtomicBool>,
    clients: Vec<std::thread::JoinHandle<()>>,
    tally: Arc<Tally>,
}

struct Tally {
    started: Instant,
    answers: [Ipv4Addr; 2],
    answered: [AtomicUsize; 2],
    unanswered: Mutex<Unanswered>,
}

/// The queries of a load that got neither expected address.
#[derive(Default)]
pub(crate) struct Unanswered {
    udp: usize,
    tcp: usize,
    /// The first few, each with when it was asked and how it failed.
    described: Vec<String>,
}

impl Unanswered {
    pub(crate) fn is_empty(&self) -> bool {
        self.udp == 0 && self.tcp == 0
    }
}

impl std::fmt::Display for Unanswered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "UDP {}, TCP {}", self.udp, self.tcp)?;
        for failure in &self.described {
            write!(f, "\n  {failure}")?;
        }
        Ok(())
    }
}

impl Tally {
    fn record(&self, tcp: bool, name: &str, asked: Instant, result: Result<Ipv4Addr, String>) {
        let failure = match result {
            Ok(answer) => match self.answers.iter().position(|known| *known == answer) {
                Some(index) => {
                    self.answered[index].fetch_add(1, Ordering::Relaxed);
                    return;
                }
                None => format!("예상하지 않은 주소 {answer}"),
            },
            Err(failure) => failure,
        };
        let took = asked.elapsed();
        let since = asked - self.started;
        let mut unanswered = self.unanswered.lock_recover();
        let transport = if tcp {
            unanswered.tcp += 1;
            "TCP"
        } else {
            unanswered.udp += 1;
            "UDP"
        };
        if unanswered.described.len() < DESCRIBED_FAILURES {
            unanswered.described.push(format!(
                "{transport} {name}: 부하 시작 후 {since:?}에 물어 {took:?} 만에 실패했습니다 \
                 ({failure})"
            ));
        }
    }
}

impl QueryLoad {
    /// Returns once `answers[0]` has answered; `answers[1]` is whoever takes over. `pace` is the
    /// pause after each query.
    pub(crate) fn start(server: SocketAddr, answers: [Ipv4Addr; 2], pace: Duration) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let tally = Arc::new(Tally {
            started: Instant::now(),
            answers,
            answered: Default::default(),
            unanswered: Mutex::default(),
        });
        let clients = (0..4u16)
            .map(|client| {
                let (stop, tally) = (stop.clone(), tally.clone());
                std::thread::spawn(move || {
                    let mut sent = 0u16;
                    while !stop.load(Ordering::Acquire) {
                        sent = sent.wrapping_add(1);
                        let id = client * 10_000 + sent % 10_000;
                        let name = format!("q{id}.handover.test");
                        let tcp = sent % 2 == 1;
                        let asked = Instant::now();
                        let result = if tcp {
                            ask_tcp(server, id, &name)
                        } else {
                            ask_udp(server, id, &name)
                        };
                        tally.record(tcp, &name, asked, result);
                        std::thread::sleep(pace);
                    }
                })
            })
            .collect();
        let load = Self {
            stop,
            clients,
            tally,
        };
        load.wait_for_more(answers[0], "서버가 답하지 않았습니다");
        load
    }

    pub(crate) fn answered(&self, answer: Ipv4Addr) -> usize {
        let tally = &self.tally;
        let index = tally.answers.iter().position(|known| *known == answer);
        tally.answered[index.expect("이 부하가 세지 않는 주소입니다")].load(Ordering::Relaxed)
    }

    /// Waits until `answer` answers another query.
    pub(crate) fn wait_for_more(&self, answer: Ipv4Addr, failure: &str) {
        let before = self.answered(answer);
        wait_until(failure, || self.answered(answer) > before);
    }

    /// The clock that the descriptions of failed queries count from.
    pub(crate) fn elapsed(&self) -> Duration {
        self.tally.started.elapsed()
    }

    /// Stops the clients; the answer counts stay readable.
    pub(crate) fn finish(&mut self) -> Unanswered {
        assert_eq!(self.stop_clients(), 0, "질의하던 스레드가 패닉했습니다");
        std::mem::take(&mut *self.tally.unanswered.lock_recover())
    }

    /// Returns how many clients panicked.
    fn stop_clients(&mut self) -> usize {
        self.stop.store(true, Ordering::Release);
        self.clients
            .drain(..)
            .map(std::thread::JoinHandle::join)
            .filter(Result::is_err)
            .count()
    }
}

impl Drop for QueryLoad {
    fn drop(&mut self) {
        self.stop_clients();
    }
}
