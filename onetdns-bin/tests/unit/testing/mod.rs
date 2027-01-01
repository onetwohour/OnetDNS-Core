use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onetdns_core::memory::{Budget, Share};
use onetdns_core::test_alloc::Counting;
use onetdns_core::test_sockets::udp_server;
use onetdns_core::{MutexExt, Uptime};
use onetdns_proto::{Message, RData, Record};
use onetdns_runtime::observe;

/// The allocator the release build uses.
#[cfg(all(target_os = "linux", target_env = "musl"))]
type Inner = onetdns_core::talloc::ThreadCachedSystem;
#[cfg(not(all(target_os = "linux", target_env = "musl")))]
type Inner = std::alloc::System;

#[global_allocator]
static ALLOCATOR: Counting<Inner> = Counting(Inner {});

pub(crate) fn room(bytes: usize) -> Share {
    let room = Share::new(Arc::new(Budget::firm(bytes)));
    assert!(room.resize(0, bytes));
    room
}

pub(crate) fn written(write: impl FnOnce(&mut dyn std::fmt::Write) -> std::fmt::Result) -> String {
    let mut text = String::new();
    write(&mut text).unwrap();
    text
}

pub(crate) fn error_count(transport: &str, stage: &str) -> u64 {
    let counts = observe::snapshot();
    let found = counts
        .iter()
        .find(|count| (count.0, count.1) == (transport, stage));
    found.map_or(0, |count| count.2)
}

const DESCRIBED_FAILURES: usize = 8;

pub(crate) fn answer_for(request: &Message, rdata: RData) -> Message {
    let mut reply = Message::default();
    reply.header.id = request.header.id;
    reply.header.response = true;
    reply.header.recursion_available = true;
    reply.questions = request.questions.clone();
    let name = request.questions[0].name.clone();
    reply.answers.push(Record::new(name, 60, rdata));
    reply
}

pub(crate) fn upstream_answering(answer: Ipv4Addr) -> SocketAddr {
    udp_server(([127, 0, 0, 1], 0), move |request| {
        answer_for(request, RData::A(answer))
    })
}

/// An upstream that answers each query only once told to.
pub(crate) fn held_upstream(answer: Ipv4Addr) -> (SocketAddr, Receiver<()>, Sender<()>) {
    let (asked, waiting) = channel();
    let (release, released) = channel::<()>();
    let upstream = udp_server(([127, 0, 0, 1], 0), move |request| {
        asked.send(()).ok()?;
        released.recv_timeout(WAIT).ok()?;
        Some(answer_for(request, RData::A(answer)))
    });
    (upstream, waiting, release)
}

pub(crate) fn handler_answering(answer: Ipv4Addr) -> crate::native::NativeServer {
    handler_over(upstream_answering(answer))
}

pub(crate) fn handler_over(upstream: SocketAddr) -> crate::native::NativeServer {
    let engine = onetdns_filter::build_from_str("", "", onetdns_core::BlockResponse::NxDomain);
    crate::native::NativeServer::over(
        Arc::new(onetdns_core::SnapshotCell::from_pointee(engine)),
        crate::native::Base::from(onetdns_forward::Forwarder::new(
            vec![upstream],
            Duration::from_secs(2),
        )),
        60,
    )
}

pub(crate) struct CertifiedClient {
    pub(crate) identity: Arc<onetdns_tls::Identity>,
    pub(crate) id: String,
}

impl CertifiedClient {
    fn new() -> (Self, Vec<u8>) {
        let made = onetdns_tls::SelfSigned::client("client.test");
        let cert = made.certificate().to_vec();
        let mut id = String::from("mtls:");
        onetdns_core::push_hex(
            &mut id,
            &onetdns_tls::X509::parse(&cert).unwrap().spki_sha256,
        );
        let client = Self {
            identity: Arc::new(made.into_identity()),
            id,
        };
        (client, cert)
    }
}

pub(crate) struct CertifiedClients {
    pub(crate) known: CertifiedClient,
    pub(crate) other: CertifiedClient,
    pub(crate) ca: onetdns_tls::TrustStore,
}

impl CertifiedClients {
    const VIEW_NAME: &str = "printer.test";
    const VIEW_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 5);
    const UPSTREAM_ADDRESS: Ipv4Addr = Ipv4Addr::new(7, 7, 7, 7);

    pub(crate) fn new() -> Self {
        let (known, known_cert) = CertifiedClient::new();
        let (other, other_cert) = CertifiedClient::new();
        let ca = onetdns_tls::TrustStore::from_ders([known_cert.as_slice(), other_cert.as_slice()]);
        Self { known, other, ca }
    }

    pub(crate) fn server(&self) -> Arc<crate::native::NativeServer> {
        let view = crate::native::NativeView {
            ids: [self.known.id.as_str()].into_iter().collect(),
            local_a: vec![(
                onetdns_proto::Name::from_str(Self::VIEW_NAME)
                    .unwrap()
                    .canonical_key(),
                Self::VIEW_ADDRESS,
            )],
            ..Default::default()
        };
        let server = handler_answering(Self::UPSTREAM_ADDRESS)
            .with_views(crate::native::Views::new(vec![view]));
        server.filter.store(PathTokens::filter());
        Arc::new(server)
    }

    pub(crate) fn assert_told_apart(
        &self,
        ask: impl Fn(&str, &CertifiedClient) -> onetdns_proto::Message,
    ) {
        let address = |client: &CertifiedClient| {
            ask(Self::VIEW_NAME, client)
                .answers
                .iter()
                .find_map(|record| match record.rdata {
                    onetdns_proto::RData::A(address) => Some(address),
                    _ => None,
                })
        };
        assert_eq!(
            address(&self.known),
            Some(Self::VIEW_ADDRESS),
            "인증서를 낸 클라이언트는 그 ID 의 뷰로 답을 받아야 합니다"
        );
        assert_eq!(
            address(&self.other),
            Some(Self::UPSTREAM_ADDRESS),
            "뷰는 다른 인증서를 낸 클라이언트에게 답하지 않아야 합니다"
        );
    }
}

pub(crate) struct PathTokens;

impl PathTokens {
    pub(crate) const LISTED: &str = "000102030405060708090a0b0c0d0e0f";
    pub(crate) const UNLISTED: &str = "f0e0d0c0b0a090807060504030201000";
    pub(crate) const BLOCKED: &str = CertifiedClients::VIEW_NAME;

    fn filter() -> Arc<onetdns_filter::BlockEngine> {
        let identity = onetdns_core::token::TokenIdentity::of(Self::LISTED).unwrap();
        let entry = onetdns_filter::ClientPolicy::with_options(
            vec![],
            vec![identity.as_str().to_string()],
            vec![],
            &[Self::BLOCKED.to_string()],
            &[],
            false,
            None,
        );
        Arc::new(
            onetdns_filter::build_from_str("", "", onetdns_core::BlockResponse::NxDomain)
                .with_clients(vec![entry]),
        )
    }

    pub(crate) fn server() -> Arc<crate::native::NativeServer> {
        let server = handler_answering(CertifiedClients::UPSTREAM_ADDRESS);
        server.filter.store(Self::filter());
        Arc::new(server)
    }

    pub(crate) fn assert_checked(post: impl Fn(&str) -> (String, Option<onetdns_proto::Message>)) {
        let rcode = |path: &str| {
            let (status, answer) = post(path);
            assert_eq!(status, "200", "{path}");
            answer
                .expect("200 응답에는 DNS 답이 있어야 합니다")
                .header
                .rcode
        };
        let nxdomain = onetdns_proto::ResponseCode::NXDomain.0;
        assert_eq!(
            rcode("/dns-query"),
            onetdns_proto::ResponseCode::NoError.0,
            "토큰이 없는 질의는 기본 정책으로 답해야 합니다"
        );
        assert_eq!(
            rcode(&format!("/dns-query/{}", Self::LISTED)),
            nxdomain,
            "클라이언트 항목이 나열한 토큰은 그 항목의 정책을 받아야 합니다"
        );
        assert_eq!(
            rcode(&format!("/dns-query/{}", Self::LISTED.to_ascii_uppercase())),
            nxdomain,
            "대문자로 적은 토큰도 같은 토큰입니다"
        );
        for (token, why) in [
            (
                Self::UNLISTED,
                "어느 항목도 나열하지 않은 토큰은 거절해야 합니다",
            ),
            ("kids-tablet", "토큰이 아닌 경로 구간은 거절해야 합니다"),
        ] {
            assert_eq!(post(&format!("/dns-query/{token}")).0, "403", "{why}");
        }
    }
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

fn failed_at(step: &'static str) -> impl Fn(std::io::Error) -> String {
    move |error| format!("{step}: {error:?}")
}

pub(crate) fn ask_udp(server: SocketAddr, id: u16, name: &str) -> Result<Ipv4Addr, String> {
    ask_udp_from(Ipv4Addr::LOCALHOST, server, id, name)
}

/// All of 127.0.0.0/8 is loopback, so one host can be several clients.
pub(crate) fn ask_udp_from(
    source: Ipv4Addr,
    server: SocketAddr,
    id: u16,
    name: &str,
) -> Result<Ipv4Addr, String> {
    let client = onetdns_core::udp::bind((source, 0)).map_err(failed_at("바인드"))?;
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

/// Closes with a reset, so a load of these leaves no client port in TIME_WAIT.
pub(crate) fn ask_tcp(server: SocketAddr, id: u16, name: &str) -> Result<Ipv4Addr, String> {
    let mut stream =
        TcpStream::connect_timeout(&server, Duration::from_secs(5)).map_err(failed_at("연결"))?;
    onetdns_core::tcp::reset_on_close(&stream).map_err(failed_at("RST 종료 설정"))?;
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

pub(crate) fn dnscrypt_resolver_key(addr: SocketAddr, provider_name: &str) -> Vec<u8> {
    let mut question = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in provider_name.split('.') {
        question.push(label.len() as u8);
        question.extend_from_slice(label.as_bytes());
    }
    question.extend_from_slice(&[0, 0, 16, 0, 1]);
    let client = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client.send_to(&question, addr).unwrap();
    let mut reply = [0u8; 4096];
    let (n, _) = client.recv_from(&mut reply).expect("no certificate");
    // The certificate follows a pointer, type, class, TTL, length and string length.
    let signed = question.len() + 13 + 72;
    assert!(n >= signed + 40, "the certificate is cut short");
    reply[signed..signed + 40].to_vec()
}

pub(crate) fn ago(age: Duration) -> Uptime {
    let then = Uptime::now().checked_sub(age);
    then.unwrap_or_else(|| panic!("컴퓨터가 켜진 지 {age:?}가 되지 않았습니다"))
}

pub(crate) const WAIT: Duration = Duration::from_secs(30);

pub(crate) fn wait_until(failure: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !done() {
        assert!(Instant::now() < deadline, "{failure}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

const CHILD: &str = "ONETDNS_TEST_CHILD";

/// For a test that takes what the whole process shares, such as every descriptor.
pub(crate) fn run_alone(name: &str) {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("test result: ok. 1 passed"),
        "자식 프로세스의 시험이 통과하지 않았습니다:\n{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

pub(crate) fn in_child() -> bool {
    std::env::var_os(CHILD).is_some()
}

pub(crate) fn settings_that_take_all_the_memory() -> Share {
    assert!(
        in_child(),
        "자식 프로세스 밖에서 메모리 예산을 다 쓰려 했습니다"
    );
    let budget = onetdns_core::memory::settings();
    let taken = Share::new(budget.clone());
    assert!(taken.resize(0, budget.unused()));
    taken
}

/// Only for a test `run_alone` started, as the limit is the whole process's.
#[cfg(unix)]
pub(crate) fn lower_descriptor_limit() {
    assert!(
        in_child(),
        "자식 프로세스 밖에서 서술자 한도를 낮추려 했습니다"
    );
    onetdns_core::test_sockets::lower_descriptor_limit();
}

pub(crate) struct QueryLoad {
    stop: Arc<AtomicBool>,
    clients: Vec<std::thread::JoinHandle<()>>,
    tally: Arc<Tally>,
}

struct Tally {
    started: Instant,
    refused_before: u64,
    answers: [Ipv4Addr; 2],
    answered: [AtomicUsize; 2],
    unanswered: Mutex<Unanswered>,
}

#[derive(Default)]
pub(crate) struct Unanswered {
    udp: usize,
    tcp: usize,
    /// The clients reconnect before a busy server has read their last close.
    refused: u64,
    described: Vec<String>,
}

impl Unanswered {
    pub(crate) fn only_refused(&self) -> bool {
        self.udp == 0 && self.tcp as u64 <= self.refused
    }
}

impl std::fmt::Display for Unanswered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "UDP {}, TCP {} (연결 제한으로 거절한 연결 {})",
            self.udp, self.tcp, self.refused
        )?;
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
    pub(crate) fn start(server: SocketAddr, answers: [Ipv4Addr; 2]) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let tally = Arc::new(Tally {
            started: Instant::now(),
            refused_before: error_count("do53-tcp", "connection_limit"),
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

    pub(crate) fn wait_for_more(&self, answer: Ipv4Addr, failure: &str) {
        let before = self.answered(answer);
        wait_until(failure, || self.answered(answer) > before);
    }

    pub(crate) fn elapsed(&self) -> Duration {
        self.tally.started.elapsed()
    }

    pub(crate) fn finish(&mut self) -> Unanswered {
        assert_eq!(self.stop_clients(), 0, "질의하던 스레드가 패닉했습니다");
        let mut unanswered = std::mem::take(&mut *self.tally.unanswered.lock_recover());
        // Read after the clients stopped: a client sees its refusal only after it was counted.
        let refused = error_count("do53-tcp", "connection_limit");
        unanswered.refused = refused - self.tally.refused_before;
        unanswered
    }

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
