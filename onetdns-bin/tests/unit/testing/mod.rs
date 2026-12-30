//! Sockets, servers, and DNS clients that the tests of several modules share.

pub(crate) mod allocations;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onetdns_core::MutexExt;
use onetdns_runtime::TcpDrop;

/// How many failed queries a load describes; the rest are only counted.
const DESCRIBED_FAILURES: usize = 8;

/// Below every default ephemeral range (32768 on Linux, 49152 on Windows and macOS): a caller that
/// keeps only the address leaves the port free until its server binds it, and in that gap a socket
/// bound to port 0 or a connection another test opens may take any ephemeral port. Above the ports
/// development machines commonly serve on, such as this server's own 53 and 8553.
const TEST_PORTS: std::ops::Range<u16> = 16384..32768;

/// A TCP/UDP socket pair on one port. A port may be taken for either protocol, or on Windows
/// fall in a Hyper-V reserved range that spans hundreds of ports. Ports are drawn at random,
/// so such a range costs one attempt rather than its length.
pub(crate) fn tcp_udp_test_listeners() -> (
    std::net::TcpListener,
    std::net::UdpSocket,
    std::net::SocketAddr,
) {
    use std::io::ErrorKind;

    let taken = |error: &std::io::Error| {
        matches!(
            error.kind(),
            ErrorKind::AddrInUse | ErrorKind::PermissionDenied
        )
    };
    for _ in 0..64 {
        let port = TEST_PORTS.start
            + u16::from_ne_bytes(onetdns_core::random_array()) % TEST_PORTS.len() as u16;
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let listener = match std::net::TcpListener::bind(address) {
            Ok(listener) => listener,
            Err(error) if taken(&error) => continue,
            Err(error) => panic!("테스트용 TCP 소켓을 열지 못했습니다: {error}"),
        };
        match onetdns_core::udp::bind(address) {
            Ok(udp) => return (listener, udp, address),
            Err(error) if taken(&error) => continue,
            Err(error) => panic!("TCP와 함께 쓸 UDP 소켓을 열지 못했습니다: {error}"),
        }
    }
    panic!("TCP와 UDP가 함께 빈 테스트용 포트를 찾지 못했습니다");
}

/// Answers every A query with `answer`, so a reply shows which handler produced it.
pub(crate) fn upstream_answering(answer: Ipv4Addr) -> SocketAddr {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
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

/// Forwards every query to an upstream that answers with `answer`.
pub(crate) fn handler_answering(answer: Ipv4Addr) -> crate::native::NativeServer {
    let engine = onetdns_filter::build_from_str("", "", onetdns_core::BlockResponse::NxDomain);
    crate::native::NativeServer::new(
        Arc::new(onetdns_filter::SharedFilter::from_pointee(engine)),
        Arc::new(onetdns_security::IpAcl::allow_all()),
        vec![],
        Arc::new(crate::native::NativeBackend::forward(
            onetdns_forward::Forwarder::new(
                vec![upstream_answering(answer)],
                Duration::from_secs(2),
            ),
        )),
        60,
    )
}

/// A TLS client certificate and the client ID of the connections that present it.
pub(crate) struct CertifiedClient {
    pub(crate) cert: onetdns_tls::ClientCert,
    pub(crate) id: String,
}

impl CertifiedClient {
    /// Also returns the certificate, for a client CA bundle.
    fn new() -> (Self, Vec<u8>) {
        let (cert, key) =
            onetdns_transport::tls::self_signed_client_material("client.test").unwrap();
        let mut id = String::from("mtls:");
        onetdns_core::push_hex(
            &mut id,
            &onetdns_tls::X509::parse(&cert).unwrap().spki_sha256,
        );
        let client = Self {
            cert: onetdns_tls::ClientCert::from_pkcs8(vec![cert.clone()], &key).unwrap(),
            id,
        };
        (client, cert)
    }
}

/// Two clients with certificates of their own, and what a server needs to tell them apart.
pub(crate) struct CertifiedClients {
    /// The client the view answers.
    pub(crate) known: CertifiedClient,
    pub(crate) other: CertifiedClient,
    /// A client CA bundle that trusts both.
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

    /// A server whose view answers the known client alone; the other gets the upstream's address.
    /// Its one client entry, named by [`PathTokens::LISTED`], blocks the view's name, so a token
    /// that named a client in place of its certificate would show.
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

    /// Asks through `ask`, as each client, for the name the view answers.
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

/// DoH path tokens: one a client entry lists, whose entry blocks one name, and one none lists.
pub(crate) struct PathTokens;

impl PathTokens {
    pub(crate) const LISTED: &str = "000102030405060708090a0b0c0d0e0f";
    pub(crate) const UNLISTED: &str = "f0e0d0c0b0a090807060504030201000";
    /// The name the listed token's entry blocks.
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

    /// A server that answers the blocked name unless the listed token asks.
    pub(crate) fn server() -> Arc<crate::native::NativeServer> {
        let server = handler_answering(CertifiedClients::UPSTREAM_ADDRESS);
        server.filter.store(Self::filter());
        Arc::new(server)
    }

    /// Posts a query for the blocked name to each path through `post`, which returns the status and
    /// the answer.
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
    ask_udp_from(Ipv4Addr::LOCALHOST, server, id, name)
}

/// Asks from `source`, so one host can be several clients: all of 127.0.0.0/8 is loopback.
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

/// The resolver public key and client magic in the certificate served at `addr`.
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
    // The answer repeats the question, then a name pointer, type, class, TTL, length and the
    // string length come before the certificate; its signed part starts 72 bytes in.
    let signed = question.len() + 13 + 72;
    assert!(n >= signed + 40, "the certificate is cut short");
    reply[signed..signed + 40].to_vec()
}

/// Longest a test waits for what should already have happened; past it the test fails rather
/// than hangs.
pub(crate) const WAIT: Duration = Duration::from_secs(30);

/// Polls `done` until it holds, failing with `failure` after `WAIT`.
pub(crate) fn wait_until(failure: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !done() {
        assert!(Instant::now() < deadline, "{failure}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Set in the child process `run_alone` starts.
#[cfg(unix)]
const CHILD: &str = "ONETDNS_TEST_CHILD";

/// Runs the test `name` alone in a child process of this test binary and fails unless it passed.
/// For a test that takes what the whole process shares, such as every descriptor, which would
/// starve the tests running beside it. That test returns at once unless `in_child`.
#[cfg(unix)]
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

#[cfg(unix)]
pub(crate) fn in_child() -> bool {
    std::env::var_os(CHILD).is_some()
}

/// Lowers the soft descriptor limit to 64 at most, so that a test can take every descriptor, or
/// every upstream socket place (a quarter of the limit, which the process reads once), with a few
/// dozen sockets or files. Only for a test `run_alone` started.
#[cfg(unix)]
pub(crate) fn lower_descriptor_limit() {
    assert!(
        in_child(),
        "자식 프로세스 밖에서 서술자 한도를 낮추려 했습니다"
    );
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit and setrlimit only read and write the struct passed.
    unsafe {
        assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
        limit.rlim_cur = limit.rlim_cur.min(64);
        assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
    }
}

/// Four clients asking a server over UDP and TCP in turn until finished, each asking again as soon
/// as it has an answer, so queries are in flight whenever the server changes hands. An answer is
/// counted by the address it carries; a query that gets another address or none is described, so a
/// failed test says when and how it failed. Dropping it stops the clients.
pub(crate) struct QueryLoad {
    stop: Arc<AtomicBool>,
    clients: Vec<std::thread::JoinHandle<()>>,
    tally: Arc<Tally>,
}

struct Tally {
    started: Instant,
    /// `TcpDrop::ConnectionLimit` when the load started.
    refused_before: u64,
    answers: [Ipv4Addr; 2],
    answered: [AtomicUsize; 2],
    unanswered: Mutex<Unanswered>,
}

/// The queries of a load that got neither expected address.
#[derive(Default)]
pub(crate) struct Unanswered {
    udp: usize,
    tcp: usize,
    /// Connections any server of this process refused at its limit while the load ran: the clients
    /// reconnect before a busy server has read their last close.
    refused: u64,
    /// The first few, each with when it was asked and how it failed.
    described: Vec<String>,
}

impl Unanswered {
    /// Every failed query was a TCP connection the server refused at its limit.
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
    /// Returns once `answers[0]` has answered; `answers[1]` is whoever takes over.
    pub(crate) fn start(server: SocketAddr, answers: [Ipv4Addr; 2]) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let tally = Arc::new(Tally {
            started: Instant::now(),
            refused_before: TcpDrop::ConnectionLimit.count(),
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
        let mut unanswered = std::mem::take(&mut *self.tally.unanswered.lock_recover());
        // Read after the clients stopped: a client sees its refusal only after it was counted.
        unanswered.refused = TcpDrop::ConnectionLimit.count() - self.tally.refused_before;
        unanswered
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
