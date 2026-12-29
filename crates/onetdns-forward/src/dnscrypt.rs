//! DNSCrypt upstream. The provider's certificate is fetched from the server itself, checked against
//! the key in the stamp and kept per upstream until it is due for refresh. Queries go over UDP and
//! are asked again over TCP when the answer comes back truncated. With a relay, every packet goes to
//! it with the server's address in front, certificate lookups included.

use std::borrow::Cow;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use onetdns_core::flight::{FlightTable, Joined};
use onetdns_core::{Snapshot, SnapshotCell};
use onetdns_dnscrypt::client::{best_certificate, Certificate, Session, QUERY_OVERHEAD};
use onetdns_dnscrypt::relay;
use onetdns_proto::{Edns, Message, Name, RData, RecordType};

use crate::deadline::deadline_after;
use crate::udp::udp_roundtrip;
use crate::{io_err, validate_response, ForwardError};

/// The protocol draft suggests refreshing hourly; servers publish the next certificate well before
/// the current one ends.
const CERT_REFRESH_SECS: u32 = 3_600;

/// When to fetch again a certificate that ends at `ts_end`: in an hour, or halfway to its end if
/// that is sooner. A failed refresh goes by the same rule, so retries come faster as the end nears.
fn next_refresh(now: u32, ts_end: u32) -> u32 {
    now.saturating_add(CERT_REFRESH_SECS.min(ts_end.saturating_sub(now) / 2))
}

/// Where the UDP query size starts. The server's answer may be no larger than the query, so this
/// leaves room for most answers; the draft allows starting here.
const UDP_QUERY_START: usize = 512;

/// The largest multiple of the packet step that does not fragment.
const UDP_QUERY_MAX: usize =
    onetdns_proto::UNFRAGMENTED_UDP_PAYLOAD as usize / UDP_QUERY_STEP * UDP_QUERY_STEP;

const UDP_QUERY_STEP: usize = 64;

/// The server to ask and how to trust it, as a DNSCrypt stamp gives them.
pub(crate) struct Server<'a> {
    pub(crate) addr: SocketAddr,
    pub(crate) provider_name: &'a str,
    pub(crate) public_key: &'a [u8; 32],
    pub(crate) relay: Option<SocketAddr>,
}

impl Server<'_> {
    /// Where to send `packet` for the server, and what to send.
    fn route<'p>(&self, packet: &'p [u8]) -> (SocketAddr, Cow<'p, [u8]>) {
        match self.relay {
            Some(relay) => (relay, Cow::Owned(relay::wrap(self.addr, packet))),
            None => (self.addr, Cow::Borrowed(packet)),
        }
    }
}

struct Active {
    session: Session,
    ts_end: u32,
    refresh_at: AtomicU32,
}

/// What a DNSCrypt upstream learns while it is asked: its certificate, and how large a UDP query
/// lets its answers through. The upstream's clones share it; upstreams compare by configuration.
#[derive(Clone, Default)]
pub struct DnscryptState(Arc<State>);

impl PartialEq for DnscryptState {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for DnscryptState {}

/// Prints no session keys.
impl std::fmt::Debug for DnscryptState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DnscryptState")
    }
}

struct State {
    /// Every query reads it, so each thread loads it without taking a lock the others take.
    active: OnceLock<SnapshotCell<Active>>,
    /// Set while one query refreshes a certificate the others keep using.
    refreshing: AtomicBool,
    /// Queries that find no valid certificate wait for the one fetching it.
    fetches: FlightTable<(), Result<(), ForwardError>>,
    /// 0 until a truncated answer first grows it.
    udp_query_len: AtomicUsize,
}

impl Default for State {
    fn default() -> Self {
        Self {
            active: OnceLock::new(),
            refreshing: AtomicBool::new(false),
            fetches: FlightTable::new(|| Err(ForwardError::Timeout)),
            udp_query_len: AtomicUsize::new(0),
        }
    }
}

fn unix_now() -> u32 {
    u32::try_from(onetdns_core::unix_now()).unwrap_or(u32::MAX)
}

impl State {
    /// The session to seal with. A certificate due for refresh is fetched again by one query while
    /// the others keep using it; a failed refresh keeps it until it expires.
    fn session(
        &self,
        server: &Server<'_>,
        deadline: Instant,
    ) -> Result<Snapshot<Active>, ForwardError> {
        let now = unix_now();
        let Some(held) = self.held(now) else {
            return self.first(server, deadline);
        };
        if now < held.refresh_at.load(Ordering::Relaxed)
            || self.refreshing.swap(true, Ordering::AcqRel)
        {
            return Ok(held);
        }
        let fetched = self.fetch(server, deadline);
        self.refreshing.store(false, Ordering::Release);
        fetched.or_else(|_| {
            held.refresh_at
                .store(next_refresh(unix_now(), held.ts_end), Ordering::Relaxed);
            Ok(held)
        })
    }

    fn held(&self, now: u32) -> Option<Snapshot<Active>> {
        self.active
            .get()
            .map(SnapshotCell::load)
            .filter(|active| now <= active.ts_end)
    }

    /// With no valid certificate held, one query fetches it and the others wait for that until
    /// their deadlines.
    fn first(
        &self,
        server: &Server<'_>,
        deadline: Instant,
    ) -> Result<Snapshot<Active>, ForwardError> {
        let leader = match self.fetches.join(()) {
            Joined::Leader(leader) => leader,
            Joined::Follower(follower) => {
                let wait = deadline.saturating_duration_since(Instant::now());
                follower.wait(wait).unwrap_or(Err(ForwardError::Timeout))?;
                return self.held(unix_now()).ok_or(ForwardError::Timeout);
            }
            Joined::Alone => return self.fetch(server, deadline),
        };
        // A flight that landed after this query looked may have kept one.
        let fetched = match self.held(unix_now()) {
            Some(held) => Ok(held),
            None => self.fetch(server, deadline),
        };
        leader.finish(&fetched.as_ref().map(|_| ()).map_err(Clone::clone));
        fetched
    }

    /// Fetches a certificate and keeps the session it makes.
    fn fetch(
        &self,
        server: &Server<'_>,
        deadline: Instant,
    ) -> Result<Snapshot<Active>, ForwardError> {
        let active = fetch_certificate(server, deadline)
            .and_then(|cert| {
                let session = Session::new(&cert).ok_or(ForwardError::BadResponse)?;
                Ok(Arc::new(Active {
                    session,
                    ts_end: cert.ts_end,
                    refresh_at: AtomicU32::new(next_refresh(unix_now(), cert.ts_end)),
                }))
            })
            .inspect_err(|error| {
                crate::note_upstream_connect_failure(
                    "dnscrypt",
                    server.addr,
                    server.provider_name,
                    error,
                );
            })?;
        match self.active.get() {
            Some(cell) => cell.store(active.clone()),
            None => {
                let _ = self.active.set(SnapshotCell::new(active.clone()));
            }
        }
        Ok(Snapshot::from(active))
    }

    fn udp_query_len(&self) -> usize {
        self.udp_query_len
            .load(Ordering::Relaxed)
            .max(UDP_QUERY_START)
    }

    /// A larger query would have let the answer through over UDP.
    fn grow_udp_query(&self, sent: usize) {
        let grown = (sent + UDP_QUERY_STEP).min(UDP_QUERY_MAX);
        self.udp_query_len.fetch_max(grown, Ordering::Relaxed);
    }
}

pub(crate) fn exchange(
    server: Server<'_>,
    DnscryptState(state): &DnscryptState,
    wire: &[u8],
    wire_id: u16,
    request: &Message,
    timeout: std::time::Duration,
) -> Result<Message, ForwardError> {
    let deadline = deadline_after(timeout);
    let active = state.session(&server, deadline)?;
    let answer = |plain: Vec<u8>| {
        Message::parse(&plain)
            .ok()
            .filter(|response| validate_response(request, response, Some(wire_id)).is_ok())
    };

    let udp_len = state.udp_query_len();
    let (packet, nonce) = active.session.seal(wire, udp_len);
    let (dest, packet) = server.route(&packet);
    let response = udp_roundtrip(dest, &packet, deadline, |bytes| {
        active.session.open(bytes, &nonce).and_then(answer)
    })?;
    if !response.header.truncated {
        return Ok(response);
    }
    state.grow_udp_query(udp_len);

    let tcp_len = if server.relay.is_some() {
        // The relay passes it on over UDP, where the answer may be no larger than the query.
        relay::MAX_PACKET
    } else {
        // Random padding up to 256 bytes hides the query length on TCP, where the answer size
        // does not depend on it.
        let extra = usize::from(onetdns_core::ephemeral_random_array::<1>()[0] % 4) * 64;
        QUERY_OVERHEAD + wire.len() + 1 + extra
    };
    let (packet, nonce) = active.session.seal(wire, tcp_len);
    let (dest, packet) = server.route(&packet);
    let bytes = tcp_roundtrip(dest, &packet, deadline)?;
    active
        .session
        .open(&bytes, &nonce)
        .and_then(answer)
        .ok_or(ForwardError::BadResponse)
}

/// TXT records of the provider name, each holding one certificate. UDP waits as long as a path with
/// no measured round trip is given, so TCP, which the spec falls back to on any UDP failure, keeps
/// the rest of the budget.
fn fetch_certificate(server: &Server<'_>, deadline: Instant) -> Result<Certificate, ForwardError> {
    let name = Name::from_str(server.provider_name).map_err(|_| ForwardError::BadResponse)?;
    let id = crate::next_id();
    let mut query = Message::query(id, name, RecordType::TXT);
    if server.relay.is_some() {
        // A relay passes back nothing larger than the lookup.
        let opt = Edns::default()
            .try_to_record()
            .map_err(|_| ForwardError::BadResponse)?;
        query.additionals.push(opt);
        query
            .pad_to(UDP_QUERY_MAX)
            .map_err(|_| ForwardError::BadResponse)?;
    }
    let wire = query.try_encode().map_err(|_| ForwardError::BadResponse)?;
    let (dest, wire) = server.route(&wire);
    let valid = |response: Message| {
        validate_response(&query, &response, Some(id))
            .is_ok()
            .then_some(response)
    };

    let over_udp = udp_roundtrip(
        dest,
        &wire,
        crate::deadline::deadline_after(crate::deadline::INITIAL_RTO).min(deadline),
        |bytes| Message::parse_udp_reply(bytes).and_then(valid),
    );
    let response = match over_udp {
        Ok(response) if !response.header.truncated => response,
        _ => {
            let bytes = tcp_roundtrip(dest, &wire, deadline)?;
            Message::parse(&bytes)
                .ok()
                .and_then(valid)
                .ok_or(ForwardError::BadResponse)?
        }
    };
    let certificates: Vec<Vec<u8>> = response
        .answers
        .iter()
        .filter(|record| record.name.eq_ignore_case(&query.questions[0].name))
        .filter_map(|record| match &record.rdata {
            RData::Txt(chunks) => Some(chunks.concat()),
            _ => None,
        })
        .collect();
    best_certificate(
        certificates.iter().map(Vec::as_slice),
        server.public_key,
        unix_now(),
    )
    .ok_or_else(|| {
        ForwardError::Io(format!(
            "No valid DNSCrypt certificate signed by the stamp's key among {} offered",
            certificates.len()
        ))
    })
}

/// One transaction per connection, as DNSCrypt servers close after answering.
fn tcp_roundtrip(
    dest: SocketAddr,
    packet: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>, ForwardError> {
    let len = u16::try_from(packet.len()).map_err(|_| ForwardError::BadResponse)?;
    let mut stream = crate::connect::connect_upstream(dest, deadline).map_err(io_err)?;
    let mut framed = Vec::with_capacity(2 + packet.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(packet);
    stream.write_all(&framed).map_err(io_err)?;
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).map_err(io_err)?;
    let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
    stream.read_exact(&mut body).map_err(io_err)?;
    Ok(body)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::forwarder::Forwarder;
    use crate::upstream::{Transport, Upstream};
    use onetdns_dnscrypt::server::{Handler, Local};
    use onetdns_dnscrypt::Provider;
    use onetdns_proto::Record;
    use std::net::{TcpListener, UdpSocket};
    use std::sync::Barrier;
    use std::time::Duration;

    pub(crate) const PROVIDER: &str = "2.dnscrypt-cert.test";

    pub(crate) struct TestServer {
        pub(crate) addr: SocketAddr,
        pub(crate) public_key: [u8; 32],
        pub(crate) cert_lookups: Arc<AtomicUsize>,
        tcp_queries: Arc<AtomicUsize>,
        refuse_certificates: Arc<AtomicBool>,
        stop: Arc<AtomicBool>,
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
        }
    }

    /// TCP first: Windows reserves ranges of TCP ports that UDP may still be given. A port UDP
    /// cannot take stays held, so the next try gets another.
    fn bind_udp_and_tcp() -> (UdpSocket, TcpListener) {
        let mut taken = Vec::new();
        for _ in 0..512 {
            let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
            match onetdns_core::udp::bind(tcp.local_addr().unwrap()) {
                Ok(udp) => return (udp, tcp),
                Err(_) => taken.push(tcp),
            }
        }
        panic!("UDP 와 TCP 가 함께 비어 있는 포트를 찾지 못했습니다");
    }

    /// Answers A queries with `answers` addresses, truncating what does not fit the budget, and
    /// counts certificate lookups.
    struct Answers {
        answers: usize,
        lookups: Arc<AtomicUsize>,
        refuse: Arc<AtomicBool>,
    }

    impl Handler for Answers {
        fn local(&self, _query: &[u8], _src: SocketAddr, _budget: usize) -> Local {
            Local::Resolve
        }

        fn resolve(&self, query: &[u8], _src: SocketAddr, budget: usize) -> Option<Vec<u8>> {
            let mut response = Message::parse(query).ok()?;
            response.header.response = true;
            let name = response.questions[0].name.clone();
            for index in 0..self.answers {
                let ip = std::net::Ipv4Addr::new(192, 0, 2, index as u8);
                response
                    .answers
                    .push(Record::new(name.clone(), 60, RData::A(ip)));
            }
            let wire = response.try_encode().ok()?;
            if wire.len() <= budget {
                return Some(wire);
            }
            response.answers.clear();
            response.header.truncated = true;
            response.try_encode().ok()
        }

        fn allowed(&self, _src: SocketAddr) -> bool {
            self.lookups.fetch_add(1, Ordering::Relaxed);
            !self.refuse.load(Ordering::Relaxed)
        }

        fn drops(&self, _src: SocketAddr) -> bool {
            false
        }
    }

    /// A DNSCrypt server on one loopback port, UDP and TCP, answering A queries with `answers`
    /// addresses and truncating what does not fit the UDP budget.
    pub(crate) fn spawn_server(answers: usize) -> TestServer {
        let provider = Provider::generate(PROVIDER, 3_600);
        let (udp, tcp) = bind_udp_and_tcp();
        let addr = udp.local_addr().unwrap();
        tcp.set_nonblocking(true).unwrap();
        let server = TestServer {
            addr,
            public_key: provider.provider_public_key(),
            cert_lookups: Arc::new(AtomicUsize::new(0)),
            tcp_queries: Arc::new(AtomicUsize::new(0)),
            refuse_certificates: Arc::new(AtomicBool::new(false)),
            stop: Arc::new(AtomicBool::new(false)),
        };
        let handler = Arc::new(Answers {
            answers,
            lookups: server.cert_lookups.clone(),
            refuse: server.refuse_certificates.clone(),
        });

        let (udp_provider, udp_handler, stop) =
            (provider.clone(), handler.clone(), server.stop.clone());
        std::thread::spawn(move || {
            onetdns_dnscrypt::server::serve(udp_provider, udp, udp_handler, None, 2, &stop, || {})
        });
        let (tcp_queries, stop) = (server.tcp_queries.clone(), server.stop.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                let Ok((mut stream, peer)) = tcp.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                stream.set_nonblocking(false).unwrap();
                let mut len = [0u8; 2];
                stream.read_exact(&mut len).unwrap();
                let mut packet = vec![0u8; usize::from(u16::from_be_bytes(len))];
                stream.read_exact(&mut packet).unwrap();
                if packet[..8] == provider.client_magic {
                    tcp_queries.fetch_add(1, Ordering::Relaxed);
                }
                let reply =
                    onetdns_dnscrypt::server::respond(&provider, &packet, peer, handler.as_ref());
                if let Some(reply) = reply {
                    let mut framed = (reply.len() as u16).to_be_bytes().to_vec();
                    framed.extend_from_slice(&reply);
                    let _ = stream.write_all(&framed);
                }
            }
        });
        server
    }

    fn forwarder(upstream: Upstream) -> Forwarder {
        Forwarder::with_upstreams(vec![upstream], Duration::from_secs(2))
    }

    fn ask(forwarder: &Forwarder) -> Result<Message, ForwardError> {
        let name = Name::from_str("dnscrypt.example").unwrap();
        forwarder.resolve(&Message::query(0x4242, name, RecordType::A))
    }

    fn upstream(server: &TestServer) -> Upstream {
        Upstream::dnscrypt(server.addr, PROVIDER, server.public_key, None)
    }

    fn state_of(upstream: &Upstream) -> Arc<State> {
        match &upstream.transport {
            Transport::Dnscrypt { state, .. } => state.0.clone(),
            other => panic!("DNSCrypt 업스트림이 아닙니다: {other:?}"),
        }
    }

    #[test]
    fn a_dnscrypt_upstream_answers_under_a_verified_certificate() {
        let server = spawn_server(1);
        let forwarder = forwarder(upstream(&server));
        let response = ask(&forwarder).expect("DNSCrypt 업스트림 응답");
        assert_eq!(response.header.id, 0x4242);
        assert_eq!(response.answers.len(), 1);
        ask(&forwarder).expect("두 번째 질의");
        assert_eq!(
            server.cert_lookups.load(Ordering::Relaxed),
            1,
            "유효한 인증서가 있는데 다시 받았습니다"
        );
    }

    #[test]
    fn queries_with_no_certificate_wait_for_the_one_fetching_it() {
        let server = spawn_server(1);
        let forwarder = Arc::new(forwarder(upstream(&server)));
        let askers = 8;
        let start = Arc::new(Barrier::new(askers));
        let asked: Vec<_> = (0..askers)
            .map(|_| {
                let (forwarder, start) = (forwarder.clone(), start.clone());
                std::thread::spawn(move || {
                    start.wait();
                    ask(&forwarder)
                })
            })
            .collect();
        for asker in asked {
            asker
                .join()
                .unwrap()
                .expect("인증서를 기다린 질의도 답을 받아야 합니다");
        }
        assert_eq!(
            server.cert_lookups.load(Ordering::Relaxed),
            1,
            "인증서가 없는 동안 들어온 질의마다 인증서를 받았습니다"
        );
    }

    #[test]
    fn a_certificate_not_signed_by_the_stamp_key_is_refused() {
        let server = spawn_server(1);
        let stranger = Provider::generate(PROVIDER, 3_600).provider_public_key();
        let refused = ask(&forwarder(Upstream::dnscrypt(
            server.addr,
            PROVIDER,
            stranger,
            None,
        )));
        assert!(
            refused.is_err(),
            "스탬프 키가 서명하지 않은 인증서를 믿었습니다"
        );
    }

    /// A listener that answers nothing of its own and relays for anyone.
    struct RelayOnly;

    impl Handler for RelayOnly {
        fn local(&self, _query: &[u8], _src: SocketAddr, _budget: usize) -> Local {
            Local::Drop
        }

        fn resolve(&self, _query: &[u8], _src: SocketAddr, _budget: usize) -> Option<Vec<u8>> {
            None
        }

        fn allowed(&self, _src: SocketAddr) -> bool {
            true
        }

        fn drops(&self, _src: SocketAddr) -> bool {
            false
        }
    }

    #[test]
    /// The relay counts what it passes on; the certificate lookup and the query must both be there.
    fn a_relayed_upstream_reaches_its_server_only_through_the_relay() {
        let server = spawn_server(1);
        let relay_socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let relay_addr = relay_socket.local_addr().unwrap();
        let relayed = Arc::new(AtomicUsize::new(0));
        let (count, target, stop) = (relayed.clone(), server.addr, server.stop.clone());
        std::thread::spawn(move || {
            onetdns_dnscrypt::server::serve(
                Provider::generate("2.dnscrypt-cert.relay", 3_600),
                relay_socket,
                Arc::new(RelayOnly),
                Some(Arc::new(
                    relay::Relay::new(move |to| {
                        count.fetch_add(1, Ordering::Relaxed);
                        to == target
                    })
                    .unwrap(),
                )),
                2,
                &stop,
                || {},
            )
        });
        let relayed_upstream =
            Upstream::dnscrypt(server.addr, PROVIDER, server.public_key, Some(relay_addr));
        let response = ask(&forwarder(relayed_upstream)).expect("릴레이를 거친 응답");
        assert_eq!(response.answers.len(), 1);
        assert_eq!(
            relayed.load(Ordering::Relaxed),
            2,
            "인증서 조회와 질의가 모두 릴레이를 거쳐야 합니다"
        );
    }

    #[test]
    fn a_truncated_answer_is_asked_again_over_tcp_and_grows_the_udp_query() {
        let server = spawn_server(40);
        let upstream = upstream(&server);
        let response = ask(&forwarder(upstream.clone())).expect("TCP 로 다시 물은 응답");
        assert_eq!(response.answers.len(), 40);
        assert!(!response.header.truncated);
        assert_eq!(server.tcp_queries.load(Ordering::Relaxed), 1);
        assert_eq!(
            state_of(&upstream).udp_query_len(),
            UDP_QUERY_START + UDP_QUERY_STEP
        );
    }

    #[test]
    /// A refresh that fails keeps the certificate in hand while it is valid, and is not tried
    /// again on the very next query.
    fn a_certificate_due_for_refresh_is_fetched_again_and_kept_when_that_fails() {
        let server = spawn_server(1);
        let upstream = upstream(&server);
        let forwarder = forwarder(upstream.clone());
        ask(&forwarder).unwrap();
        let state = state_of(&upstream);
        let due = || {
            let active = state.active.get().unwrap().load();
            active.refresh_at.store(0, Ordering::Relaxed);
        };
        due();
        ask(&forwarder).unwrap();
        assert_eq!(server.cert_lookups.load(Ordering::Relaxed), 2, "갱신");

        due();
        server.refuse_certificates.store(true, Ordering::Relaxed);
        ask(&forwarder).expect("갱신에 실패해도 유효한 인증서로 답해야 합니다");
        let after_failure = server.cert_lookups.load(Ordering::Relaxed);
        ask(&forwarder).unwrap();
        assert_eq!(
            server.cert_lookups.load(Ordering::Relaxed),
            after_failure,
            "실패한 갱신을 질의마다 다시 시도했습니다"
        );
    }

    #[test]
    fn a_failed_refresh_is_tried_again_halfway_to_the_end() {
        let now = 1_000_000;
        assert_eq!(
            next_refresh(now, now + 10 * CERT_REFRESH_SECS),
            now + CERT_REFRESH_SECS
        );
        assert_eq!(next_refresh(now, now + 600), now + 300);
        assert_eq!(next_refresh(now, now), now);
        assert_eq!(next_refresh(now, now - 1), now);
    }
}
