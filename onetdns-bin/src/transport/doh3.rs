//! DoH3 listener: DNS over HTTP/3 over QUIC. quic_listener accepts and keeps connections; this
//! checks request paths, hands queries to workers, says how they frame an answer, and writes what
//! they made to streams.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use onetdns_http2::server::STATUS_BAD_REQUEST;
use onetdns_proto::Message;
use onetdns_quic::{h3, H3Connection, H3Error, QuicError};
use onetdns_runtime::Transport as RtTransport;
use onetdns_tls::ServerConfig;

use super::quic_listener::{self, Abandon, Intake, QuicCommon, QuicListener, QuicService};
use super::qworker::{Codec, QueryJob, Refusal};
use crate::native::NativeServer;

/// Serves DoH3 on `socket`, already bound.
pub(crate) fn serve_doh3(
    socket: UdpSocket,
    tls: Arc<onetdns_core::SnapshotCell<ServerConfig>>,
    handler: Arc<NativeServer>,
    doh_path: String,
    shutdown: Arc<AtomicBool>,
    common: QuicCommon,
) -> io::Result<QuicListener> {
    quic_listener::serve(
        Doh3 {
            doh_path,
            handler: Arc::clone(&handler),
        },
        socket,
        tls,
        handler,
        shutdown,
        common,
    )
}

/// The HTTP/1.1 and HTTP/2 rule, so a client's token reads the same on every transport.
fn match_doh_path<'p>(path: &'p [u8], expected: &str) -> Option<Option<&'p str>> {
    let path_only = path.split(|&b| b == b'?').next().unwrap_or(path);
    onetdns_http2::server::match_doh_path(path_only, expected)
}

pub(crate) struct Doh3 {
    doh_path: String,
    /// Knows which path tokens a client entry lists.
    handler: Arc<NativeServer>,
}

impl Codec for Doh3 {
    fn refusal(_: &Message) -> Option<Refusal> {
        None
    }

    fn frame(head: &mut Vec<u8>, dns: &mut [u8], max_age: u32) -> bool {
        h3::answer_head(head, dns.len(), max_age);
        true
    }
}

impl QuicService for Doh3 {
    type Conn = H3Connection;
    const NAME: &'static str = "doh3";

    fn dispatch(&self, h3: &mut H3Connection, intake: &mut Intake<'_, Self>) {
        while let Some(r) = h3.next_request() {
            let Some(token) = match_doh_path(r.path(), &self.doh_path) else {
                if !send_status(h3, intake.peer(), r.stream_id, b"404") {
                    return;
                }
                continue;
            };
            let token = match token {
                None => None,
                Some(token) => {
                    match super::doh::path_token(&self.handler, Self::NAME, intake.peer(), token) {
                        Some(identity) => Some(identity),
                        None => {
                            if !send_status(h3, intake.peer(), r.stream_id, b"403") {
                                return;
                            }
                            continue;
                        }
                    }
                }
            };
            let job = QueryJob {
                conn_key: intake.key(),
                epoch: intake.epoch(),
                stream_id: r.stream_id,
                query: r.into_wire(),
                peer: intake.peer(),
                transport: RtTransport::DoH3,
                auth_identity: h3.client_auth_identity().cloned(),
                token,
                charge: intake.charge(),
            };
            if !intake.submit(h3, job) {
                return;
            }
        }
    }

    fn send_answer(
        h3: &mut H3Connection,
        stream_id: u64,
        answer: Vec<u8>,
    ) -> Result<(), QuicError> {
        h3.send_encoded_response(stream_id, answer)
    }

    /// An unreadable body, or a response sent as a query, is the request's fault. Sending nothing
    /// would leave the stream hanging until the client's deadline.
    fn refuse(h3: &mut H3Connection, stream_id: u64, _: &'static str) -> Result<(), QuicError> {
        h3.send_status(stream_id, STATUS_BAD_REQUEST.as_bytes())
    }

    fn cancel(h3: &mut H3Connection, stream_id: u64) -> Result<(), QuicError> {
        h3.cancel_request(stream_id)
    }

    fn go_away(h3: &mut H3Connection) -> Result<(), QuicError> {
        h3.go_away()
    }

    fn abandon(h3: &mut H3Connection, why: Abandon) {
        h3.close(match why {
            Abandon::Shutdown => H3Error::NoError,
            Abandon::Internal => H3Error::Internal,
            Abandon::ExcessiveLoad => H3Error::ExcessiveLoad,
        });
    }
}

/// True when the connection is still usable; otherwise it is already closed.
fn send_status(h3: &mut H3Connection, peer: SocketAddr, stream_id: u64, status: &[u8]) -> bool {
    let sent = h3.send_status(stream_id, status);
    quic_listener::connection_survives::<Doh3>(h3, peer, sent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::{Duration, Instant};

    use onetdns_core::BlockResponse;
    use onetdns_filter::{build_from_str, SharedFilter};
    use onetdns_forward::Forwarder;
    use onetdns_proto::{Name as ApName, RData as ApRData, RecordType};
    use onetdns_quic::params::TransportParams;
    use onetdns_quic::{h3, qpack, Connection};
    use onetdns_security::IpAcl;
    use onetdns_tls::{ClientCert, ClientConfig};

    use crate::native::NativeBackend;
    use crate::testing::{CertifiedClients, PathTokens};
    use crate::transport::quic_listener::random_cid;

    fn mock_upstream() -> SocketAddr {
        let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let addr = sock.local_addr().unwrap();
        thread::spawn(move || {
            let mut b = [0u8; 4096];
            while let Ok((n, from)) = sock.recv_from(&mut b) {
                if let Ok(req) = Message::parse(&b[..n]) {
                    let mut m = Message::default();
                    m.header.id = req.header.id;
                    m.header.response = true;
                    m.header.recursion_available = true;
                    m.questions = req.questions.clone();
                    if let Some(q) = req.questions.first() {
                        m.answers.push(onetdns_proto::Record::new(
                            q.name.clone(),
                            60,
                            ApRData::A(std::net::Ipv4Addr::new(9, 9, 9, 9)),
                        ));
                    }
                    let _ = sock.send_to(&m.try_encode().unwrap(), from);
                }
            }
        });
        addr
    }

    fn native_handler() -> Arc<NativeServer> {
        let engine = build_from_str("||blocked.test^\n", "", BlockResponse::NxDomain);
        Arc::new(NativeServer::new(
            Arc::new(SharedFilter::from_pointee(engine)),
            Arc::new(IpAcl::allow_all()),
            vec![],
            Arc::new(NativeBackend::forward(Forwarder::new(
                vec![mock_upstream()],
                Duration::from_secs(2),
            ))),
            60,
        ))
    }

    fn self_signed_h3() -> Arc<ServerConfig> {
        let (certs, key) = onetdns_transport::self_signed_material("dns.test").unwrap();
        let cert_der = certs[0].clone();
        let key_der = key.clone();
        Arc::new(
            ServerConfig::from_pkcs8(cert_der, &key_der)
                .expect("ECDSA P-256")
                .with_alpn(vec![b"h3".to_vec()]),
        )
    }

    fn common() -> QuicCommon {
        QuicCommon {
            memory: crate::transport::quic_memory::budget(),
            reset_key: onetdns_quic::reset::ResetKey::generate(),
            workers: 2,
        }
    }

    #[test]
    fn the_token_comes_from_the_configured_doh_path() {
        let token = Some(Some("0123abcd"));
        assert_eq!(match_doh_path(b"/q/0123abcd?dns=AAAB", "/q"), token);
        assert_eq!(match_doh_path(b"/q/0123abcd/extra", "/q"), token);
        assert_eq!(match_doh_path(b"/q?token=0123abcd", "/q"), Some(None));
        assert_eq!(match_doh_path(b"/?token=0123abcd", "/q"), Some(None));
        assert_eq!(match_doh_path(b"/dns-query/0123abcd", "/q"), None);
    }

    #[test]
    fn dropping_doh3_listener_joins_event_loop() {
        let listener = serve_doh3(
            onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap(),
            std::sync::Arc::new(onetdns_core::SnapshotCell::new(self_signed_h3())),
            native_handler(),
            "/dns-query".to_string(),
            Arc::new(AtomicBool::new(false)),
            common(),
        )
        .unwrap();
        let started = Instant::now();
        drop(listener);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    fn query(name: &str, qtype: RecordType) -> Message {
        Message::query(0x4242, ApName::from_str(name).unwrap(), qtype)
    }

    fn doh3_query(
        server: SocketAddr,
        path: &str,
        name: &str,
        qtype: RecordType,
        client_cert: Option<&ClientCert>,
    ) -> Message {
        let query = query(name, qtype).try_encode().unwrap();
        let (status, answer) = doh3_post(server, path, &query, client_cert);
        assert_eq!(status, "200", "{path}");
        answer.expect("200 응답에는 DNS 답이 있어야 합니다")
    }

    /// Posts `query` and returns the response's `:status` and DNS answer, and checks the
    /// unidirectional streams the listener allows.
    fn doh3_post(
        server: SocketAddr,
        path: &str,
        query: &[u8],
        client_cert: Option<&ClientCert>,
    ) -> (String, Option<Message>) {
        let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let cfg = ClientConfig {
            server_name: "dns.test".into(),
            verify_name: false,
            roots: None,
            insecure_verifier: Some(
                onetdns_tls::InsecureVerifier::dangerously_disable_certificate_verification(),
            ),
            alpn: vec![b"h3".to_vec()],
            client_cert: client_cert.cloned(),
            ..Default::default()
        };
        let mut client = Connection::new_client(
            cfg,
            random_cid().to_vec(),
            random_cid().to_vec(),
            TransportParams {
                initial_max_streams_uni: h3::PEER_UNI_STREAMS,
                ..TransportParams::server_defaults()
            },
        )
        .unwrap();
        client.read_streams_as_they_arrive();

        let mut sent = false;
        let mut stream0: Vec<u8> = Vec::new();
        let mut finished = false;
        let mut b = [0u8; 2048];
        // The limit is a deadline, not an iteration count. The connection never reads a clock, so
        // time is passed in and retransmission timers run; otherwise one lost client datagram would
        // never be resent and no answer would arrive.
        let clock = Instant::now();
        let deadline = clock + Duration::from_secs(15);
        while Instant::now() < deadline {
            let now_ms = clock.elapsed().as_millis() as u64;
            client.set_now(now_ms);
            client.on_timeout(now_ms);
            let mut dg = Vec::new();
            while client.next_datagram(&mut dg) {
                sock.send_to(&dg, server).unwrap();
            }
            if client.is_handshake_complete() && !sent {
                assert_eq!(
                    client
                        .peer_transport_params()
                        .map(|params| params.initial_max_streams_uni),
                    Some(3),
                    "리스너가 RFC 9114 대로 제어 스트림과 QPACK 스트림 두 개를 허락하지 않습니다"
                );
                let length = query.len().to_string();
                let headers: [(&[u8], &[u8]); 6] = [
                    (b":method", b"POST"),
                    (b":scheme", b"https"),
                    (b":authority", b"dns.test"),
                    (b":path", path.as_bytes()),
                    (b"content-type", b"application/dns-message"),
                    (b"content-length", length.as_bytes()),
                ];
                let mut section = Vec::new();
                qpack::encode_field_section(&mut section, &headers);
                let mut payload = Vec::new();
                h3::encode_frame(&mut payload, h3::FRAME_HEADERS, &section);
                h3::encode_frame(&mut payload, h3::FRAME_DATA, query);
                client.send_stream(0, &payload, true).unwrap();
                sent = true;
                let mut dg = Vec::new();
                while client.next_datagram(&mut dg) {
                    sock.send_to(&dg, server).unwrap();
                }
            }
            while let Some((id, data, fin)) = client.next_readable() {
                if id == 0 {
                    stream0.extend_from_slice(&data);
                    finished |= fin;
                }
            }
            if finished {
                return read_response(&stream0);
            }
            if let Ok((n, _)) = sock.recv_from(&mut b) {
                client.recv_datagram(&mut b[..n]).unwrap();
            }
        }
        panic!("DoH3 응답 없음");
    }

    /// The `:status` and DNS answer of a whole response stream.
    fn read_response(stream: &[u8]) -> (String, Option<Message>) {
        let mut status = String::new();
        let mut answer = None;
        for (kind, payload) in
            h3::parse_frames(stream).expect("응답이 온전한 HTTP/3 프레임이 아닙니다")
        {
            match kind {
                h3::FRAME_HEADERS => {
                    let mut decoder = qpack::Decoder::default();
                    let fields = decoder
                        .decode_field_section(payload)
                        .expect("응답 헤더를 읽지 못했습니다");
                    if let Some(value) = fields.get(b":status") {
                        status = String::from_utf8_lossy(value).into_owned();
                    }
                }
                h3::FRAME_DATA if !payload.is_empty() => {
                    answer = Some(Message::parse(payload).unwrap())
                }
                _ => {}
            }
        }
        (status, answer)
    }

    #[test]
    fn doh3_allowed_query_resolves_over_self_h3() {
        let l = serve_doh3(
            onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap(),
            std::sync::Arc::new(onetdns_core::SnapshotCell::new(self_signed_h3())),
            native_handler(),
            "/dns-query".into(),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            common(),
        )
        .unwrap();
        let resp = doh3_query(l.addr(), "/dns-query", "allowed.test", RecordType::A, None);
        assert_eq!(resp.header.id, 0x4242);
        assert_eq!(resp.answers.len(), 1);
        match &resp.answers[0].rdata {
            ApRData::A(ip) => assert_eq!(*ip, std::net::Ipv4Addr::new(9, 9, 9, 9)),
            other => panic!("A 레코드를 예상했지만 실제 값은 {other:?}입니다"),
        }
    }

    #[test]
    fn doh3_blocked_query_returns_nxdomain_over_self_h3() {
        let l = serve_doh3(
            onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap(),
            std::sync::Arc::new(onetdns_core::SnapshotCell::new(self_signed_h3())),
            native_handler(),
            "/dns-query".into(),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            common(),
        )
        .unwrap();
        let resp = doh3_query(l.addr(), "/dns-query", "blocked.test", RecordType::A, None);
        assert_eq!(resp.header.rcode, onetdns_proto::ResponseCode::NXDomain.0);
        assert!(resp.answers.is_empty());
    }

    #[test]
    fn a_body_that_is_no_query_is_a_bad_request() {
        let l = serve_doh3(
            onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap(),
            Arc::new(onetdns_core::SnapshotCell::new(self_signed_h3())),
            native_handler(),
            "/dns-query".into(),
            Arc::new(AtomicBool::new(false)),
            common(),
        )
        .unwrap();
        let mut response = query("allowed.test", RecordType::A);
        response.header.response = true;
        for body in [vec![0x42], response.try_encode().unwrap()] {
            let (status, answer) = doh3_post(l.addr(), "/dns-query", &body, None);
            assert_eq!(status, "400", "{body:?}");
            assert!(answer.is_none());
        }
    }

    #[test]
    fn a_path_token_names_the_doh3_client_only_while_a_client_entry_lists_it() {
        let l = serve_doh3(
            onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap(),
            Arc::new(onetdns_core::SnapshotCell::new(self_signed_h3())),
            PathTokens::server(),
            "/dns-query".into(),
            Arc::new(AtomicBool::new(false)),
            common(),
        )
        .unwrap();
        let blocked = query(PathTokens::BLOCKED, RecordType::A)
            .try_encode()
            .unwrap();
        PathTokens::assert_checked(|path| doh3_post(l.addr(), path, &blocked, None));
    }

    #[test]
    /// The certificate names the client even beside a path token, which must still be listed.
    fn a_client_certificate_identifies_the_doh3_client() {
        let clients = CertifiedClients::new();
        let tls = ServerConfig::clone(&self_signed_h3()).with_client_ca(clients.ca.clone());
        let l = serve_doh3(
            onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap(),
            Arc::new(onetdns_core::SnapshotCell::new(Arc::new(tls))),
            clients.server(),
            "/dns-query".into(),
            Arc::new(AtomicBool::new(false)),
            common(),
        )
        .unwrap();

        clients.assert_told_apart(|name, client| {
            doh3_query(
                l.addr(),
                "/dns-query",
                name,
                RecordType::A,
                Some(&client.cert),
            )
        });
        clients.assert_told_apart(|name, client| {
            let path = format!("/dns-query/{}", PathTokens::LISTED);
            doh3_query(l.addr(), &path, name, RecordType::A, Some(&client.cert))
        });
        let (status, _) = doh3_post(
            l.addr(),
            &format!("/dns-query/{}", PathTokens::UNLISTED),
            &query("printer.test", RecordType::A).try_encode().unwrap(),
            Some(&clients.known.cert),
        );
        assert_eq!(
            status, "403",
            "인증서가 있어도 어느 항목도 나열하지 않은 토큰은 거절해야 합니다"
        );
    }
}
