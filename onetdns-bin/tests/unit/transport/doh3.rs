use super::*;
use std::net::UdpSocket;
use std::sync::Arc;

use onetdns_forward::odoh::{proxy_request_path, PublicConfig, Relay, TargetKey};
use onetdns_forward::ohttp::{GatewayKey, KeyConfig};
use onetdns_forward::{Forwarder, HttpServer, HttpVersion, Upstream};
use onetdns_http2::{OHTTP_GATEWAY_PATH, OHTTP_REQUEST_MEDIA_TYPE};
use onetdns_proto::{Message, RData};
use onetdns_runtime::stream::StreamListener;
use onetdns_tls::hpke::PrivateKey;
use onetdns_tls::{ClientConfig, ServerConfig};

use crate::native::NativeServer;
use crate::testing::{error_count, query, CertifiedClient, CertifiedClients, PathTokens, WAIT};
use crate::transport::doh::Doh;
use crate::transport::oblivious::relay::Destination;
use crate::transport::oblivious::{ObliviousDoh, Sealed};
use crate::transport::testing::{
    answer_in_bhttp, certificate, client_config, counting, doh_in_bhttp, h3_parts, h3_post,
    h3_request, h3_response, handler, http_service, listen_quic, listen_with, quic_client,
    self_signed_alpn, QuicClient, ANSWER,
};

fn doh3_tls() -> ServerConfig {
    certificate().with_alpn(vec![b"h3".to_vec()])
}

fn listen(tls: ServerConfig, handler: Arc<NativeServer>) -> StreamListener<UdpSocket> {
    listen_quic(Doh3(http_service(handler.clone(), None)), tls, handler)
}

fn oblivious(service: ObliviousDoh, tls: &ServerConfig) -> StreamListener<UdpSocket> {
    let (tls, handler) = (tls.clone(), handler());
    let service = http_service(handler.clone(), Some(Arc::new(service)));
    listen_quic(Doh3(service), tls, handler)
}

fn known(client: &CertifiedClient) -> ClientConfig {
    ClientConfig {
        client_cert: Some(client.cert.clone()),
        ..client_config()
    }
}

fn post(
    listener: &StreamListener<UdpSocket>,
    path: &str,
    query: &[u8],
    config: ClientConfig,
) -> (String, Option<Message>) {
    h3_response(&exchange(listener, &h3_post(path, query), config))
}

fn exchange(listener: &StreamListener<UdpSocket>, request: &[u8], config: ClientConfig) -> Vec<u8> {
    let mut conn = quic_client(b"h3", b"CLIENTID", config);
    conn.read_streams_as_they_arrive();
    let mut client = QuicClient::met(listener.addr(), conn);
    client.conn.send_stream(0, request, true).unwrap();
    let mut response = Vec::new();
    client.until(|conn| loop {
        let (stream, data, end) = conn.next_readable()?;
        if stream == 0 {
            response.extend_from_slice(&data);
            if end {
                return Some(());
            }
        }
    });
    response
}

fn ask(
    listener: &StreamListener<UdpSocket>,
    path: &str,
    name: &str,
    config: ClientConfig,
) -> Message {
    let (status, answer) = post(listener, path, &query(0x4242, name), config);
    assert_eq!(status, "200", "{path}");
    answer.expect("200 응답에는 DNS 답이 있어야 합니다")
}

#[test]
fn a_gateway_publishes_its_keys_and_answers_over_http3() {
    let key = GatewayKey::new(PrivateKey::generate());
    let keys = key.keys().to_vec();
    let listener = oblivious(ObliviousDoh::gateway(key), &doh3_tls());
    let get = h3_request("GET", OHTTP_GATEWAY_PATH, "", b"");
    let (fields, published) = h3_parts(&exchange(&listener, &get, client_config()));
    let kind = fields.get(b"content-type");
    assert_eq!(kind, Some(&b"application/ohttp-keys"[..]));
    assert_eq!(published, keys);

    let config = KeyConfig::from_keys(&published).unwrap();
    let query = query(0x4242, "allowed.test");
    let request = doh_in_bhttp(b"POST", b"/dns-query", &query);
    let (sealed, client) = config.encapsulate(&request).unwrap();
    let post = h3_request(
        "POST",
        OHTTP_GATEWAY_PATH,
        OHTTP_REQUEST_MEDIA_TYPE,
        &sealed,
    );
    let (fields, sealed) = h3_parts(&exchange(&listener, &post, client_config()));
    let kind = fields.get(b"content-type");
    assert_eq!(kind, Some(&b"message/ohttp-res"[..]));
    let (status, answer) = answer_in_bhttp(&client, &sealed);
    let answer = Message::parse(&answer).unwrap();
    assert_eq!((status, answer.header.id), (200, 0x4242));
    assert_eq!(answer.answers[0].rdata, RData::A(ANSWER));
}

#[test]
fn oblivious_upstreams_go_through_a_relay_over_http3() {
    let alpn = ["h2", "h3"].map(|id| id.as_bytes().to_vec());
    let (tls, trust) = self_signed_alpn(alpn.to_vec());
    let service = ObliviousDoh {
        target: Some(TargetKey::new(PrivateKey::generate())),
        ..ObliviousDoh::gateway(GatewayKey::new(PrivateKey::generate()))
    };
    let service = Arc::new(service);
    let doh = |handler| Doh {
        service: http_service(handler, Some(service)),
        dashboard: None,
    };
    let behind = listen_with(tls.clone(), doh, handler());
    let target = behind.addr();
    let gateway = format!("https://{target}{OHTTP_GATEWAY_PATH}#dns.test");
    let relay = Relay::with_trust(trust.clone());
    let relays = ObliviousDoh {
        ohttp_relays: vec![("/relay".into(), Destination::new(&gateway).unwrap())],
        ..ObliviousDoh::proxy(relay, &[&format!("https://{target}/dns-query#dns.test")])
    };
    let front = oblivious(relays, &tls);
    let by_h3 = |path: String| HttpServer::new(HttpVersion::Three, "dns.test", path);
    let proxied = proxy_request_path("/dns-query", &target.to_string(), "/dns-query");
    let odoh = Upstream::odoh(front.addr(), by_h3(proxied), "dns.test", target);
    let relay = by_h3("/relay".into());
    let ohttp = Upstream::ohttp(
        front.addr(),
        relay,
        "dns.test",
        "/dns-query",
        "dns.test",
        target,
    );
    for upstream in [odoh, ohttp] {
        let label = upstream.label();
        let forwarder = Forwarder::with_upstreams(vec![upstream], WAIT).with_trust(trust.clone());
        let query = Message::parse(&query(0x4242, "allowed.test")).unwrap();
        let answer = Arc::new(forwarder).resolve(&query).expect(&label);
        assert_eq!(answer.header.id, 0x4242, "{label}");
        assert_eq!(answer.answers[0].rdata, RData::A(ANSWER), "{label}");
    }
}

#[test]
fn a_sealed_query_waits_in_no_more_than_its_request_arrived_in() {
    let arriving = H3Connection::PEER_STREAM_BYTES - Connection::PEER_STREAM_BYTES;
    let waiting = CountedMap::<u32, Envelope>::LEAST_ENTRY_BYTES + size_of::<AnswerKey>();
    assert!(waiting <= arriving, "{waiting} > {arriving}");
}

#[test]
fn a_connection_counts_what_its_sealed_queries_hold() {
    let target = TargetKey::new(PrivateKey::generate());
    let config = PublicConfig::from_configs(&target.configs()).unwrap();
    let query = query(0, "sealed.test");
    let (message, _) = config.seal_query(&query).unwrap();
    let opened = || {
        let peer = SocketAddr::from(([192, 0, 2, 1], 4433));
        let opened = Sealed::Odoh(&target, &message).open("/dns-query", peer);
        opened.unwrap_or_else(|_| panic!("질의를 열지 못했습니다"))
    };
    let mut conn = Http3::from_quic(quic_client(b"h3", b"CLIENTID", client_config()));
    let mut held = conn.retained_payload_bytes();
    let mut grew = |conn: &Http3| {
        let before = std::mem::replace(&mut held, conn.retained_payload_bytes());
        held - before
    };
    conn.kept.keep(0, opened());
    assert!(grew(&conn) >= query.len());
    for stream in 1..=8 {
        let key = Envelope::Sealed(Box::new(opened().answer));
        let table = conn.sealed.held();
        conn.sealed.insert(stream, key);
        let table = conn.sealed.held() - table;
        assert_eq!(
            grew(&conn),
            table + size_of::<AnswerKey>(),
            "{stream}번 스트림"
        );
    }
    assert!(conn.sealed.held() > 0);
    let body = vec![0; 300];
    conn.waiting = Some(H3Request {
        stream: 0,
        target: Default::default(),
        media: None,
        body,
    });
    assert!(conn.is_waiting() && grew(&conn) >= 300);
}

#[test]
fn doh3_allowed_query_resolves_over_self_h3() {
    let listener = listen(doh3_tls(), handler());
    let answer = ask(&listener, "/dns-query", "allowed.test", client_config());
    assert_eq!(answer.header.id, 0x4242);
    assert_eq!(answer.answers.len(), 1);
    assert_eq!(answer.answers[0].rdata, RData::A(ANSWER));
}

#[test]
fn doh3_blocked_query_returns_nxdomain_over_self_h3() {
    let listener = listen(doh3_tls(), handler());
    let answer = ask(&listener, "/dns-query", "blocked.test", client_config());
    assert_eq!(answer.header.rcode, onetdns_proto::ResponseCode::NXDomain.0);
    assert!(answer.answers.is_empty());
}

#[test]
fn a_request_for_no_query_gets_a_status() {
    let listener = listen(doh3_tls(), handler());
    let asked = query(0, "allowed.test");
    let mut response = Message::parse(&asked).unwrap();
    response.header.response = true;
    let response = response.try_encode().unwrap();
    for (path, body, expected) in [
        ("/dns-query", &[0x42][..], "400"),
        ("/dns-query", &response, "400"),
        ("/other", &asked, "404"),
    ] {
        let (status, answer) = post(&listener, path, body, client_config());
        assert_eq!(status, expected, "{path} {body:?}");
        assert!(answer.is_none());
    }
}

#[test]
fn a_broken_http3_request_closes_the_connection_and_is_counted() {
    let _alone = counting();
    let listener = listen(doh3_tls(), handler());
    let before = error_count("doh3", "quic_connection");
    let conn = quic_client(b"h3", b"CLIENTID", client_config());
    let mut client = QuicClient::met(listener.addr(), conn);
    let mut data_first = Vec::new();
    h3::encode_frame(&mut data_first, h3::FRAME_DATA, b"no headers");
    client.conn.send_stream(0, &data_first, true).unwrap();
    let error = client.until(|conn| Some(conn.peer_close()?.error_code));
    assert_eq!(error, H3Error::FrameUnexpected.code());
    assert_eq!(error_count("doh3", "quic_connection"), before + 1);
}

#[test]
fn a_path_token_names_the_doh3_client_only_while_a_client_entry_lists_it() {
    let listener = listen(doh3_tls(), PathTokens::server());
    let blocked = query(0x4242, PathTokens::BLOCKED);
    PathTokens::assert_checked(|path| post(&listener, path, &blocked, client_config()));
}

#[test]
fn a_client_certificate_identifies_the_doh3_client() {
    let clients = CertifiedClients::new();
    let tls = doh3_tls().with_client_ca(clients.ca.clone());
    let listener = listen(tls, clients.server());
    let listed = format!("/dns-query/{}", PathTokens::LISTED);
    for path in ["/dns-query", &listed] {
        clients.assert_told_apart(|name, client| ask(&listener, path, name, known(client)));
    }
    let unlisted = format!("/dns-query/{}", PathTokens::UNLISTED);
    let query = query(0, "printer.test");
    let (status, _) = post(&listener, &unlisted, &query, known(&clients.known));
    assert_eq!(
        status, "403",
        "인증서가 있어도 어느 항목도 나열하지 않은 토큰은 거절해야 합니다"
    );
}
