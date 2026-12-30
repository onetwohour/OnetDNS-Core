use super::*;
use std::net::UdpSocket;

use onetdns_proto::{Message, RData};
use onetdns_runtime::stream::StreamListener;
use onetdns_tls::{ClientConfig, ServerConfig};

use crate::testing::{
    answer_for, error_count, query, CertifiedClient, CertifiedClients, PathTokens,
};
use crate::transport::testing::{
    certificate, client_config, counting, h3_post, h3_response, handler, listen_quic, quic_client,
    QuicClient, ANSWER,
};

fn doh3_tls() -> ServerConfig {
    certificate().with_alpn(vec![b"h3".to_vec()])
}

fn listen(tls: ServerConfig, handler: Arc<NativeServer>) -> StreamListener<UdpSocket> {
    let protocol = Doh3 {
        path: "/dns-query".into(),
        handler: handler.clone(),
    };
    listen_quic(protocol, tls, handler)
}

fn known(client: &CertifiedClient) -> ClientConfig {
    ClientConfig {
        client_cert: Some(client.cert.clone()),
        ..client_config()
    }
}

/// Posts `query` and returns the response's `:status` and DNS answer.
fn post(
    listener: &StreamListener<UdpSocket>,
    path: &str,
    query: &[u8],
    config: ClientConfig,
) -> (String, Option<Message>) {
    let mut conn = quic_client(b"h3", b"CLIENTID", config);
    conn.read_streams_as_they_arrive();
    let mut client = QuicClient::met(listener.addr(), conn);
    let request = h3_post(path, query);
    client.conn.send_stream(0, &request, true).unwrap();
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
    h3_response(&response)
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
fn an_answer_is_fresh_as_long_as_its_records_live() {
    let asked = Message::parse(&query(0, "allowed.test")).unwrap();
    let answer = answer_for(&asked, RData::A(ANSWER));
    let wire = answer.try_encode().unwrap();
    let ttl = answer.answers[0].ttl;
    assert_eq!(Doh3::frame(&wire), h3::answer(&wire, ttl));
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
/// The certificate names the client even beside a path token, which must still be listed.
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
