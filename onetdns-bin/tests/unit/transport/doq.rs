use super::*;
use std::net::UdpSocket;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use onetdns_core::test_sockets::udp_server;
use onetdns_proto::{Edns, Message, RData, Record};
use onetdns_runtime::stream::StreamListener;
use onetdns_security::IpAcl;
use onetdns_tls::{ClientConfig, ServerConfig};

use crate::native::NativeServer;
use crate::testing::{answer_for, query, upstream_answering, CertifiedClients};
use crate::transport::testing::{
    certificate, client_config, handler, handler_with, listen_quic, quic_client, QuicClient, ANSWER,
};

fn doq_tls() -> ServerConfig {
    certificate().with_alpn(vec![b"doq".to_vec()])
}

fn listen(handler: Arc<NativeServer>) -> StreamListener<UdpSocket> {
    listen_quic(Doq, doq_tls(), handler)
}

fn doq_client(config: ClientConfig) -> Connection {
    quic_client(b"doq", b"CLIENTID", config)
}

fn ask(listener: &StreamListener<UdpSocket>, name: &str, config: ClientConfig) -> Message {
    let mut client = QuicClient::met(listener.addr(), doq_client(config));
    client.conn.send_dns_message(0, &query(0, name)).unwrap();
    let (_, answer) = client.until(|conn| conn.next_stream_request());
    Message::parse(&answer).unwrap()
}

#[test]
fn doq_allowed_query_resolves_over_self_quic() {
    let answer = ask(&listen(handler()), "allowed.test", client_config());
    assert_eq!(answer.header.id, 0, "RFC 9250: QUIC 위 메시지 ID는 0");
    assert_eq!(answer.answers.len(), 1);
    assert_eq!(answer.answers[0].rdata, RData::A(ANSWER));
}

#[test]
fn doq_blocked_query_returns_nxdomain_over_self_quic() {
    let answer = ask(&listen(handler()), "blocked.test", client_config());
    assert_eq!(answer.header.rcode, onetdns_proto::ResponseCode::NXDomain.0);
    assert!(answer.answers.is_empty());
}

#[test]
/// Not even a Retry. The listener asks the query handler about every datagram; without that, a
/// dropped address would get a Retry and learn a server is there.
fn doq_listener_sends_nothing_to_dropped_clients() {
    let first_packet_answered = |acl: IpAcl, wait| {
        let listener = listen(handler_with(acl, upstream_answering(ANSWER)));
        QuicClient::new(listener.addr(), doq_client(client_config())).hears(wait)
    };
    assert!(
        first_packet_answered(IpAcl::allow_all(), Duration::from_secs(5)),
        "대조군이 무효입니다. 허용한 주소의 첫 패킷에 답하지 않았습니다"
    );
    let dropping = IpAcl::allow_all().with_drop(vec!["127.0.0.0/8".parse().unwrap()]);
    assert!(
        !first_packet_answered(dropping, Duration::from_secs(1)),
        "버리는 주소의 첫 패킷에 답했습니다"
    );
}

#[test]
/// The listener stops while the upstream is still answering a query: the answer still goes out,
/// and a close without error follows, so the client neither loses the query nor holds a dead
/// connection until its idle deadline.
fn stopping_the_listener_answers_queries_in_flight_then_closes() {
    let slow = udp_server(([127, 0, 0, 1], 0), |request| {
        thread::sleep(Duration::from_millis(400));
        answer_for(request, RData::A(ANSWER))
    });
    let listener = listen(handler_with(IpAcl::allow_all(), slow));
    let mut client = QuicClient::met(listener.addr(), doq_client(client_config()));
    let query = query(0, "allowed.test");
    client.conn.send_dns_message(0, &query).unwrap();
    let asked = Instant::now();
    client.until(|_| (asked.elapsed() >= Duration::from_millis(100)).then_some(()));
    let stopper = thread::spawn(move || drop(listener));
    client.until(|conn| conn.next_stream_request());
    let close = client.until(|conn| conn.peer_close().cloned());
    stopper.join().unwrap();
    assert_eq!((close.error_code, close.frame_type), (0x0, None));
}

#[test]
fn a_client_certificate_identifies_the_doq_client() {
    let clients = CertifiedClients::new();
    let tls = doq_tls().with_client_ca(clients.ca.clone());
    let listener = listen_quic(Doq, tls, clients.server());
    clients.assert_told_apart(|name, client| {
        let config = ClientConfig {
            client_cert: Some(client.cert.clone()),
            ..client_config()
        };
        ask(&listener, name, config)
    });
}

#[test]
fn doq_protocol_errors_are_recognized() {
    let ok = query(0, "allowed.test");
    assert_eq!(violation(&ok), None);
    for id in [1, 0x4200] {
        assert!(violation(&query(id, "allowed.test")).is_some(), "ID {id}");
    }

    let mut edns = Edns::default();
    edns.options.push((10, vec![7; 8]));
    let mut message = Message::parse(&ok).unwrap();
    message.additionals.push(edns.try_to_record().unwrap());
    assert_eq!(violation(&message.try_encode().unwrap()), None);

    // The data of a record that is not OPT may read as the option.
    let owner = message.questions[0].name.clone();
    let record = Record::new(owner, 0, RData::Unknown(65_280, vec![0, 11, 0, 0]));
    message.authorities.push(record);
    assert_eq!(violation(&message.try_encode().unwrap()), None);

    edns.set_tcp_keepalive(100);
    message.additionals[0] = edns.try_to_record().unwrap();
    let keepalive = message.try_encode().unwrap();
    assert!(violation(&keepalive).is_some());
    // What cannot be read is for the server to answer.
    for end in 12..keepalive.len() {
        assert_eq!(violation(&keepalive[..end]), None, "{end}바이트");
    }
}
