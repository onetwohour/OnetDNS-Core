use super::*;

use onetdns_core::test_time::wait_until;
use onetdns_proto::{RData, RecordType, ResponseCode};
use onetdns_tls::ClientConfig;

use crate::testing::{error_count, CertifiedClients};
use crate::transport::testing::{
    certificate, client_config, counting, framed, handler, listen, listen_with, TlsClient, ANSWER,
};

#[test]
fn dot_allowed_query_resolves_over_self_tls() {
    let listener = listen(Dot, handler());
    let answer = TlsClient::of(&listener).ask(0x4242, "allowed.test");
    assert_eq!(answer.answers.len(), 1);
    assert_eq!(answer.answers[0].rdata, RData::A(ANSWER));
}

#[test]
fn dot_blocked_query_returns_nxdomain_over_self_tls() {
    let listener = listen(Dot, handler());
    let answer = TlsClient::of(&listener).ask(1, "blocked.test");
    assert_eq!(answer.header.rcode, ResponseCode::NXDomain.0);
    assert!(answer.answers.is_empty());
}

#[test]
fn a_client_certificate_identifies_the_dot_client() {
    let clients = CertifiedClients::new();
    let tls = certificate().with_client_ca(clients.ca.clone());
    let listener = listen_with(tls, Dot, clients.server());
    clients.assert_told_apart(|name, client| {
        let config = ClientConfig {
            identity: Some(client.identity.clone()),
            ..client_config()
        };
        TlsClient::with(listener.addr(), config).ask(1, name)
    });
}

#[test]
fn dot_dns_framing_error_closes_with_close_notify() {
    let _alone = counting();
    let listener = listen(Dot, handler());
    let mut response = framed(1, "allowed.test", RecordType::A);
    response[4] |= 0x80;
    let faults = [
        ("dns_short_message", &[0, 1, 0][..]),
        ("dns_response_as_query", &response),
    ];
    for (stage, sent) in faults {
        let before = [stage, "connection"].map(|stage| error_count("dot", stage));
        let mut client = TlsClient::of(&listener);
        client.send(sent);
        client.assert_closed_with_notice();
        let after = [stage, "connection"].map(|stage| error_count("dot", stage));
        assert_eq!(after, [before[0] + 1, before[1]], "{stage}");
    }
}

#[test]
fn dot_declined_query_closes_without_an_error() {
    let _alone = counting();
    let listener = listen(Dot, handler());
    let before = error_count("dot", "connection");
    let mut client = TlsClient::of(&listener);
    let refusal = {
        client.send(&framed(1, "zone.test", RecordType(252)));
        client.message().unwrap().header
    };
    assert_eq!((refusal.id, refusal.rcode), (1, ResponseCode::Refused.0));
    let mut response = framed(2, "response.test", RecordType::A);
    response[4] |= 0x80;
    client.send(&response);
    client.assert_closed_with_notice();
    assert_eq!(error_count("dot", "connection"), before);
}

#[test]
fn a_dot_message_that_does_not_parse_costs_only_itself() {
    let listener = listen(Dot, handler());
    let before = error_count("dot", "dns_parse");
    let mut query = framed(7, "allowed.test", RecordType::A);
    query[7] = 2;
    let mut client = TlsClient::of(&listener);
    client.send(&query);
    let refusal = client.message().unwrap();
    assert_eq!(refusal.header.id, 7);
    assert_eq!(refusal.header.rcode, ResponseCode::FormErr.0);
    wait_until("읽지 못한 메시지를 세지 않았습니다", || {
        error_count("dot", "dns_parse") > before
    });
    assert_eq!(client.ask(8, "allowed.test").answers.len(), 1);
}
