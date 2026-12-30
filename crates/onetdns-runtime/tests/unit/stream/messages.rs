use std::sync::Arc;

use super::*;
use crate::stream::{PlainDns, TestSession};
use crate::testing::EchoA;

#[test]
fn what_is_no_query_ends_the_connection_once_it_is_whole() {
    let mut response = vec![0; 12];
    response[2] = 0x80;
    for (packet, stage) in [
        (vec![0; 0], "dns_short_message"),
        (vec![0; 11], "dns_short_message"),
        (response, "dns_response_as_query"),
    ] {
        assert_eq!(refusal(&packet).unwrap().0, stage);
        let handler = Arc::new(EchoA::default());
        let mut session = TestSession::open(&PlainDns::new(None), handler).unwrap();
        let mut sent = Vec::new();
        push_message(&mut sent, &packet);
        let last = sent.pop().unwrap();
        assert_eq!(session.receive(&sent), Next::Input, "{stage}");
        assert_eq!(session.receive(&[last]), Next::End, "{stage}");
        assert!(session.out.is_empty());
    }
    assert!(refusal(&[0; 12]).is_none());
}
