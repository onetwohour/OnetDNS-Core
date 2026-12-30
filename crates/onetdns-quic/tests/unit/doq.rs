use super::*;
use crate::conn::testing::{established_doq_pair, pump};

impl DoqClient {
    pub(crate) fn take_responses(&mut self) -> Vec<(u64, DoqResponse)> {
        std::iter::from_fn(|| self.next_response()).collect()
    }
}

#[test]
/// Answers come back in any order, each to its own query, and the transaction ID goes out as 0.
fn queries_on_one_connection_each_get_their_own_answer() {
    let (client, mut server) = established_doq_pair();
    let mut client = DoqClient::new(client);
    let first = client.send_query(b"\x12\x34 first").unwrap();
    let second = client.send_query(b"\x56\x78 second").unwrap();
    pump(client.conn_mut(), &mut server);
    let asked = server.take_stream_requests();
    assert_eq!(
        asked,
        [
            (first, b"\x00\x00 first".to_vec()),
            (second, b"\x00\x00 second".to_vec())
        ]
    );

    server.send_dns_message(second, b"\x00\x00 two").unwrap();
    pump(client.conn_mut(), &mut server);
    assert_eq!(
        client.take_responses(),
        [(second, DoqResponse::Dns(b"\x00\x00 two".to_vec()))]
    );
    server.send_dns_message(first, b"\x00\x00 one").unwrap();
    pump(client.conn_mut(), &mut server);
    assert_eq!(
        client.take_responses(),
        [(first, DoqResponse::Dns(b"\x00\x00 one".to_vec()))]
    );
}

#[test]
/// A reset is the server's answer to that query alone.
fn a_reset_stream_ends_only_its_query() {
    let (client, mut server) = established_doq_pair();
    let mut client = DoqClient::new(client);
    let refused = client.send_query(b"\x00\x00 refused").unwrap();
    let answered = client.send_query(b"\x00\x00 answered").unwrap();
    pump(client.conn_mut(), &mut server);
    assert_eq!(server.take_stream_requests().len(), 2);

    server.reset_stream(refused, UNSPECIFIED_ERROR).unwrap();
    server
        .send_dns_message(answered, b"\x00\x00 answer")
        .unwrap();
    pump(client.conn_mut(), &mut server);
    let mut ended = client.take_responses();
    ended.sort_by_key(|(id, _)| *id);
    assert_eq!(
        ended,
        [
            (refused, DoqResponse::Unanswered),
            (answered, DoqResponse::Dns(b"\x00\x00 answer".to_vec()))
        ]
    );
    assert!(!client.conn().is_closed());
}

#[test]
/// The server learns it need not answer, and an answer already on its way is not reported.
fn a_cancelled_query_asks_the_server_to_stop_and_gives_no_result() {
    let (client, mut server) = established_doq_pair();
    let mut client = DoqClient::new(client);
    let cancelled = client.send_query(b"\x00\x00 cancelled").unwrap();
    let late = client.send_query(b"\x00\x00 late").unwrap();
    pump(client.conn_mut(), &mut server);
    assert_eq!(server.take_stream_requests().len(), 2);

    server
        .send_dns_message(late, b"\x00\x00 late answer")
        .unwrap();
    client.cancel(cancelled);
    client.cancel(late);
    pump(client.conn_mut(), &mut server);
    assert_eq!(
        server.send_dns_message(cancelled, b"\x00\x00 answer"),
        Err(QuicError::StreamClosed),
        "서버가 취소를 받지 못했습니다"
    );
    assert_eq!(client.take_responses(), []);
}

#[test]
/// A query cancelled before it went out never reaches the server; its stream is reset instead.
fn a_query_cancelled_before_it_is_sent_never_reaches_the_server() {
    let (client, mut server) = established_doq_pair();
    let mut client = DoqClient::new(client);
    let cancelled = client.send_query(b"\x00\x00 cancelled").unwrap();
    client.cancel(cancelled);
    pump(client.conn_mut(), &mut server);
    assert_eq!(server.take_stream_requests(), []);
    assert_eq!(server.take_resets(), [(cancelled, REQUEST_CANCELLED)]);
}

#[test]
fn only_a_message_two_bytes_can_measure_gets_a_length() {
    assert_eq!(message(&[]), None);
    assert_eq!(message(&[7]).as_deref(), Some(&[0, 1, 7][..]));
    let longest = message(&[7; u16::MAX as usize]).unwrap();
    assert_eq!(longest.len(), 2 + usize::from(u16::MAX));
    assert_eq!(longest[..3], [0xFF, 0xFF, 7]);
    assert_eq!(message(&[0; u16::MAX as usize + 1]), None);
}
