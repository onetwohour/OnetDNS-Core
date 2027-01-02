use crate::conn::testing::{
    cid, datagrams, deliver, doq_client, doq_server, packet_kinds, pump, server_cfg,
    stopped_at_the_limit, StoppedAtTheLimit,
};
use crate::conn::Connection;
use crate::params::TransportParams;
use crate::sizes::MAX_DATAGRAM;

fn bytes(datagrams: &[Vec<u8>]) -> usize {
    datagrams.iter().map(Vec::len).sum()
}

#[test]
fn an_unvalidated_address_gets_at_most_three_times_what_came_from_it() {
    let StoppedAtTheLimit {
        mut server,
        hello,
        flight,
        ..
    } = stopped_at_the_limit();
    let limit = 3 * bytes(&hello);
    let sent = bytes(&flight);
    assert!(
        (limit - MAX_DATAGRAM + 1..=limit).contains(&sent),
        "{limit} 바이트까지 보낼 수 있는데 {sent} 바이트를 보냈습니다"
    );

    let longer = [&hello[0][..], &[0; 100]].concat();
    server.recv_copy(&longer).unwrap();
    let more = bytes(&datagrams(&mut server));
    let limit = limit + 3 * longer.len();
    assert!(
        (limit - MAX_DATAGRAM + 1..=limit).contains(&(sent + more)),
        "더 온 만큼 보내지 않았습니다: {limit} 바이트 가운데 {} 바이트",
        sent + more
    );
}

#[test]
fn a_server_that_may_send_nothing_sets_no_probe_timer() {
    let StoppedAtTheLimit {
        mut server, hello, ..
    } = stopped_at_the_limit();
    let idle = server.idle_timeout_ms;
    assert_eq!(server.next_timeout_ms(), Some(idle));
    server.on_timeout(idle - 1);
    assert_eq!((server.pto_count, server.is_closed()), (0, false));

    server.set_now(idle - 1);
    server.recv_copy(&hello[0]).unwrap();
    let due = server.next_timeout_ms().unwrap();
    assert!(
        due < idle,
        "막혀 있는 동안 지난 PTO 가 걸리지 않았습니다: {due}"
    );
    server.on_timeout(idle - 1);
    assert_eq!(server.pto_count, 1);
    assert!(server.take_datagram().is_some());
}

#[test]
fn a_handshake_packet_validates_the_address() {
    for acknowledgment_lost in [false, true] {
        let StoppedAtTheLimit {
            mut client,
            mut server,
            flight,
            ..
        } = stopped_at_the_limit();
        deliver(&flight, &mut client);
        if acknowledgment_lost {
            client.flush();
            client.on_timeout(client.next_timeout_ms().unwrap());
        }
        let answer = datagrams(&mut client);
        let kinds = answer.iter().flat_map(|datagram| packet_kinds(datagram));
        assert!(kinds.collect::<Vec<_>>().contains(&"Handshake"));
        deliver(&answer, &mut server);
        assert!(server.is_address_validated());
        pump(&mut client, &mut server);
        assert!(server.is_handshake_complete() && client.is_handshake_confirmed());
    }
}

#[test]
fn only_a_retry_validates_the_address_beforehand() {
    let retried = TransportParams {
        retry_source_connection_id: Some(cid(b"RETRYCID")),
        ..TransportParams::server_defaults()
    };
    let after_retry =
        Connection::new_server(server_cfg(vec![b"doq".to_vec()]), b"SERVERID", retried);
    assert!(after_retry.is_address_validated());
    assert!(!doq_server().is_address_validated());
    assert!(doq_client().is_address_validated());
}

#[test]
fn a_close_waits_for_no_credit() {
    let mut stopped = stopped_at_the_limit().server;
    stopped.close(0, "bye");
    assert!(stopped.is_closed());
    assert!(
        stopped.take_datagram().is_none(),
        "한도를 다 쓴 서버가 종료를 보냈습니다"
    );

    let (mut client, mut server) = (doq_client(), doq_server());
    deliver(&datagrams(&mut client), &mut server);
    server.close(0, "bye");
    assert!(server.take_datagram().is_some());
}
