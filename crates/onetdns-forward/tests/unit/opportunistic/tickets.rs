use super::*;

const SERVER: ([u8; 4], u16) = ([192, 0, 2, 1], 853);

/// A ticket of `len` bytes, all of them `byte`, given now.
fn ticket(byte: u8, len: usize) -> TlsSession {
    TlsSession {
        server_name: String::new(),
        suite: 0,
        psk: Vec::new(),
        ticket: vec![byte; len],
        lifetime_secs: 3600,
        age_add: 0,
        max_early_data: 0,
        alpn: None,
        server_transport_params: Vec::new(),
        obtained_at_ms: onetdns_core::unix_now_ms(),
    }
}

fn taken(tickets: &mut Tickets) -> Option<u8> {
    let now = onetdns_core::unix_now_ms();
    let taken = tickets.take(SERVER.into(), now)?;
    Some(taken.ticket[0])
}

#[test]
fn a_server_has_a_ticket_for_each_connection_it_had_at_once() {
    let mut tickets = Tickets::new(1 << 20);
    for (byte, replaces) in [(1, false), (2, false), (3, true), (4, false)] {
        tickets.keep(SERVER.into(), ticket(byte, 8), replaces);
    }
    for expected in [Some(4), Some(3), Some(1), None] {
        assert_eq!(taken(&mut tickets), expected);
    }
    assert_eq!(tickets.0.len(), 0);
}

#[test]
fn a_ticket_waits_for_a_doq_connection() {
    let server = ([192, 0, 2, 77], 853).into();
    keep(server, ticket(1, 8), false);
    assert!(client_config(server, Encryption::Dot).session.is_none());
    assert!(client_config(server, Encryption::Doq).session.is_some());
}

#[test]
fn a_ticket_past_its_lifetime_is_not_used() {
    let mut tickets = Tickets::new(1 << 20);
    tickets.keep(SERVER.into(), ticket(1, 8), false);
    let mut stale = ticket(2, 8);
    stale.lifetime_secs = 0;
    tickets.keep(SERVER.into(), stale, false);
    assert_eq!(taken(&mut tickets), Some(1));
    assert_eq!(taken(&mut tickets), None);
}

#[test]
fn tickets_hold_no_more_than_their_bytes() {
    let bytes = 4 << 20;
    let mut tickets = Tickets::new(bytes);
    let largest = ticket(0, usize::from(u16::MAX));
    let servers = u8::try_from(bytes / largest.footprint()).unwrap();
    for server in 0..servers {
        for _ in 0..2 {
            tickets.keep(([192, 0, 2, server], 853).into(), largest.clone(), false);
        }
    }
    let held: usize = tickets
        .0
        .iter()
        .flat_map(|(_, stack)| stack)
        .map(TlsSession::footprint)
        .sum();
    assert!(held > 0, "티켓을 하나도 쥐지 않았습니다");
    assert!(
        held <= bytes,
        "티켓이 받은 바이트보다 많이 쥐었습니다: {held} > {bytes}"
    );
}

#[test]
fn tickets_take_their_part() {
    let lightest = Tickets::PLACE + size_of::<TlsSession>();
    assert_eq!(
        table().0.cap(),
        server_table_bytes() / lightest,
        "티켓이 제 몫을 쓰지 않습니다"
    );
}
