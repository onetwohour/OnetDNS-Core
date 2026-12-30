use super::*;
use crate::generation::handoff::testing::stream_pair;
use std::net::{TcpListener, UdpSocket};

fn hex(text: &str) -> Vec<u8> {
    let text: String = text.split_whitespace().collect();
    onetdns_core::from_hex(&text).unwrap()
}

fn frame(kind: u8, payload: &str, fds: Vec<Passed>) -> Frame {
    Frame {
        kind,
        payload: Zeroizing::new(hex(payload)),
        fds,
    }
}

/// What a release before `Carried::guesses` sent.
const OLDER_RELEASED_BYTES: &str = "01 00000002 0102  01 00000002 7b7d  00  01 00000001 5b";
const RELEASED_BYTES: &str =
    "01 00000002 0102  01 00000002 7b7d  00  01 00000001 5b  01 00000002 7b7d";

fn sockets_bytes() -> String {
    format!(
        "00000002
             00 00 04 7f000001 0035
             06 01 06 {} 1f40 00000000 00000003
             00000001 04 c0000201 0d05 {}
             01 {} 00 00 01 {}",
        "00".repeat(15) + "01",
        "11".repeat(32),
        "22".repeat(32),
        "33".repeat(32),
    )
}

fn sockets_frame() -> Frame {
    let udp = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    frame(SOCKETS, &sockets_bytes(), vec![udp.into(), tcp.into()])
}

#[test]
/// A change to these bytes is a change to the handoff protocol.
fn the_messages_read_and_write_fixed_bytes() {
    for (kind, message) in [
        (2, FromSuccessor::Request),
        (3, FromSuccessor::Reading),
        (4, FromSuccessor::Ready),
    ] {
        assert_eq!(
            FromSuccessor::decode(frame(kind, "", Vec::new())).unwrap(),
            message
        );
        let written = message.encode();
        assert_eq!((written.kind, written.payload.len()), (kind, 0));
    }

    for (kind, fixed) in [
        (RELEASED, frame(RELEASED, RELEASED_BYTES, Vec::new())),
        (SOCKETS, sockets_frame()),
    ] {
        let bytes = fixed.payload.to_vec();
        let fds = fixed.fds.len();
        let written = FromPredecessor::decode(fixed).unwrap().encode();
        assert_eq!(
            (written.kind, written.payload.to_vec(), written.fds.len()),
            (kind, bytes, fds)
        );
    }

    let released = frame(RELEASED, RELEASED_BYTES, Vec::new());
    let Ok(FromPredecessor::Released(carried)) = FromPredecessor::decode(released) else {
        panic!("not a release");
    };
    assert_eq!(carried.stats, Some(vec![1, 2]));
    assert_eq!(carried.upstreams.as_deref(), Some("{}"));
    assert_eq!(carried.sessions, None);
    assert_eq!(carried.jobs.as_deref(), Some("["));
    assert_eq!(carried.guesses.as_deref(), Some(&b"{}"[..]));

    let Ok(FromPredecessor::Sockets(mut pool)) = FromPredecessor::decode(sockets_frame()) else {
        panic!("not sockets");
    };
    assert_eq!(
        pool.take_udp(SocketRole::Do53, "127.0.0.1:53".parse().unwrap())
            .len(),
        1
    );
    let v6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 8000, 0, 3));
    assert_eq!(pool.take_tcp(SocketRole::Control, v6).len(), 1);
    assert!(pool.is_empty());
    assert_eq!(
        *pool
            .take_dnscrypt_key("192.0.2.1:3333".parse().unwrap())
            .unwrap(),
        [0x11; 32]
    );
    let [dot, doh, doq, doh3] = pool
        .take_ticket_keys()
        .each()
        .map(|key| key.map(|key| **key));
    assert_eq!(
        (dot, doh, doq, doh3),
        (Some([0x22; 32]), None, None, Some([0x33; 32]))
    );
}

#[test]
/// The releases on both sides of an update differ, so each must read the other's states.
fn a_release_reads_the_states_an_older_or_a_later_one_carries() {
    let read = |payload: &str| {
        let Ok(FromPredecessor::Released(carried)) =
            FromPredecessor::decode(frame(RELEASED, payload, Vec::new()))
        else {
            panic!("{payload} 를 읽지 못했습니다");
        };
        carried
    };
    let older = read(OLDER_RELEASED_BYTES);
    assert_eq!(
        older.guesses, None,
        "넘기지 않은 상태는 없는 것으로 읽어야 합니다"
    );
    assert_eq!(
        (older.stats, older.jobs.as_deref()),
        (Some(vec![1, 2]), Some("["))
    );
    let later = read(&format!("{RELEASED_BYTES}  01 00000003 010203  00"));
    assert_eq!(
        later.guesses.as_deref(),
        Some(&b"{}"[..]),
        "모르는 상태는 건너뛰고 아는 상태는 읽어야 합니다"
    );
}

#[test]
/// A release adds values at the end of a message and sockets in new roles, so the number
/// changes only for what a reader must not skip.
fn a_release_skips_what_a_later_one_adds_to_a_message() {
    assert_eq!(
        FromSuccessor::decode(frame(READY, "01 00000001 aa  00", Vec::new())).unwrap(),
        FromSuccessor::Ready
    );
    let later = sockets_bytes()
        .replacen("00000002", "00000003", 1)
        .replacen(
            "00000001 04 c0000201",
            "07 00 04 7f000001 0036  00000001 04 c0000201",
            1,
        )
        + "  01 00000002 abcd  00";
    let fds = vec![
        onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap().into(),
        TcpListener::bind("127.0.0.1:0").unwrap().into(),
        onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap().into(),
    ];
    let Ok(FromPredecessor::Sockets(mut pool)) =
        FromPredecessor::decode(frame(SOCKETS, &later, fds))
    else {
        panic!("이후 릴리스의 소켓 목록을 읽지 못했습니다");
    };
    assert_eq!(
        pool.take_udp(SocketRole::Do53, "127.0.0.1:53".parse().unwrap())
            .len(),
        1
    );
    let v6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 8000, 0, 3));
    assert_eq!(pool.take_tcp(SocketRole::Control, v6).len(), 1);
    assert!(pool.is_empty(), "모르는 역할의 소켓은 닫아야 합니다");
    assert!(pool
        .take_dnscrypt_key("192.0.2.1:3333".parse().unwrap())
        .is_some());
}

#[test]
fn messages_off_the_format_are_unreadable() {
    let udp = || -> Passed { onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap().into() };
    let entry = "00000001 00 00 04 7f000001 0035 00000000 00 00 00 00";
    let cases = [
        ("presence on a step not 0 or 1", frame(2, "02", Vec::new())),
        ("unknown kind", frame(9, "", Vec::new())),
        ("short", frame(6, "01 00000002 01", Vec::new())),
        (
            "a later state cut short",
            frame(6, "00 00 00 00 00 01 00000002 01", Vec::new()),
        ),
        ("presence not 0 or 1", frame(6, "02 00 00 00", Vec::new())),
        (
            "a later state's presence not 0 or 1",
            frame(6, "00 00 00 00 00 02", Vec::new()),
        ),
        (
            "text not UTF-8",
            frame(6, "00 01 00000001 ff 00 00", Vec::new()),
        ),
        (
            "descriptor on a release",
            frame(6, "00 00 00 00", vec![udp()]),
        ),
        ("fewer descriptors", frame(5, entry, Vec::new())),
        (
            "TCP entry on a UDP socket",
            frame(5, &entry.replacen("00 00 04", "00 01 04", 1), vec![udp()]),
        ),
        (
            "unknown family",
            frame(5, &entry.replacen("00 00 04", "00 00 05", 1), vec![udp()]),
        ),
    ];
    for (case, frame) in cases {
        let decoded = if frame.kind <= READY {
            FromSuccessor::decode(frame).map(|_| ())
        } else {
            FromPredecessor::decode(frame).map(|_| ())
        };
        assert_eq!(decoded, Err(LinkError::Unreadable), "{case}");
    }
}

#[test]
fn a_frame_there_is_no_memory_for_is_refused_by_its_header() {
    let most = max_frame();
    assert!(fits(most, 0));
    assert!(!fits(most, 1), "소켓이 쓸 메모리를 세지 않았습니다");
    assert!(!fits(most.saturating_add(1), 0));
    let (a, b) = stream_pair();
    sys::write_frame(&a, &[[RELEASED; 1].as_slice(), &[0xff; 8]].concat(), &[]).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    assert!(matches!(
        recv(&b, deadline, &|| false),
        Err(LinkError::Unreadable)
    ));
}

#[test]
/// A frame the peer sent before closing is read after the close too.
fn a_frame_sent_before_the_peer_closed_still_arrives() {
    let (a, b) = stream_pair();
    let mut sent = Frame::new(RELEASED);
    sent.fds
        .push(onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap().into());
    send(&a, &sent).unwrap();
    drop(a);
    let deadline = Instant::now() + Duration::from_secs(5);
    let got = recv(&b, deadline, &|| false).unwrap();
    assert_eq!((got.kind, got.fds.len()), (RELEASED, 1));
    assert!(matches!(
        recv(&b, deadline, &|| false),
        Err(LinkError::Gone)
    ));
}

#[test]
/// Sockets beyond what one sendmsg may carry still arrive with their frame, and the next frame
/// keeps its own.
fn many_descriptors_arrive_with_their_frame() {
    let (a, b) = stream_pair();
    let sockets: Vec<UdpSocket> = (0..300)
        .map(|_| onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap())
        .collect();
    let ports: Vec<u16> = sockets
        .iter()
        .map(|socket| socket.local_addr().unwrap().port())
        .collect();
    let mut first = Frame::new(SOCKETS);
    first.payload = Zeroizing::new(vec![7; 1000]);
    first.fds = sockets.into_iter().map(Passed::from).collect();
    let mut second = Frame::new(RELEASED);
    second
        .fds
        .push(onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap().into());
    let sender = std::thread::spawn(move || {
        send(&a, &first).unwrap();
        send(&a, &second).unwrap();
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    let got = recv(&b, deadline, &|| false).unwrap();
    assert_eq!(*got.payload, vec![7; 1000]);
    let got_ports: Vec<u16> = got
        .fds
        .into_iter()
        .map(|fd| UdpSocket::from(fd).local_addr().unwrap().port())
        .collect();
    assert_eq!(got_ports, ports);
    assert_eq!(recv(&b, deadline, &|| false).unwrap().fds.len(), 1);
    sender.join().unwrap();
}

#[test]
fn a_closed_peer_and_a_missing_reply_are_told_apart() {
    let (a, b) = stream_pair();
    let soon = Instant::now() + Duration::from_millis(50);
    assert!(matches!(
        recv(&b, soon, &|| false),
        Err(LinkError::TimedOut)
    ));
    let later = Instant::now() + Duration::from_secs(10);
    assert!(matches!(recv(&b, later, &|| true), Err(LinkError::Aborted)));
    drop(a);
    assert!(matches!(recv(&b, later, &|| false), Err(LinkError::Gone)));
}

#[test]
fn the_successor_learns_the_key_only_under_the_same_protocol() {
    let (a, b) = stream_pair();
    let deadline = Instant::now() + Duration::from_secs(10);
    introduce(&a, &[5; 32]).unwrap();
    assert_eq!(*introduced(&b, deadline).unwrap(), [5; 32]);

    let fixed = frame(HELLO, &format!("00000001 {}", "05".repeat(32)), Vec::new());
    send(&a, &fixed).unwrap();
    assert_eq!(*introduced(&b, deadline).unwrap(), [5; 32]);

    let other = frame(HELLO, &format!("00000002 {}", "05".repeat(32)), Vec::new());
    send(&a, &other).unwrap();
    assert!(matches!(
        introduced(&b, deadline),
        Err(LinkError::Unreadable)
    ));
}
