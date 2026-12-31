use super::*;
use crate::conn::recovery::ack_ranges;

#[test]
fn packet_number_window_accepts_reordering_once_and_drops_stale_packets() {
    let mut space = SpaceState::default();
    assert!(space.accept_packet_number(10, 0));
    assert!(space.accept_packet_number(8, 0));
    assert!(!space.accept_packet_number(8, 0));
    assert!(space.accept_packet_number(200, 0));
    assert!(space.accept_packet_number(199, 0));
    assert!(!space.accept_packet_number(10, 0));
}

#[test]
fn the_replay_window_holds_128_numbers() {
    let mut space = SpaceState::default();
    assert!(space.accept_packet_number(200, 0));
    assert!(space.accept_packet_number(73, 0));
    assert!(!space.accept_packet_number(73, 0));
    assert!(!space.accept_packet_number(72, 0));

    assert!(space.accept_packet_number(328, 0));
    assert!(space.accept_packet_number(201, 0));
    assert!(!space.accept_packet_number(200, 0));
}

#[test]
fn ack_build_encodes_disjoint_received_ranges() {
    let mut space = SpaceState::default();
    assert_eq!(space.ack(0), None);
    for pn in [9, 1, 5, 2, 8] {
        assert!(space.accept_packet_number(pn, 0));
    }

    let Some(Frame::Ack {
        largest,
        first_range,
        ranges,
        ..
    }) = space.ack(0)
    else {
        panic!("ACK frame expected");
    };
    assert_eq!((largest, first_range), (9, 1));
    assert_eq!(ranges, vec![(1, 0), (1, 1)]);
    assert_eq!(
        ack_ranges(largest, first_range, &ranges).map(Iterator::collect::<Vec<_>>),
        Some(vec![(8, 9), (5, 5), (1, 2)])
    );
}

#[test]
fn an_ack_that_does_not_fit_stays_owed() {
    let mut space = SpaceState::default();
    assert!(space.accept_packet_number(7, 0));
    space.owe_ack(7, 0, 0);
    let need = frame::encoded_len(&space.ack(0).unwrap());
    let mut buf = Vec::new();
    space.append_ack(&mut buf, 0, need - 1);
    assert!(
        buf.is_empty() && space.ack_pending,
        "들어가지 않는 ACK 를 버렸습니다"
    );
    space.append_ack(&mut buf, 0, need);
    assert!(buf.len() == need && !space.ack_pending);
}

#[test]
fn a_discarded_space_takes_its_state_along_and_never_returns() {
    let mut spaces = Spaces::new();
    let whole = spaces.retained_bytes();
    spaces.get_mut(HANDSHAKE).unwrap().next_pn = 3;
    assert_eq!(spaces.iter().count(), 3);

    let dropped = spaces.discard(HANDSHAKE);
    assert_eq!(dropped.map(|state| state.next_pn), Some(3));
    assert!(spaces.get(HANDSHAKE).is_none() && spaces.get_mut(HANDSHAKE).is_none());
    assert!(spaces.discard(HANDSHAKE).is_none());
    assert!(spaces.get(INITIAL).is_some() && spaces.get(APP).is_some());
    assert_eq!(spaces.iter_mut().count(), 2);
    assert_eq!(whole - spaces.retained_bytes(), size_of::<SpaceState>());
}

#[test]
fn the_ack_of_a_first_packet_waits_unless_one_before_it_is_missing() {
    let (now, delay) = (5, 9);
    for (first, due) in [(0, now + delay), (1, now)] {
        let mut space = SpaceState::default();
        assert!(space.accept_packet_number(first, now));
        space.owe_ack(first, now, delay);
        assert_eq!(space.ack_by_ms(), Some(due), "{first}");
    }
}
