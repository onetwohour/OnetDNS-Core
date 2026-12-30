use super::{free_id, unqueue};

#[test]
fn dot_ids_count_up_past_those_in_flight_and_wrap() {
    assert_eq!(free_id(7, |_| false), Some(7));
    assert_eq!(free_id(7, |id| id == 7 || id == 8), Some(9));
    assert_eq!(free_id(u16::MAX, |id| id == u16::MAX), Some(0));
}

#[test]
fn a_dot_connection_with_every_id_in_flight_takes_no_more_queries() {
    assert_eq!(free_id(7, |_| true), None);
}

#[test]
/// A DoT query given up while the connection is made is dropped whole, and the others stay.
fn a_query_given_up_before_it_is_sealed_never_goes() {
    let framed = |id: u16, rest: &[u8]| {
        let len = u16::try_from(2 + rest.len()).unwrap();
        [&len.to_be_bytes()[..], &id.to_be_bytes()[..], rest].concat()
    };
    let mut queued = [framed(1, b"first"), framed(2, b"second"), framed(3, b"x")].concat();
    unqueue(&mut queued, 2);
    assert_eq!(queued, [framed(1, b"first"), framed(3, b"x")].concat());
    unqueue(&mut queued, 9);
    assert_eq!(queued, [framed(1, b"first"), framed(3, b"x")].concat());
}
