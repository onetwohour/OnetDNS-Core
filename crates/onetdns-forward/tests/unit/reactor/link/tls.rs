use super::{free_id, unqueue, App, Protocol};
use crate::reply::Reply;
use crate::ForwardError;

fn framed(message: &[u8]) -> Vec<u8> {
    let len = u16::try_from(message.len()).unwrap();
    [&len.to_be_bytes()[..], message].concat()
}

/// The answers `app` finds in records that carry `parts`, each under its ID.
fn answers<'a>(
    app: &mut App,
    parts: impl IntoIterator<Item = &'a [u8]>,
) -> Result<Vec<(u64, Vec<u8>)>, ForwardError> {
    let (mut plain, mut found) = (Vec::new(), Vec::new());
    for part in parts {
        app.take(&mut plain, part, &mut |id, reply| {
            let Reply::Dns { message, .. } = reply else {
                panic!("DNS 답이 아닙니다");
            };
            found.push((id, message));
        })?;
    }
    assert!(plain.is_empty(), "온전한 답을 남겼습니다");
    Ok(found)
}

#[test]
fn a_dot_answer_arrives_once_whole_however_records_cut_it() {
    let messages = [&[0, 1, 7][..], &[0, 2], &[1, 0, 9, 9]];
    let wire = messages.map(framed).concat();
    let expected = [1, 2, 256].into_iter().zip(messages.map(<[u8]>::to_vec));
    let expected: Vec<(u64, Vec<u8>)> = expected.collect();
    for size in 1..=wire.len() {
        let found = answers(&mut App::of(Protocol::Dot), wire.chunks(size));
        assert_eq!(found, Ok(expected.clone()), "{size}바이트씩");
    }
}

#[test]
fn a_dot_answer_too_short_for_an_id_ends_the_connection() {
    let wire = framed(&[7]);
    let found = answers(&mut App::of(Protocol::Dot), [&wire[..]]);
    assert_eq!(found, Err(ForwardError::BadResponse));
}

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
    let queries = [&[0, 1, 7, 7][..], &[0, 2, 8], &[0, 3]].map(framed);
    let mut queued = queries.concat();
    let left = [&queries[0][..], &queries[2]].concat();
    unqueue(&mut queued, 2);
    assert_eq!(queued, left);
    unqueue(&mut queued, 9);
    assert_eq!(queued, left);
}
