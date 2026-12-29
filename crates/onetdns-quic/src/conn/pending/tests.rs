use std::collections::HashMap;

use onetdns_core::test_alloc;

use super::*;

fn bytes(offset: u64, len: usize) -> Vec<u8> {
    (offset..offset + len as u64)
        .map(|at| (at % 251) as u8)
        .collect()
}

/// Takes every turn whole and returns the streams in the order they came.
fn drain(pending: &mut PendingSends) -> Vec<u64> {
    let mut order = Vec::new();
    while let Some(id) = pending.first_turn() {
        pending.take(id, usize::MAX);
        order.push(id);
    }
    order
}

/// The counters match the entries, and each entry is in exactly the place its turn says.
fn check(pending: &PendingSends) {
    let heap: usize = pending.streams.values().map(|p| p.data.capacity()).sum();
    assert_eq!(pending.heap, heap);
    let mut places: HashMap<u64, usize> = HashMap::new();
    for &id in &pending.turns {
        *places.entry(id).or_default() += 1;
    }
    for (&id, entry) in pending.streams.iter() {
        let in_turn = matches!(entry.turn, Turn::Queued | Turn::Gone);
        assert_eq!(
            places.remove(&id).unwrap_or(0),
            usize::from(in_turn),
            "{id}"
        );
        assert_eq!(
            pending.over_limit[kind(id)].contains(&id),
            entry.turn == Turn::Streams
        );
    }
    assert!(places.is_empty(), "항목 없는 차례가 남았다: {places:?}");
    let waiting = pending.streams.values().filter(|p| p.turn == Turn::Streams);
    assert_eq!(
        pending.over_limit.iter().map(BTreeSet::len).sum::<usize>(),
        waiting.count()
    );
}

#[test]
/// A stream framed in part keeps its turn, so only one stream at a time holds frames besides its
/// data, and each answer is whole as soon as it can be.
fn a_stream_keeps_its_turn_until_framed_and_a_whole_frame_takes_the_buffer() {
    let mut pending = PendingSends::default();
    pending.add(0, 0, bytes(0, 10), true);
    let answer = bytes(0, 3);
    let buffer = answer.as_ptr();
    pending.add(4, 0, answer, true);

    assert_eq!(pending.first_turn(), Some(0));
    assert_eq!(
        pending.take(0, 4),
        Some(Frame::Stream {
            id: 0,
            offset: 0,
            fin: false,
            data: bytes(0, 4),
        })
    );
    assert_eq!(
        pending.first_turn(),
        Some(0),
        "일부만 잘린 스트림이 차례를 넘겼습니다"
    );
    assert_eq!(
        pending.take(0, 100),
        Some(Frame::Stream {
            id: 0,
            offset: 4,
            fin: true,
            data: bytes(4, 6),
        })
    );
    assert_eq!(pending.first_turn(), Some(4));
    let Some(Frame::Stream { fin, data, .. }) = pending.take(4, 100) else {
        panic!("4번 스트림의 프레임이 나와야 한다");
    };
    assert!(fin);
    assert_eq!(
        data.as_ptr(),
        buffer,
        "한 프레임이 다 가져가면 버퍼를 옮긴다"
    );
    assert!(pending.is_empty());
    assert_eq!(pending.first_turn(), None);
    assert_eq!(pending.heap, 0);
}

#[test]
fn a_waiting_stream_takes_one_turn_per_raised_limit() {
    let mut pending = PendingSends::default();
    pending.add(0, 0, bytes(0, 5), false);
    pending.add(4, 0, bytes(0, 5), false);
    pending.wait_for_credit(0);
    pending.first_turn();
    pending.wait_for_credit(4);
    assert_eq!(pending.first_turn(), None);

    pending.credit_raised(4);
    pending.credit_raised(4);
    assert_eq!(pending.first_turn(), Some(4));
    pending.take(4, 2);
    assert_eq!(pending.first_turn(), Some(4));
    pending.wait_for_credit(4);
    assert_eq!(
        pending.first_turn(),
        None,
        "한 번 오른 한도에는 차례가 한 번만 돌아온다"
    );
    check(&pending);
}

#[test]
fn streams_over_the_limit_return_in_order_as_it_rises() {
    let mut pending = PendingSends::default();
    for id in [9, 1, 13, 5, 3] {
        pending.add(id, 0, bytes(0, 1), true);
    }
    while let Some(id) = pending.first_turn() {
        pending.wait_for_streams(id);
    }
    check(&pending);

    pending.streams_raised(false, 2);
    assert_eq!(drain(&mut pending), [1, 5]);
    pending.streams_raised(false, 4);
    assert_eq!(drain(&mut pending), [9, 13]);
    pending.streams_raised(true, 1);
    assert_eq!(drain(&mut pending), [3]);
    assert!(pending.is_empty());
}

#[test]
fn a_stopped_stream_frees_its_data_at_once() {
    let mut pending = PendingSends::default();
    for id in [0, 4, 8] {
        pending.add(id, 0, bytes(0, 100), true);
    }
    pending.wait_for_credit(0);
    pending.first_turn();
    pending.wait_for_streams(4);

    for id in [0, 4, 8] {
        pending.stop(id);
    }
    check(&pending);
    assert_eq!(
        (pending.len(), pending.heap),
        (1, 0),
        "차례를 기다리는 자리만 남는다"
    );
    assert_eq!(pending.first_turn(), None);
    assert!(pending.is_empty());
    pending.limits_changed(u64::MAX, u64::MAX);
    assert_eq!(pending.first_turn(), None);
}

#[test]
/// What the pending data holds is no more than it counts, also once streams that waited over the
/// limit or were given up there have left.
fn pending_sends_hold_no_more_than_they_count() {
    let mut counted = 0;
    let kept = test_alloc::kept(|| {
        let mut pending = PendingSends::default();
        for id in [1, 5, 9, 13, 3] {
            pending.add(id, 0, bytes(0, 100), true);
        }
        while let Some(id) = pending.first_turn() {
            pending.wait_for_streams(id);
        }
        pending.abandon(13, 7);
        pending.abandon(3, 8);
        pending.streams_raised(false, 4);
        assert_eq!(pending.take_abandoned(false, 4), Some((13, 7)));
        assert_eq!(pending.take_abandoned(true, 1), Some((3, 8)));
        assert_eq!(drain(&mut pending), [1, 5, 9]);
        counted = pending.retained_bytes();
        pending
    });
    assert!(
        kept <= counted,
        "보낼 데이터가 {kept}바이트를 쥐었는데 {counted}바이트로 셌습니다"
    );
}

#[test]
/// Whatever order data arrives, is framed, waits and is stopped in, the counters match the entries,
/// every stream's frames are contiguous and in order, and every byte of a stream not stopped is
/// framed once.
fn pending_data_comes_out_whole_in_any_order() {
    #[derive(Default)]
    struct Stream {
        queued: u64,
        framed: u64,
        sealed: bool,
        stopped: bool,
        finished: bool,
    }

    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut random = |bound: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % bound
    };
    let ids: Vec<u64> = (0..16).collect();
    let mut model: HashMap<u64, Stream> = ids.iter().map(|&id| (id, Stream::default())).collect();
    let mut pending = PendingSends::default();
    let frame_of = |pending: &mut PendingSends, model: &mut HashMap<u64, Stream>, len| {
        let id = pending.first_turn()?;
        let Some(Frame::Stream {
            id: framed_id,
            offset,
            fin,
            data,
        }) = pending.take(id, len)
        else {
            panic!("차례인 스트림은 프레임을 내야 한다");
        };
        let stream = model.get_mut(&id).unwrap();
        assert_eq!((framed_id, offset), (id, stream.framed));
        assert_eq!(data, bytes(offset, data.len()));
        stream.framed += data.len() as u64;
        assert_eq!(fin, stream.sealed && stream.framed == stream.queued);
        stream.finished |= fin;
        Some(id)
    };

    for _ in 0..20_000 {
        let id = ids[usize::try_from(random(16)).unwrap()];
        match random(8) {
            0 | 1 => {
                let stream = model.get_mut(&id).unwrap();
                if stream.sealed || stream.stopped {
                    continue;
                }
                let len = usize::try_from(random(40)).unwrap();
                let fin = len == 0 || random(4) == 0;
                pending.add(id, stream.queued, bytes(stream.queued, len), fin);
                stream.queued += len as u64;
                stream.sealed = fin;
            }
            2 | 3 => {
                let len = 1 + usize::try_from(random(30)).unwrap();
                frame_of(&mut pending, &mut model, len);
            }
            4 => {
                if let Some(first) = pending.first_turn() {
                    if random(2) == 0 {
                        pending.wait_for_credit(first);
                    } else {
                        pending.wait_for_streams(first);
                    }
                }
            }
            5 => pending.credit_raised(id),
            6 => pending.streams_raised(random(2) == 0, random(5)),
            _ => {
                if random(4) == 0 {
                    pending.stop(id);
                    let stream = model.get_mut(&id).unwrap();
                    stream.stopped = true;
                    stream.sealed = true;
                }
            }
        }
        check(&pending);
    }

    pending.limits_changed(u64::MAX, u64::MAX);
    while frame_of(&mut pending, &mut model, usize::MAX).is_some() {}
    assert!(pending.is_empty());
    assert_eq!(pending.heap, 0);
    for (id, stream) in model {
        if !stream.stopped {
            assert_eq!(stream.framed, stream.queued, "{id}번 스트림");
            assert_eq!(stream.finished, stream.sealed, "{id}번 스트림");
        }
    }
}
