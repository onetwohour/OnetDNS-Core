use std::collections::BTreeMap;

use super::*;

fn crypto(offset: u64, len: usize) -> Frame {
    Frame::Crypto {
        offset,
        data: vec![0; len],
    }
}

fn packet(pn: u64, frames: Vec<Frame>) -> SentPacket {
    SentPacket {
        pn,
        time_ms: pn,
        size: 100 + pn,
        frames: frames.into_iter().map(OutFrame::from).collect(),
    }
}

#[test]
fn frame_queue_counts_what_its_frames_own() {
    let mut queue = FrameQueue::default();
    queue.push(crypto(1, 100));
    queue.push(Frame::MaxData(5));
    queue.push_front(crypto(5, 30).into());
    let range = StreamRange {
        id: 13,
        offset: 0,
        len: 50,
        fin: true,
    };
    let mut other: FrameQueue = [crypto(9, 7), Frame::Ping].into_iter().collect();
    other.push(range);
    queue.append(&mut other);
    assert!(other.is_empty());
    assert_eq!(other.heap, 0);
    assert_eq!(
        (queue.len(), queue.heap),
        (6, 137),
        "스트림 범위는 데이터를 쥐지 않는다"
    );

    assert!(matches!(
        queue.pop_front(),
        Some(OutFrame::Frame(Frame::Crypto { offset: 5, .. }))
    ));
    assert_eq!((queue.len(), queue.heap), (5, 107));
    queue.clear();
    assert_eq!(queue.heap, 0);
    assert!(
        queue.retained_bytes() >= 6 * size_of::<OutFrame>(),
        "비운 큐의 용량은 남는다"
    );
}

#[test]
fn a_packet_with_one_frame_to_resend_keeps_room_for_that_frame_alone() {
    let mut frames = Vec::new();
    keep_to_resend(&mut frames, Frame::Ping.into());
    assert_eq!(frames.capacity(), 1);
}

#[test]
fn a_newer_limit_replaces_the_queued_one_of_its_kind() {
    let mut queue = FrameQueue::default();
    for frame in [
        Frame::MaxData(1),
        Frame::MaxStreams { uni: false, max: 1 },
        Frame::MaxStreams { uni: true, max: 1 },
        Frame::MaxStreamData { id: 0, max: 1 },
        Frame::MaxStreamData { id: 4, max: 1 },
        Frame::PathResponse([1; 8]),
        Frame::MaxData(2),
        Frame::MaxStreams { uni: false, max: 2 },
        Frame::MaxStreamData { id: 4, max: 2 },
        Frame::PathResponse([2; 8]),
    ] {
        queue.supersede(frame);
    }
    assert_eq!(
        queue.iter().cloned().collect::<Vec<_>>(),
        [
            Frame::MaxData(2),
            Frame::MaxStreams { uni: false, max: 2 },
            Frame::MaxStreams { uni: true, max: 1 },
            Frame::MaxStreamData { id: 0, max: 1 },
            Frame::MaxStreamData { id: 4, max: 2 },
            Frame::PathResponse([2; 8]),
        ]
        .map(OutFrame::from)
    );
}

#[test]
/// Whatever order packets are acknowledged and lost in, the list holds the rest in order, the
/// totals match them, no hole stays at either end, and the room left behind is given back.
fn acknowledged_and_lost_packets_leave_in_any_order() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = |bound: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % bound
    };
    let mut sent = SentPackets::default();
    let mut model = BTreeMap::new();
    let mut next = 0u64;
    for _ in 0..4000 {
        let mut removed = Vec::new();
        let expected: Vec<u64> = match random(4) {
            0 | 1 => {
                let len = usize::try_from(random(50)).unwrap();
                sent.push(packet(next, vec![crypto(next, len)]));
                model.insert(next, 100 + next);
                next += 1 + random(3);
                Vec::new()
            }
            2 => {
                let low = random(next + 1);
                let high = low + random(8);
                sent.remove_range(low, high, |packet| removed.push(packet.pn));
                model.range(low..=high).map(|(&pn, _)| pn).collect()
            }
            _ => {
                let largest = random(next + 1);
                sent.remove_lost(
                    largest,
                    |packet| packet.pn % 3 == 0,
                    |packet| removed.push(packet.pn),
                );
                model
                    .range(..=largest)
                    .map(|(&pn, _)| pn)
                    .filter(|pn| pn % 3 == 0)
                    .collect()
            }
        };
        for pn in &expected {
            model.remove(pn);
        }
        assert_eq!(removed, expected);
        assert_eq!(
            sent.iter().map(|packet| packet.pn).collect::<Vec<_>>(),
            model.keys().copied().collect::<Vec<_>>()
        );
        assert_eq!(sent.len(), model.len());
        assert_eq!(sent.in_flight(), model.values().sum::<u64>());
        let heap: usize = sent
            .iter()
            .map(|packet| frames_heap(&packet.frames, packet.frames.capacity()))
            .sum();
        assert_eq!(sent.heap, heap);
        assert!(!matches!(sent.slots.front(), Some(Slot::Gone(_))));
        assert!(!matches!(sent.slots.back(), Some(Slot::Gone(_))));
        assert!(
            sent.slots.capacity() <= 4 * sent.slots.len().max(2),
            "패킷이 빠진 만큼 목록을 줄이지 않았습니다"
        );
    }
}

#[test]
/// A list that grew while many packets were in flight gives the room back once they are gone.
fn the_list_gives_back_its_room_after_a_peak() {
    let mut sent = SentPackets::default();
    for pn in 0..64 {
        sent.push(packet(pn, vec![crypto(pn, 10)]));
    }
    sent.remove_range(0, 62, |_| {});
    assert_eq!(sent.len(), 1);
    assert!(
        sent.slots.capacity() <= 4 * 2,
        "패킷이 빠진 만큼 목록을 줄이지 않았습니다: {}",
        sent.slots.capacity()
    );
}

#[test]
fn a_probe_moves_the_oldest_frames_and_keeps_the_packets() {
    let mut sent = SentPackets::default();
    for pn in 0..4 {
        sent.push(packet(pn, vec![crypto(pn, 10)]));
    }
    let in_flight = sent.in_flight();
    let mut rtx = FrameQueue::default();
    let mut taken = 0;
    let keep = |_: &OutFrame| true;
    sent.requeue_oldest(
        &mut rtx,
        |_| {
            taken += 1;
            taken <= 2
        },
        keep,
    );
    let ids = |rtx: &FrameQueue| -> Vec<u64> {
        rtx.iter()
            .filter_map(|frame| match frame {
                OutFrame::Frame(Frame::Crypto { offset, .. }) => Some(*offset),
                _ => None,
            })
            .collect()
    };
    assert_eq!(ids(&rtx), [0, 1]);
    assert_eq!(sent.len(), 4);
    assert_eq!(sent.in_flight(), in_flight);
    assert_eq!(sent.heap, 2 * (size_of::<OutFrame>() + 10));

    sent.requeue_oldest(&mut rtx, |_| true, keep);
    assert_eq!(ids(&rtx), [0, 1, 2, 3], "옮긴 패킷은 건너뛴다");
    assert_eq!(sent.heap, 0);
    assert_eq!(rtx.heap, 4 * 10);

    let mut sent = SentPackets::default();
    sent.push(packet(0, vec![crypto(0, 10), Frame::Ping]));
    let mut rtx = FrameQueue::default();
    let ping = OutFrame::Frame(Frame::Ping);
    sent.requeue_oldest(&mut rtx, |_| true, |frame| *frame == ping);
    assert_eq!(rtx.iter().collect::<Vec<_>>(), [&ping]);
    assert_eq!(sent.heap, 0);
}
