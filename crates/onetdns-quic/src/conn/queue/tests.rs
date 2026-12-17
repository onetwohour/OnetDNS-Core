use std::collections::BTreeMap;

use super::*;

fn stream(id: u64, len: usize) -> Frame {
    Frame::Stream {
        id,
        offset: 0,
        fin: false,
        data: vec![0; len],
    }
}

fn packet(pn: u64, frames: Vec<Frame>) -> SentPacket {
    SentPacket {
        pn,
        time_ms: pn,
        size: 100 + pn,
        frames,
    }
}

fn pending_send(id: u64, len: usize, copies: usize) -> PendingStreamSend {
    PendingStreamSend {
        id,
        offset: 0,
        data: vec![0; len],
        cursor: 0,
        fin: true,
        copies,
    }
}

#[test]
fn frame_queue_counts_what_its_frames_own() {
    let mut queue = FrameQueue::default();
    queue.push(stream(1, 100));
    queue.push(Frame::MaxData(5));
    queue.push_front(stream(5, 30));
    let mut other: FrameQueue = [stream(9, 7), Frame::Ping].into_iter().collect();
    queue.append(&mut other);
    assert!(other.is_empty());
    assert_eq!(other.charged_bytes(), 0);
    assert_eq!(queue.charged_bytes(), 5 * size_of::<Frame>() + 137);

    assert!(matches!(
        queue.pop_front(),
        Some(Frame::Stream { id: 5, .. })
    ));
    assert_eq!(queue.charged_bytes(), 4 * size_of::<Frame>() + 107);
    queue.clear();
    assert_eq!(queue.charged_bytes(), 0);
    assert!(
        queue.retained_bytes() >= 5 * size_of::<Frame>(),
        "비운 큐의 용량은 남는다"
    );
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
    );
}

#[test]
/// Whatever order packets are acknowledged and lost in, the list holds the rest in order, the
/// totals match them, and no hole stays at either end.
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
                sent.push(packet(next, vec![stream(next, len)]));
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
    }
}

#[test]
fn a_probe_moves_the_oldest_frames_and_keeps_the_packets() {
    let mut sent = SentPackets::default();
    for pn in 0..4 {
        sent.push(packet(pn, vec![stream(pn, 10)]));
    }
    let in_flight = sent.in_flight();
    let mut rtx = FrameQueue::default();
    let mut taken = 0;
    let keep = |_: &Frame| true;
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
                Frame::Stream { id, .. } => Some(*id),
                _ => None,
            })
            .collect()
    };
    assert_eq!(ids(&rtx), [0, 1]);
    assert_eq!(sent.len(), 4);
    assert_eq!(sent.in_flight(), in_flight);
    assert_eq!(sent.heap, 2 * (size_of::<Frame>() + 10));

    sent.requeue_oldest(&mut rtx, |_| true, keep);
    assert_eq!(ids(&rtx), [0, 1, 2, 3], "옮긴 패킷은 건너뛴다");
    assert_eq!(sent.heap, 0);
    assert_eq!(rtx.charged_bytes(), 4 * (size_of::<Frame>() + 10));

    let mut sent = SentPackets::default();
    sent.push(packet(0, vec![stream(0, 10), Frame::Ping]));
    let mut rtx = FrameQueue::default();
    sent.requeue_oldest(&mut rtx, |_| true, |frame| *frame == Frame::Ping);
    assert_eq!(rtx.iter().collect::<Vec<_>>(), [&Frame::Ping]);
    assert_eq!(sent.heap, 0);
}

#[test]
fn pending_sends_count_the_frames_their_data_will_become() {
    let entry = size_of::<PendingStreamSend>();
    let mut pending = PendingSends::default();
    pending.push_back(pending_send(0, 100, 1));
    pending.push_back(pending_send(4, 50, 2));
    assert_eq!(pending.charged_bytes(), 2 * entry + 150 + 100 + 100);

    let mut first = pending.pop_front().unwrap();
    first.cursor = 60;
    assert_eq!(first.charge(), entry + 100 + 40);
    pending.push_back(first);
    assert_eq!(pending.charged_bytes(), 2 * entry + 150 + 40 + 100);

    assert_eq!(pending.pop_front().map(|pending| pending.id), Some(4));
    assert_eq!(pending.charged_bytes(), entry + 100 + 40);
    assert_eq!(pending.front().map(|pending| pending.id), Some(0));
    pending.clear();
    assert_eq!(pending.charged_bytes(), 0);
}
