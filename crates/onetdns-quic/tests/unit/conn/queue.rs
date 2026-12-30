use std::collections::BTreeMap;

use onetdns_core::test_alloc;

use super::*;

impl FrameQueue {
    pub(crate) fn len(&self) -> usize {
        self.frames.len()
    }

    pub(crate) fn iter(&self) -> std::collections::vec_deque::Iter<'_, OutFrame> {
        self.frames.iter()
    }
}

impl SentPackets {
    pub(crate) fn len(&self) -> usize {
        self.live
    }

    /// Oldest first.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &SentPacket> {
        self.slots.iter().filter_map(Slot::live)
    }

    /// The frames `packet` would resend.
    fn frames_of(&self, packet: &SentPacket) -> impl Iterator<Item = &OutFrame> {
        self.frames.range(self.at(&packet.frames)).flatten()
    }

    /// The frames all listed packets would resend, oldest first.
    pub(crate) fn kept(&self) -> impl Iterator<Item = &OutFrame> {
        self.frames.iter().flatten()
    }

    pub(crate) fn push_with(
        &mut self,
        pn: u64,
        time_ms: u64,
        size: u64,
        frames: impl IntoIterator<Item = OutFrame>,
    ) {
        frames.into_iter().for_each(|frame| self.keep(frame));
        self.push(pn, time_ms, size);
    }
}

fn crypto(offset: u64, len: usize) -> Frame {
    Frame::Crypto {
        offset,
        data: vec![0; len],
    }
}

fn send(sent: &mut SentPackets, pn: u64, frames: Vec<Frame>) {
    sent.push_with(pn, pn, 100 + pn, frames.into_iter().map(OutFrame::from));
}

fn offset(frame: &OutFrame) -> u64 {
    match frame {
        OutFrame::Frame(Frame::Crypto { offset, .. }) => *offset,
        other => panic!("{other:?}"),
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
fn a_packet_allocates_nothing_once_the_list_has_room() {
    let mut sent = SentPackets::default();
    let round = |sent: &mut SentPackets, pn| {
        sent.push_with(pn, pn, 100, [Frame::MaxData(pn).into()]);
        sent.remove_range(pn, pn, |_, frames| assert_eq!(frames.count(), 1));
    };
    round(&mut sent, 0);
    assert_eq!(test_alloc::peak(|| round(&mut sent, 1)), 0);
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
/// Whatever order packets are acknowledged, lost and probed in, the list holds the rest in order
/// with their own frames, the totals match them, no hole stays at either end, and the room left
/// behind is given back.
fn acknowledged_lost_and_probed_packets_leave_in_any_order() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = |bound: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % bound
    };
    let mut sent = SentPackets::default();
    // Each packet's size and the data of its one frame, 0 once a probe moved the frame.
    let mut model: BTreeMap<u64, (u64, usize)> = BTreeMap::new();
    let carried = |pn, len| if len > 0 { vec![pn] } else { Vec::new() };
    let mut next = 0u64;
    for _ in 0..4000 {
        let mut removed: Vec<(u64, Vec<u64>)> = Vec::new();
        let gone: Vec<u64> = match random(5) {
            0 | 1 => {
                let len = 1 + usize::try_from(random(50)).unwrap();
                send(&mut sent, next, vec![crypto(next, len)]);
                model.insert(next, (100 + next, len));
                next += 1 + random(3);
                Vec::new()
            }
            2 => {
                let low = random(next + 1);
                let high = low + random(8);
                sent.remove_range(low, high, |packet, frames| {
                    removed.push((packet.pn, frames.map(|frame| offset(&frame)).collect()));
                });
                model.range(low..=high).map(|(&pn, _)| pn).collect()
            }
            3 => {
                let largest = random(next + 1);
                sent.remove_lost(
                    largest,
                    |packet| packet.pn % 3 == 0,
                    |packet, frames| {
                        removed.push((packet.pn, frames.map(|frame| offset(&frame)).collect()));
                    },
                );
                model
                    .range(..=largest)
                    .map(|(&pn, _)| pn)
                    .filter(|pn| pn % 3 == 0)
                    .collect()
            }
            _ => {
                let probes = random(3);
                let mut taken = 0;
                let mut moved = FrameQueue::default();
                sent.requeue_oldest(
                    &mut moved,
                    |_| {
                        taken += 1;
                        taken <= probes
                    },
                    |_| true,
                );
                let mut expected = Vec::new();
                for (&pn, packet) in model.iter_mut().filter(|(_, packet)| packet.1 > 0) {
                    if expected.len() as u64 == probes {
                        break;
                    }
                    expected.push(pn);
                    packet.1 = 0;
                }
                assert_eq!(moved.iter().map(offset).collect::<Vec<_>>(), expected);
                Vec::new()
            }
        };
        let gone: Vec<(u64, Vec<u64>)> = gone
            .into_iter()
            .map(|pn| (pn, carried(pn, model.remove(&pn).unwrap().1)))
            .collect();
        assert_eq!(removed, gone);
        assert_eq!(
            sent.iter()
                .map(|packet| (packet.pn, sent.frames_of(packet).map(offset).collect()))
                .collect::<Vec<_>>(),
            model
                .iter()
                .map(|(&pn, &(_, len))| (pn, carried(pn, len)))
                .collect::<Vec<_>>()
        );
        assert_eq!(sent.len(), model.len());
        assert_eq!(sent.in_flight(), model.values().map(|p| p.0).sum::<u64>());
        assert_eq!(sent.heap, model.values().map(|p| p.1).sum::<usize>());
        assert!(!matches!(sent.slots.front(), Some(Slot::Gone(_))));
        assert!(!matches!(sent.slots.back(), Some(Slot::Gone(_))));
        assert!(!matches!(sent.frames.front(), Some(None)));
        assert!(
            sent.slots.capacity() <= 4 * sent.slots.len().max(2)
                && sent.frames.capacity() <= 4 * sent.frames.len().max(2),
            "패킷이 빠진 만큼 목록을 줄이지 않았습니다"
        );
    }
}

#[test]
/// A list that grew while many packets were in flight gives the room back once they are gone.
fn the_list_gives_back_its_room_after_a_peak() {
    let mut sent = SentPackets::default();
    for pn in 0..64 {
        send(&mut sent, pn, vec![crypto(pn, 10)]);
    }
    sent.remove_range(0, 62, |_, _| {});
    assert_eq!(sent.len(), 1);
    assert!(
        sent.slots.capacity() <= 4 * 2 && sent.frames.capacity() <= 4 * 2,
        "패킷이 빠진 만큼 목록을 줄이지 않았습니다: {} {}",
        sent.slots.capacity(),
        sent.frames.capacity()
    );
}

#[test]
/// A packet carrying one frame keeps a slot and a frame's place, what
/// [`SentPackets::ONE_RANGE_BYTES`] counts for it.
fn a_packet_of_one_frame_keeps_one_range() {
    let mut sent = SentPackets::default();
    for pn in 0..5 {
        send(&mut sent, pn, vec![Frame::Ping]);
    }
    sent.slots.shrink_to_fit();
    sent.frames.shrink_to_fit();
    assert_eq!(sent.retained_bytes(), 5 * SentPackets::ONE_RANGE_BYTES);
}

#[test]
fn only_an_empty_list_gives_back_its_room() {
    let mut sent = SentPackets::default();
    send(&mut sent, 0, vec![crypto(0, 10)]);
    sent.rest();
    assert!(!sent.is_empty());
    sent.remove_range(0, 0, |_, _| {});
    sent.rest();
    assert_eq!(sent.retained_bytes(), 0);
}

#[test]
fn a_probe_moves_the_oldest_frames_and_keeps_the_packets() {
    let mut sent = SentPackets::default();
    for pn in 0..4 {
        send(&mut sent, pn, vec![crypto(pn, 10)]);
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
    let ids = |rtx: &FrameQueue| rtx.iter().map(offset).collect::<Vec<_>>();
    assert_eq!(ids(&rtx), [0, 1]);
    assert_eq!(sent.len(), 4);
    assert_eq!(sent.in_flight(), in_flight);
    assert_eq!(sent.heap, 2 * 10);

    sent.requeue_oldest(&mut rtx, |_| true, keep);
    assert_eq!(ids(&rtx), [0, 1, 2, 3], "옮긴 패킷은 건너뛴다");
    assert_eq!(sent.heap, 0);
    assert_eq!(rtx.heap, 4 * 10);

    let mut sent = SentPackets::default();
    send(&mut sent, 0, vec![crypto(0, 10), Frame::Ping]);
    let mut rtx = FrameQueue::default();
    let ping = OutFrame::Frame(Frame::Ping);
    sent.requeue_oldest(&mut rtx, |_| true, |frame| *frame == ping);
    assert_eq!(rtx.iter().collect::<Vec<_>>(), [&ping]);
    assert_eq!(sent.heap, 0);
}
