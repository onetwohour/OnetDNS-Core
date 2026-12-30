use std::collections::HashMap;

use onetdns_core::test_alloc;

use super::*;
use crate::frame::Frame;

impl SendStreams {
    pub(crate) fn len(&self) -> usize {
        self.streams.len()
    }
}

fn bytes(offset: u64, len: usize) -> Vec<u8> {
    (offset..offset + len as u64)
        .map(|at| (at % 251) as u8)
        .collect()
}

fn first(streams: &mut SendStreams) -> Option<u64> {
    streams.first_turn().map(|next| next.id)
}

/// Sends up to `len` bytes of the stream whose turn it is, and returns the range sent with the
/// frame written for it, read back.
fn send(streams: &mut SendStreams, len: usize) -> Option<(StreamRange, Frame)> {
    let id = first(streams)?;
    let mut out = Vec::new();
    let range = streams.send(id, len, &mut out)?;
    let mut frames = crate::testing::parse_frames(&out).unwrap();
    assert_eq!(frames.len(), 1);
    Some((range, frames.remove(0)))
}

/// Sends every turn whole and returns the streams in the order they came.
fn drain(streams: &mut SendStreams) -> Vec<u64> {
    let mut order = Vec::new();
    while let Some((range, _)) = send(streams, usize::MAX) {
        order.push(range.id);
    }
    order
}

/// The counters match the entries, and each entry is in exactly the place its turn says.
fn check(streams: &SendStreams) {
    let heap: usize = streams.streams.values().map(|s| s.data.capacity()).sum();
    assert_eq!(streams.heap, heap);
    let count = |turns: &[Turn]| {
        streams
            .streams
            .values()
            .filter(|stream| turns.contains(&stream.turn))
            .count()
    };
    assert_eq!(streams.turns.queued, count(&[Turn::Queued]));
    assert_eq!(streams.turns.waiting, count(&[Turn::Credit, Turn::Streams]));
    let mut places: HashMap<u64, usize> = HashMap::new();
    for &id in &streams.turns.order {
        *places.entry(id).or_default() += 1;
    }
    for (&id, stream) in streams.streams.iter() {
        let in_turn = matches!(stream.turn, Turn::Queued | Turn::Gone);
        assert_eq!(
            places.remove(&id).unwrap_or(0),
            usize::from(in_turn),
            "{id}"
        );
        assert_eq!(
            streams.over_limit[kind(id)].contains(&id),
            stream.turn == Turn::Streams
        );
        assert_eq!(
            stream.has_unsent(),
            matches!(stream.turn, Turn::Queued | Turn::Credit | Turn::Streams),
            "{id}"
        );
    }
    assert!(places.is_empty(), "항목 없는 차례가 남았다: {places:?}");
    assert_eq!(
        streams.over_limit.iter().map(BTreeSet::len).sum::<usize>(),
        count(&[Turn::Streams])
    );
}

#[test]
/// A stream sent in part keeps its turn, so each answer is whole as soon as it can be, and holds
/// its data, once and in the buffer it came in, until the peer has acknowledged all of it.
fn a_stream_keeps_its_turn_until_sent_and_its_data_until_acknowledged() {
    let mut streams = SendStreams::default();
    streams.add(0, bytes(0, 10), true);
    let answer = bytes(0, 3);
    let buffer = answer.as_ptr();
    streams.add(4, answer, true);

    let (head, frame) = send(&mut streams, 4).unwrap();
    assert_eq!(
        frame,
        Frame::Stream {
            id: 0,
            offset: 0,
            fin: false,
            data: bytes(0, 4),
        }
    );
    assert_eq!(
        first(&mut streams),
        Some(0),
        "일부만 보낸 스트림이 차례를 넘겼습니다"
    );
    let (tail, frame) = send(&mut streams, 100).unwrap();
    assert_eq!(
        frame,
        Frame::Stream {
            id: 0,
            offset: 4,
            fin: true,
            data: bytes(4, 6),
        }
    );
    let (whole, _) = send(&mut streams, 100).unwrap();
    assert_eq!(
        whole,
        StreamRange {
            id: 4,
            offset: 0,
            len: 3,
            fin: true,
        }
    );
    assert_eq!(first(&mut streams), None);
    assert!(!streams.has_unsent());
    assert_eq!(
        streams.get(4).unwrap().data.as_ptr(),
        buffer,
        "보낸 답은 받은 버퍼 그대로 쥔다"
    );
    assert_eq!(
        streams.resend(&head),
        Some(&bytes(0, 4)[..]),
        "잃은 범위는 스트림에서 다시 읽는다"
    );

    streams.acked(&tail);
    streams.acked(&whole);
    assert_eq!(streams.len(), 1, "확인이 끝난 스트림만 떠난다");
    streams.acked(&head);
    assert_eq!((streams.len(), streams.heap), (0, 0));
    check(&streams);
}

#[test]
/// A stream that has not queued its FIN drops its data once the peer has all of it, and what it
/// queues next goes on from where it was.
fn an_acknowledged_stream_without_its_fin_drops_its_data() {
    let mut streams = SendStreams::default();
    streams.add(2, bytes(0, 5), false);
    let (range, _) = send(&mut streams, 100).unwrap();
    streams.acked(&range);
    assert_eq!((streams.len(), streams.heap), (1, 0));
    assert_eq!(
        streams.resend(&range),
        None,
        "확인된 범위는 다시 보내지 않는다"
    );

    streams.add(2, bytes(5, 3), true);
    let (_, frame) = send(&mut streams, 100).unwrap();
    assert_eq!(
        frame,
        Frame::Stream {
            id: 2,
            offset: 5,
            fin: true,
            data: bytes(5, 3),
        }
    );
    check(&streams);
}

#[test]
fn a_waiting_stream_takes_one_turn_per_raised_limit() {
    let mut streams = SendStreams::default();
    streams.add(0, bytes(0, 5), false);
    streams.add(4, bytes(0, 5), false);
    streams.wait_for_credit(0);
    first(&mut streams);
    streams.wait_for_credit(4);
    assert_eq!(first(&mut streams), None);
    assert!(streams.has_unsent());

    streams.raise_limit(4, 2);
    streams.raise_limit(4, 3);
    assert_eq!(streams.peer_max(4), 3);
    assert_eq!(first(&mut streams), Some(4));
    send(&mut streams, 2);
    assert_eq!(first(&mut streams), Some(4));
    streams.wait_for_credit(4);
    assert_eq!(
        first(&mut streams),
        None,
        "한 번 오른 한도에는 차례가 한 번만 돌아온다"
    );
    check(&streams);
}

#[test]
fn streams_over_the_limit_return_in_order_as_it_rises() {
    let mut streams = SendStreams::default();
    for id in [9, 1, 13, 5, 3] {
        streams.add(id, bytes(0, 1), true);
    }
    while let Some(id) = first(&mut streams) {
        streams.wait_for_streams(id);
    }
    check(&streams);

    streams.streams_raised(false, 2);
    assert_eq!(drain(&mut streams), [1, 5]);
    streams.streams_raised(false, 4);
    assert_eq!(drain(&mut streams), [9, 13]);
    streams.streams_raised(true, 1);
    assert_eq!(drain(&mut streams), [3]);
    assert!(!streams.has_unsent());
}

#[test]
/// A stopped stream frees its data at once, whatever it waited for, and tells how much of it went
/// out.
fn a_stopped_stream_frees_its_data_at_once() {
    let mut streams = SendStreams::default();
    streams.add(16, bytes(0, 100), true);
    let (sent, _) = send(&mut streams, usize::MAX).unwrap();
    for id in [0, 4, 8, 12] {
        streams.add(id, bytes(0, 100), true);
    }
    streams.wait_for_credit(0);
    first(&mut streams);
    streams.wait_for_streams(4);
    send(&mut streams, 30);

    let final_sizes = [0, 4, 8, 12, 16].map(|id| streams.stop(id));
    assert_eq!(final_sizes, [0, 0, 30, 0, 100]);
    check(&streams);
    assert_eq!(
        (streams.len(), streams.heap),
        (2, 0),
        "차례를 기다리는 자리만 남는다"
    );
    assert!(!streams.has_unsent());
    assert_eq!(
        streams.resend(&sent),
        None,
        "멈춘 스트림의 범위는 다시 보내지 않는다"
    );
    streams.acked(&sent);
    assert_eq!(first(&mut streams), None);
    assert_eq!(streams.len(), 0);
    streams.limits_changed(u64::MAX, u64::MAX);
    assert_eq!(first(&mut streams), None);
}

#[test]
fn an_idle_connection_keeps_only_what_its_streams_still_owe() {
    let mut open = SendStreams::default();
    open.add(2, bytes(0, 5), false);
    let (sent, _) = send(&mut open, 5).unwrap();
    open.acked(&sent);
    assert!(open.turns.order.capacity() > 0);
    open.rest();
    assert_eq!((open.len(), open.turns.order.capacity()), (1, 0));

    let mut given_up = SendStreams::default();
    given_up.abandon(4, 7);
    given_up.rest();
    assert_eq!(given_up.take_abandoned(false, 2), Some((4, 7)));
}

#[test]
/// What the streams hold is no more than they count, also once streams that waited over the limit
/// or were given up there have left.
fn send_streams_hold_no_more_than_they_count() {
    let mut counted = 0;
    let kept = test_alloc::kept(|| {
        let mut streams = SendStreams::default();
        for id in [1, 5, 9, 13, 3] {
            streams.add(id, bytes(0, 100), true);
        }
        while let Some(id) = first(&mut streams) {
            streams.wait_for_streams(id);
        }
        streams.abandon(13, 7);
        streams.abandon(3, 8);
        streams.streams_raised(false, 4);
        assert_eq!(streams.take_abandoned(false, 4), Some((13, 7)));
        assert_eq!(streams.take_abandoned(true, 1), Some((3, 8)));
        assert_eq!(drain(&mut streams), [1, 5, 9]);
        counted = streams.retained_bytes();
        streams
    });
    assert!(
        kept <= counted,
        "보낼 데이터가 {kept}바이트를 쥐었는데 {counted}바이트로 셌습니다"
    );
}

/// What a stream should hold, kept beside [`SendStreams`] by the random test.
#[derive(Default)]
struct Expected {
    queued: u64,
    sent: u64,
    owed: usize,
    sealed: bool,
    stopped: bool,
    finished: bool,
}

/// [`SendStreams`] beside what each of its streams should hold, and the ranges sent and not yet
/// acknowledged.
struct Model {
    streams: SendStreams,
    expected: HashMap<u64, Expected>,
    in_flight: Vec<StreamRange>,
}

impl Model {
    fn new(ids: &[u64]) -> Self {
        Self {
            streams: SendStreams::default(),
            expected: ids.iter().map(|&id| (id, Expected::default())).collect(),
            in_flight: Vec::new(),
        }
    }

    fn add(&mut self, id: u64, len: usize, fin: bool) {
        let stream = self.expected.get_mut(&id).unwrap();
        if stream.sealed || stream.stopped {
            return;
        }
        self.streams.add(id, bytes(stream.queued, len), fin);
        stream.queued += len as u64;
        stream.sealed = fin;
    }

    /// Sends up to `len` bytes of the stream whose turn it is, checking the frame against what that
    /// stream should send next.
    fn send(&mut self, len: usize) -> Option<u64> {
        let (range, frame) = send(&mut self.streams, len)?;
        let stream = self.expected.get_mut(&range.id).unwrap();
        assert!(!stream.stopped, "멈춘 스트림이 프레임을 냈습니다");
        assert_eq!(
            frame,
            Frame::Stream {
                id: range.id,
                offset: stream.sent,
                fin: range.fin,
                data: bytes(stream.sent, range.len),
            }
        );
        stream.sent += range.len as u64;
        assert_eq!(range.fin, stream.sealed && stream.sent == stream.queued);
        stream.finished |= range.fin;
        stream.owed += range.len + usize::from(range.fin);
        self.in_flight.push(range);
        Some(range.id)
    }

    fn stop(&mut self, id: u64) {
        self.streams.stop(id);
        self.expected.get_mut(&id).unwrap().stopped = true;
    }

    fn ack(&mut self, at: usize) {
        let range = self.in_flight.swap_remove(at);
        self.streams.acked(&range);
        self.expected.get_mut(&range.id).unwrap().owed -= range.len + usize::from(range.fin);
    }

    /// A lost range reads back what was sent, unless its stream was stopped.
    fn resend(&self, at: usize) {
        let range = self.in_flight[at];
        let resent = self.streams.resend(&range);
        if self.expected[&range.id].stopped {
            assert_eq!(resent, None);
        } else {
            assert_eq!(resent, Some(&bytes(range.offset, range.len)[..]));
        }
    }

    /// Each stream not stopped owes, and has left to send, what it should.
    fn check(&self) {
        check(&self.streams);
        for (&id, stream) in &self.expected {
            if stream.stopped {
                continue;
            }
            let entry = self.streams.get(id);
            assert_eq!(
                entry.map_or(0, |entry| entry.owed),
                stream.owed,
                "{id}번 스트림"
            );
            assert_eq!(
                entry.is_some_and(SendStream::has_unsent),
                stream.sent < stream.queued || (stream.sealed && !stream.finished),
                "{id}번 스트림"
            );
        }
    }

    /// Ends every stream, sends all of it and acknowledges it, after which nothing is held and
    /// every stream not stopped was sent whole.
    fn finish(mut self) {
        let open: Vec<u64> = self
            .expected
            .iter()
            .filter(|(_, stream)| !stream.sealed && !stream.stopped)
            .map(|(&id, _)| id)
            .collect();
        for id in open {
            self.add(id, 0, true);
        }
        self.streams.limits_changed(u64::MAX, u64::MAX);
        while self.send(usize::MAX).is_some() {}
        while !self.in_flight.is_empty() {
            self.ack(0);
        }
        self.check();
        assert_eq!((self.streams.len(), self.streams.heap), (0, 0));
        for (id, stream) in self.expected {
            if !stream.stopped {
                assert_eq!(stream.sent, stream.queued, "{id}번 스트림");
                assert!(stream.finished, "{id}번 스트림");
            }
        }
    }
}

#[test]
/// Whatever order data arrives, is sent, waits, is acknowledged, lost and stopped in, the counters
/// match the entries, every stream's frames are contiguous and in order, a lost range reads back
/// what was sent, and every byte of a stream not stopped is sent once and held until acknowledged.
fn stream_data_comes_out_whole_in_any_order() {
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut below = |bound: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % bound as u64) as usize
    };
    let ids: Vec<u64> = (0..16).collect();
    let mut model = Model::new(&ids);

    for _ in 0..20_000 {
        let id = ids[below(ids.len())];
        match below(11) {
            0 | 1 => {
                let len = below(40);
                let fin = len == 0 || below(4) == 0;
                model.add(id, len, fin);
            }
            2 | 3 => {
                model.send(1 + below(30));
            }
            4 => {
                if let Some(front) = first(&mut model.streams) {
                    if below(2) == 0 {
                        model.streams.wait_for_credit(front);
                    } else {
                        model.streams.wait_for_streams(front);
                    }
                }
            }
            5 => {
                let stream = &model.expected[&id];
                if !stream.stopped && !stream.finished {
                    model.streams.raise_limit(id, below(100) as u64);
                }
            }
            6 => model.streams.streams_raised(below(2) == 0, below(5) as u64),
            7 => {
                if below(4) == 0 {
                    model.stop(id);
                }
            }
            8 | 9 => {
                if !model.in_flight.is_empty() {
                    model.ack(below(model.in_flight.len()));
                }
            }
            _ => {
                if !model.in_flight.is_empty() {
                    model.resend(below(model.in_flight.len()));
                }
            }
        }
        model.check();
    }
    model.finish();
}
