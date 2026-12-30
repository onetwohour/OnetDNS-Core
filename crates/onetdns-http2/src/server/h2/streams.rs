//! The streams of a connection: those open, and those this side reset lately.

use onetdns_core::memory::queue_room;

use super::requests::Arriving;
use crate::frame::{frame_type, write_frame};
use crate::reserve_within;

/// RFC 9113 recommends no fewer; every frame may scan this many reset streams.
pub(super) const MAX_H2_STREAMS: usize = 100;

pub(super) const INITIAL_WINDOW: i32 = 65_535;

/// The open streams in the order of their IDs, which is the order clients open them in.
#[derive(Default)]
pub(super) struct Streams {
    open: Vec<(Stream, Stage)>,
    /// How many of them wait for the site.
    asked: usize,
    /// Requests the site has yet to answer although their streams have closed. They count, or a
    /// client that opens and resets streams could make the site work on any number at once.
    abandoned: usize,
}

#[derive(Clone, Copy)]
pub(super) struct Stream {
    pub id: u32,
    /// How much more of a response the client takes.
    pub send_window: i32,
    /// How much DATA came since the last WINDOW_UPDATE for it.
    pub received: u32,
}

pub(super) enum Stage {
    Receiving(Arriving),
    /// The site answers later.
    Asked(Awaited),
    /// The windows have not let all of the response through.
    Sending(Outgoing),
}

/// The form an answer comes in.
#[derive(Clone, Copy)]
pub(super) enum Awaited {
    Dns,
    Http,
}

pub(super) struct Outgoing {
    pub body: Vec<u8>,
    /// Bytes of `body` already sent.
    pub offset: usize,
    /// The request is still arriving, though the response does not need the rest: its DATA is
    /// dropped, and RST_STREAM NO_ERROR after the response stops it (RFC 9113).
    pub request_open: bool,
}

impl Stream {
    /// How much DATA may go out on it now, on a connection whose window is `conn_window`.
    pub(super) fn sendable(&self, conn_window: i32) -> usize {
        usize::try_from(self.send_window.min(conn_window)).unwrap_or(0)
    }
}

impl Stage {
    /// What the connection's share pays for.
    pub(super) fn held(&self) -> usize {
        match self {
            Stage::Receiving(request) => request.held(),
            Stage::Asked(_) => 0,
            Stage::Sending(response) => response.body.capacity(),
        }
    }
}

impl Streams {
    /// How many streams count towards `MAX_H2_STREAMS`.
    pub(super) fn concurrent(&self) -> usize {
        self.open.len() + self.abandoned
    }

    pub(super) fn is_empty(&self) -> bool {
        self.open.is_empty()
    }

    /// Whether the client is still to send a request or to take a response.
    pub(super) fn wait_for_client(&self) -> bool {
        self.open.len() > self.asked
    }

    /// The memory of the table alone.
    pub(super) fn held(&self) -> usize {
        self.open.capacity() * size_of::<(Stream, Stage)>()
    }

    pub(super) fn insert(&mut self, stream: Stream, stage: Stage) {
        self.asked += usize::from(matches!(stage, Stage::Asked(_)));
        let at = self.open.partition_point(|(open, _)| open.id < stream.id);
        let len = self.open.len() + 1;
        reserve_within(&mut self.open, len, MAX_H2_STREAMS);
        self.open.insert(at, (stream, stage));
    }

    fn at(&self, id: u32) -> Option<usize> {
        self.open
            .binary_search_by_key(&id, |(stream, _)| stream.id)
            .ok()
    }

    pub(super) fn get_mut(&mut self, id: u32) -> Option<&mut (Stream, Stage)> {
        let at = self.at(id)?;
        Some(&mut self.open[at])
    }

    pub(super) fn send_windows(&mut self) -> impl Iterator<Item = &mut i32> {
        self.open
            .iter_mut()
            .map(|(stream, _)| &mut stream.send_window)
    }

    /// Takes stream `id` out now that the site has answered it. None if it had closed.
    pub(super) fn take_asked(&mut self, id: u32) -> Option<(Stream, Awaited)> {
        let Some(&mut (stream, Stage::Asked(awaited))) = self.get_mut(id) else {
            self.abandoned = self.abandoned.saturating_sub(1);
            return None;
        };
        self.remove(id);
        self.asked -= 1;
        Some((stream, awaited))
    }

    /// Closes stream `id` and returns what it leaves.
    pub(super) fn close(&mut self, id: u32) -> Option<Stage> {
        let stage = self.remove(id)?;
        if matches!(stage, Stage::Asked(_)) {
            self.asked -= 1;
            self.abandoned += 1;
        }
        Some(stage)
    }

    fn remove(&mut self, id: u32) -> Option<Stage> {
        let at = self.at(id)?;
        let (_, stage) = self.open.remove(at);
        self.shrink();
        Some(stage)
    }

    fn shrink(&mut self) {
        if let Some(room) = queue_room(self.open.len(), self.open.capacity()) {
            self.open.shrink_to(room);
        }
    }

    /// Goes through the responses that wait and closes the streams `waits` returns false for.
    pub(super) fn retain_sending(
        &mut self,
        mut waits: impl FnMut(&mut Stream, &mut Outgoing) -> bool,
    ) {
        self.open.retain_mut(|(stream, stage)| match stage {
            Stage::Sending(response) => waits(stream, response),
            Stage::Receiving(_) | Stage::Asked(_) => true,
        });
        self.shrink();
    }
}

/// Streams this side reset lately, whose late frames RFC 9113 has ignored. The client counts them
/// as open, so `MAX_H2_STREAMS` bounds them.
#[derive(Default)]
pub(super) struct ResetStreams {
    ids: Vec<u32>,
    /// The entry the next reset replaces once `ids` is full.
    oldest: usize,
}

impl ResetStreams {
    /// Resets a stream; the connection stays up.
    pub(super) fn send(&mut self, out: &mut Vec<u8>, id: u32, code: u32) {
        let len = self.ids.len();
        if len < MAX_H2_STREAMS {
            reserve_within(&mut self.ids, len + 1, MAX_H2_STREAMS);
            self.ids.push(id);
        } else {
            self.ids[self.oldest] = id;
            self.oldest = (self.oldest + 1) % MAX_H2_STREAMS;
        }
        write_frame(out, frame_type::RST_STREAM, 0, id, &code.to_be_bytes());
    }

    pub(super) fn contains(&self, id: u32) -> bool {
        self.ids.contains(&id)
    }

    /// The memory of the list alone.
    pub(super) fn held(&self) -> usize {
        self.ids.capacity() * size_of::<u32>()
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/server/h2/streams.rs"]
mod tests;
