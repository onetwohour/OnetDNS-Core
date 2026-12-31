use onetdns_core::memory::{queue_room, Body};

use super::requests::Arriving;
use crate::frame::{frame_type, write_frame};
use crate::reserve_within;
use crate::server::WebRequest;

/// RFC 9113 recommends no fewer; every frame may scan this many reset streams.
pub(super) const MAX_H2_STREAMS: usize = 100;

pub(super) const INITIAL_WINDOW: i32 = 65_535;

/// In the order of their IDs, which is the order clients open them in.
pub(super) struct Streams<E> {
    open: Vec<(Stream, Stage<E>)>,
    asked: usize,
    web: usize,
    /// Counted, or opening and resetting streams could give the site any number at once.
    abandoned: usize,
}

#[derive(Clone, Copy)]
pub(super) struct Stream {
    pub id: u32,
    pub send_window: i32,
    pub received: u32,
}

pub(super) enum Stage<E> {
    Receiving(Arriving),
    Asked(E),
    Sending(Outgoing),
}

pub(super) struct Outgoing {
    pub body: Body<'static>,
    pub offset: usize,
    /// RFC 9113: RST_STREAM NO_ERROR after the response stops the request.
    pub request_open: bool,
}

impl Stream {
    pub(super) fn sendable(&self, conn_window: i32) -> usize {
        usize::try_from(self.send_window.min(conn_window)).unwrap_or(0)
    }
}

impl<E> Stage<E> {
    pub(super) fn held(&self) -> usize {
        match self {
            Stage::Receiving(request) => request.held(),
            Stage::Asked(_) => 0,
            Stage::Sending(response) => response.body.unpaid(),
        }
    }

    fn is_web(&self) -> bool {
        matches!(self, Stage::Receiving(Arriving::Web(_)))
    }
}

impl<E> Default for Streams<E> {
    fn default() -> Self {
        Self {
            open: Vec::new(),
            asked: 0,
            web: 0,
            abandoned: 0,
        }
    }
}

impl<E> Streams<E> {
    pub(super) fn concurrent(&self) -> usize {
        self.open.len() + self.abandoned
    }

    pub(super) fn is_empty(&self) -> bool {
        self.open.is_empty()
    }

    pub(super) fn wait_for_client(&self) -> bool {
        self.open.len() > self.asked
    }

    pub(super) fn held(&self) -> usize {
        self.open.capacity() * size_of::<(Stream, Stage<E>)>()
    }

    pub(super) fn paid(&self) -> usize {
        if self.web == 0 {
            return 0;
        }
        let web = self.open.iter().filter_map(|(_, stage)| match stage {
            Stage::Receiving(Arriving::Web(request)) => request.as_deref(),
            _ => None,
        });
        web.map(WebRequest::paid).sum()
    }

    pub(super) fn insert(&mut self, stream: Stream, stage: Stage<E>) {
        self.asked += usize::from(matches!(stage, Stage::Asked(_)));
        self.web += usize::from(stage.is_web());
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

    pub(super) fn get_mut(&mut self, id: u32) -> Option<&mut (Stream, Stage<E>)> {
        let at = self.at(id)?;
        Some(&mut self.open[at])
    }

    pub(super) fn send_windows(&mut self) -> impl Iterator<Item = &mut i32> {
        self.open
            .iter_mut()
            .map(|(stream, _)| &mut stream.send_window)
    }

    pub(super) fn take_asked(&mut self, id: u32) -> Option<(Stream, E)> {
        let asked = |(_, stage): &mut (Stream, Stage<E>)| matches!(stage, Stage::Asked(_));
        if !self.get_mut(id).is_some_and(asked) {
            self.abandoned = self.abandoned.saturating_sub(1);
            return None;
        }
        let (stream, Stage::Asked(envelope)) = self.remove(id)? else {
            return None;
        };
        self.asked -= 1;
        Some((stream, envelope))
    }

    pub(super) fn close(&mut self, id: u32) -> Option<Stage<E>> {
        let (_, stage) = self.remove(id)?;
        if matches!(stage, Stage::Asked(_)) {
            self.asked -= 1;
            self.abandoned += 1;
        }
        Some(stage)
    }

    fn remove(&mut self, id: u32) -> Option<(Stream, Stage<E>)> {
        let at = self.at(id)?;
        let removed = self.open.remove(at);
        self.web -= usize::from(removed.1.is_web());
        self.shrink();
        Some(removed)
    }

    fn shrink(&mut self) {
        if let Some(room) = queue_room(self.open.len(), self.open.capacity()) {
            self.open.shrink_to(room);
        }
    }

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

/// RFC 9113: their late frames are ignored.
#[derive(Default)]
pub(super) struct ResetStreams {
    ids: Vec<u32>,
    oldest: usize,
}

impl ResetStreams {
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

    pub(super) fn held(&self) -> usize {
        self.ids.capacity() * size_of::<u32>()
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/server/h2/streams.rs"]
mod tests;
