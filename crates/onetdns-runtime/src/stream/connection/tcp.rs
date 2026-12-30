//! A connection with a TCP socket of its own.

use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use onetdns_core::poll::{Interest, Watch, WAITER};
use onetdns_core::tcp::DRAIN_IDLE;
use onetdns_proto::wire::MAX_DNS_WIRE_LEN;

use super::queries::{Turn, Use};
use super::{Common, Context, Engine};
use crate::stream::inbox::Then;
use crate::stream::{Left, Next, Place, Received, Session, MESSAGE_DEADLINE};

/// Its methods return false for the connection to close.
pub(super) struct Tcp {
    watch: Watch,
    pub(super) stream: TcpStream,
    pub(super) session: Box<dyn Session>,
    pub(super) unread: Vec<u8>,
    /// Output the socket had no room for, sent up to `sent`.
    pub(super) out: Vec<u8>,
    pub(super) sent: usize,
    /// When the client must have taken more of `out`.
    taken_by: Instant,
    /// Who waits for `out` to have left.
    more: Vec<Sender<()>>,
    /// Why the client's input ended.
    cut: Option<ErrorKind>,
}

impl Tcp {
    pub(super) fn new(stream: TcpStream, session: Box<dyn Session>, now: Instant) -> Self {
        Self {
            watch: Watch::default(),
            stream,
            session,
            unread: Vec::new(),
            out: Vec::new(),
            sent: 0,
            taken_by: now,
            more: Vec::new(),
            cut: None,
        }
    }

    pub(super) fn on_ready(
        &mut self,
        common: &mut Common,
        input: &mut [u8],
        engine: &mut Engine<'_>,
        cx: &mut Context<'_>,
    ) -> bool {
        if common.next == Next::Input && self.out.is_empty() {
            self.read(common, input, engine, cx)
        } else {
            self.send(common, engine, cx)
        }
    }

    pub(super) fn read(
        &mut self,
        common: &mut Common,
        input: &mut [u8],
        engine: &mut Engine<'_>,
        cx: &mut Context<'_>,
    ) -> bool {
        let input = match self.stream.read(input) {
            // The client may still wait for the answers to what it asked.
            Ok(0) => {
                self.cut = Some(ErrorKind::UnexpectedEof);
                self.end(common);
                return true;
            }
            Ok(count) => &mut input[..count],
            Err(error) => {
                let kind = error.kind();
                if matches!(kind, ErrorKind::WouldBlock | ErrorKind::Interrupted) {
                    return true;
                }
                self.cut = Some(kind);
                return false;
            }
        };
        common.received = cx.now.instant;
        if !self.unread.is_empty() {
            self.unread.extend_from_slice(input);
            return self.resume(common, Turn::ORDINARY, engine, cx);
        }
        let Some(used) = self.receive(common, input, Turn::ORDINARY, engine, cx) else {
            return false;
        };
        self.unread.extend_from_slice(&input[used..]);
        true
    }

    pub(super) fn resume(
        &mut self,
        common: &mut Common,
        turn: Turn,
        engine: &mut Engine<'_>,
        cx: &mut Context<'_>,
    ) -> bool {
        let mut unread = std::mem::take(&mut self.unread);
        let Some(used) = self.receive(common, &mut unread, turn, engine, cx) else {
            return false;
        };
        if used < unread.len() {
            unread.drain(..used);
            self.unread = unread;
        }
        true
    }

    /// None closes the connection.
    pub(super) fn receive(
        &mut self,
        common: &mut Common,
        input: &mut [u8],
        turn: Turn,
        engine: &mut Engine<'_>,
        cx: &mut Context<'_>,
    ) -> Option<usize> {
        debug_assert!(self.out.is_empty());
        cx.out.clear();
        let mut queries = common.queries(turn, engine, cx);
        let Received { used, next } = self.session.receive(input, &mut queries, &mut cx.out);
        common.next = next;
        if !cx.out.is_empty() {
            let sent = write_some(&self.stream, &cx.out).ok()?;
            if sent < cx.out.len() {
                self.out.extend_from_slice(&cx.out[sent..]);
                self.taken_by = cx.now.instant + MESSAGE_DEADLINE;
            }
        }
        Some(if next == Next::End { input.len() } else { used })
    }

    pub(super) fn send(
        &mut self,
        common: &mut Common,
        engine: &mut Engine<'_>,
        cx: &mut Context<'_>,
    ) -> bool {
        if !self.out.is_empty() {
            let Ok(count) = write_some(&self.stream, &self.out[self.sent..]) else {
                return false;
            };
            self.sent += count;
            let now = cx.now.instant;
            if self.sent < self.out.len() {
                // What it took earns the client the time the largest message gives for as much.
                let earned = MESSAGE_DEADLINE * count as u32 / MAX_DNS_WIRE_LEN as u32;
                self.taken_by = (self.taken_by + earned).min(now + MESSAGE_DEADLINE);
                return true;
            }
            self.out = Vec::new();
            self.sent = 0;
            common.used = Use::at(now);
            for more in std::mem::take(&mut self.more) {
                let _ = more.send(());
            }
        }
        common.next != Next::Output || self.resume(common, Turn::ORDINARY, engine, cx)
    }

    pub(super) fn answer(
        &mut self,
        common: &mut Common,
        stream: u32,
        wire: &[u8],
        then: Then,
        now: Instant,
    ) {
        if self.out.is_empty() {
            self.taken_by = now + MESSAGE_DEADLINE;
        }
        let gone = wire.is_empty() && !matches!(then, Then::Done { close: false, .. });
        if !gone && !self.session.answer(stream, wire, &mut self.out) {
            self.end(common);
        }
        match then {
            Then::More(more) => self.more.push(more),
            Then::Done { paid, close } => {
                common.in_flight.end(paid);
                if close {
                    self.end(common);
                }
            }
        }
    }

    /// The listener has stopped.
    pub(super) fn stop(&mut self, common: &Common, now: Instant) {
        if self.out.is_empty() {
            self.taken_by = now + MESSAGE_DEADLINE;
        }
        if common.next != Next::End {
            self.session.stop(&mut self.out);
        }
    }

    pub(super) fn leave(mut self, common: Common, cx: &Context<'_>) {
        // The poller may watch the socket for as long as whoever takes it holds it.
        if let Err(error) = self.watch.end(cx.poller, &self.stream) {
            common.listener.record("watch", None, &error);
            return;
        }
        self.session.leave(Left {
            stream: self.stream,
            unread: self.unread,
            place: Place::new(common.place, &common.listener),
        });
    }

    /// The connection closes once the queries asked on it have ended.
    fn end(&mut self, common: &mut Common) {
        common.next = Next::End;
        self.unread = Vec::new();
    }

    pub(super) fn on_due(&mut self) -> bool {
        self.cut = Some(ErrorKind::TimedOut);
        false
    }

    /// Lets the session have the last word. A client that was told to leave cut nothing short.
    pub(super) fn close(mut self, common: &Common, cx: &mut Context<'_>) {
        let cut = self.cut.filter(|_| !common.listener.is_stopped());
        cx.out.clear();
        self.session.close(cut, &mut cx.out);
        if self.out.is_empty() && !cx.out.is_empty() {
            let _ = write_some(&self.stream, &cx.out);
        }
    }

    pub(super) fn settle(&mut self, common: &mut Common, cx: &Context<'_>) -> bool {
        let interest = match common.next {
            _ if !self.out.is_empty() => Some(Interest::Write),
            Next::Output => Some(Interest::Write),
            Next::Input => Some(Interest::Read),
            Next::End if common.in_flight.count == 0 => return false,
            Next::Room | Next::Handshake | Next::Leave | Next::End => None,
        };
        let held = self.unread.capacity() + self.out.capacity() + self.session.held();
        if !common.pay(held, cx) {
            return false;
        }
        let watched = match interest {
            Some(interest) => {
                let tag = WAITER | common.tag.slot;
                self.watch.follow(cx.poller, &self.stream, interest, tag)
            }
            None => self.watch.end(cx.poller, &self.stream),
        };
        if let Err(error) = &watched {
            common.listener.record("watch", None, error);
        }
        watched.is_ok()
    }

    /// When the connection closes should nothing happen on it. None while it waits for the server.
    pub(super) fn due(&self, common: &Common, idle: Option<Duration>) -> Option<Instant> {
        if !self.out.is_empty() {
            return Some(self.taken_by);
        }
        if !matches!(common.next, Next::Input | Next::Handshake) {
            return None;
        }
        if let Some(by) = self.session.deadline() {
            return Some(by);
        }
        let mut idle = idle.unwrap_or(common.listener.idle);
        if common.listener.is_stopped() {
            idle = idle.min(DRAIN_IDLE);
        }
        (common.in_flight.count == 0).then(|| common.used.last + idle)
    }
}

fn write_some(mut stream: &TcpStream, bytes: &[u8]) -> io::Result<usize> {
    loop {
        match stream.write(bytes) {
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(0),
            written => return written,
        }
    }
}
