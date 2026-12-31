use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use onetdns_core::pace::Pace;
use onetdns_core::poll::{Interest, Watch, WAITER};
use onetdns_core::tcp::DRAIN_IDLE;

use super::output::Output;
use super::queries::{Turn, Use};
use super::{Common, Context, Engine};
use crate::stream::inbox::{Left, Then};
use crate::stream::{Next, Received, Session};

pub(super) struct Tcp {
    watch: Watch,
    pub(super) stream: TcpStream,
    pub(super) session: Box<dyn Session>,
    pub(super) unread: Vec<u8>,
    pub(super) out: Output,
    taking: Pace,
    left: Vec<Left>,
    cut: Option<ErrorKind>,
    missed_stop: bool,
}

impl Tcp {
    pub(super) fn new(stream: TcpStream, session: Box<dyn Session>) -> Self {
        Self {
            watch: Watch::default(),
            stream,
            session,
            unread: Vec::new(),
            out: Output::default(),
            taking: Pace::default(),
            left: Vec::new(),
            cut: None,
            missed_stop: false,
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

    fn read(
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
        self.taking.begin(cx.now.instant);
        if !cx.out.is_empty() {
            let sent = write_some(&self.stream, &cx.out).ok()?;
            self.out = Output::waiting(&cx.out[sent..]);
        }
        Some(if next == Next::End { input.len() } else { used })
    }

    pub(super) fn send(
        &mut self,
        common: &mut Common,
        engine: &mut Engine<'_>,
        cx: &mut Context<'_>,
    ) -> bool {
        let now = cx.now.instant;
        if !self.out.is_empty() {
            let write = |bytes: &[u8]| write_some(&self.stream, bytes);
            let Ok(count) = self.out.send(&cx.landed, write) else {
                return false;
            };
            if !self.out.is_empty() {
                self.taking.moved(count, now);
                return true;
            }
            for left in std::mem::take(&mut self.left) {
                left();
            }
        } else if common.next != Next::Output {
            return true;
        }
        common.used = Use::at(now);
        common.next != Next::Output || self.resume(common, Turn::ORDINARY, engine, cx)
    }

    fn write<T>(
        &mut self,
        cx: &mut Context<'_>,
        with: impl FnOnce(&mut dyn Session, &mut Vec<u8>) -> T,
    ) -> T {
        if self.out.is_empty() {
            self.taking.begin(cx.now.instant);
        }
        let session = &mut *self.session;
        self.out.extend(&mut cx.landed, |out| with(session, out))
    }

    pub(super) fn answer(
        &mut self,
        common: &mut Common,
        stream: u32,
        wire: &[u8],
        then: Then,
        cx: &mut Context<'_>,
    ) {
        let gone = wire.is_empty() && !matches!(then, Then::Done { close: false, .. });
        let next = if gone {
            None
        } else {
            self.write(cx, |session, out| session.answer(stream, wire, out))
        };
        match next {
            None => {}
            Some(Next::End) => self.end(common),
            Some(next) => {
                common.next = next;
                if std::mem::take(&mut self.missed_stop) {
                    self.stop(common, cx);
                }
            }
        }
        match then {
            Then::More(left) => self.left.push(left),
            Then::Done { paid, close } => {
                common.in_flight.end(paid);
                if close {
                    self.end(common);
                }
            }
        }
    }

    pub(super) fn stop(&mut self, common: &Common, cx: &mut Context<'_>) {
        if common.next == Next::End {
            self.missed_stop = true;
            return;
        }
        self.write(cx, |session, out| session.stop(out));
    }

    fn end(&mut self, common: &mut Common) {
        common.next = Next::End;
        self.unread = Vec::new();
    }

    pub(super) fn on_due(&mut self, common: &mut Common, drained: bool) -> bool {
        if drained {
            self.end(common);
        } else {
            self.cut = Some(ErrorKind::TimedOut);
        }
        drained
    }

    /// A client that was told to leave cut nothing short.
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
            Next::Room | Next::Handshake | Next::End => None,
        };
        let held = self.unread.capacity() + self.out.held() + self.session.held();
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

    pub(super) fn due(&self, common: &Common, idle: Option<Duration>) -> Option<Instant> {
        if !self.out.is_empty() || common.next == Next::Output {
            return self.taking.by();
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
