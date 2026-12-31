use std::collections::{HashMap, HashSet};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_authority::{budget, Zone};
use onetdns_core::memory::Share;
use onetdns_core::poll::{Interest, Poller, Ready, Watch, WAITER};
use onetdns_core::tcp::connect_done;
use onetdns_core::timers::Timers;
use onetdns_core::{unix_now, upstream};
use onetdns_proto::{Message, ResponseCode};

use super::axfr::{build_axfr_query, AxfrSequence};
use super::ixfr::{build_ixfr_query, IxfrSequence};
use super::xfr::{encode_xfr_request, EncodedXfrRequest, PreparedXfrIo, XfrFrame};
use super::SecondaryRefreshJob;
use crate::zones::tsig::TsigKeys;
use crate::zones::window::Window;

enum Boundary {
    Axfr(AxfrSequence),
    Ixfr(IxfrSequence),
}

impl Boundary {
    fn accept(&mut self, message: &Message) -> Result<bool, String> {
        match self {
            Self::Axfr(sequence) => sequence.accept(message),
            Self::Ixfr(sequence) => sequence.accept(message),
        }
    }
}

enum Step {
    Connecting,
    Writing(usize),
    Reading,
}

enum Progress {
    Waiting,
    Finished,
}

enum Stopped {
    /// Fewer at once might have let it through.
    Cut(String),
    Broken(String),
}

impl From<String> for Stopped {
    fn from(error: String) -> Self {
        Self::Broken(error)
    }
}

struct Transfer {
    job: SecondaryRefreshJob,
    remote_serial: Option<u32>,
    current: Option<Zone>,
    stream: upstream::Socket<TcpStream>,
    watch: Watch,
    request: EncodedXfrRequest,
    boundary: Boundary,
    step: Step,
    length: [u8; 2],
    wire: Vec<u8>,
    length_and_wire_read: usize,
    messages: Vec<XfrFrame>,
    share: Share,
    unanswered_since: Option<Instant>,
    last_moved: Instant,
}

pub(super) struct PreparedSecondaryXfr {
    pub(super) job: SecondaryRefreshJob,
    pub(super) remote_serial: Option<u32>,
    pub(super) current: Option<Zone>,
    pub(super) io: PreparedXfrIo,
}

pub(super) enum Ended {
    Received(Box<PreparedSecondaryXfr>),
    TurnedAway(SecondaryRefreshJob, Option<u32>),
    Failed(SecondaryRefreshJob, String),
}

fn unless_blocked(moved: io::Result<usize>) -> io::Result<Option<usize>> {
    match moved {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

impl Transfer {
    fn interest(&self) -> Interest {
        match self.step {
            Step::Connecting | Step::Writing(_) => Interest::Write,
            Step::Reading => Interest::Read,
        }
    }

    fn advance(&mut self, now: Instant) -> Result<Progress, Stopped> {
        if let Step::Connecting = self.step {
            let connected = connect_done(&self.stream)
                .map_err(|error| Stopped::Cut(format!("XFR TCP connection failed: {error}")))?;
            if !connected {
                return Ok(Progress::Waiting);
            }
            self.last_moved = now;
            self.step = Step::Writing(0);
        }
        if let Step::Writing(sent) = &mut self.step {
            while *sent < self.request.framed_wire.len() {
                let left = &self.request.framed_wire[*sent..];
                let written = unless_blocked(self.stream.write(left)).map_err(|error| {
                    Stopped::Cut(format!("Could not send the XFR query: {error}"))
                })?;
                let Some(written) = written else {
                    return Ok(Progress::Waiting);
                };
                *sent += written;
                self.last_moved = now;
            }
            self.step = Step::Reading;
        }
        self.read_message(now)
    }

    fn read_message(&mut self, now: Instant) -> Result<Progress, Stopped> {
        let head = self.length.len();
        loop {
            let into = match self.length_and_wire_read.checked_sub(head) {
                None => &mut self.length[self.length_and_wire_read..],
                Some(at) => &mut self.wire[at..],
            };
            let read = unless_blocked(self.stream.read(into)).map_err(|error| {
                Stopped::Cut(format!("Could not read the XFR response: {error}"))
            })?;
            match read {
                None => return Ok(Progress::Waiting),
                Some(0) => {
                    let error = "The connection closed before the closing XFR SOA";
                    return Err(Stopped::Cut(error.into()));
                }
                Some(read) => self.length_and_wire_read += read,
            }
            self.last_moved = now;
            if self.length_and_wire_read == head {
                self.wire = self.paid_buffer(usize::from(u16::from_be_bytes(self.length)))?;
            } else if self.length_and_wire_read == head + self.wire.len() {
                self.length_and_wire_read = 0;
                return self.take_message();
            }
        }
    }

    fn paid_buffer(&mut self, length: usize) -> Result<Vec<u8>, Stopped> {
        if length == 0 {
            return Err(Stopped::Broken("XFR response frame length is zero".into()));
        }
        if !self.share.reserve(&mut self.messages, 1, usize::MAX) {
            return Err(Stopped::Cut(budget::no_room()));
        }
        budget::pay(&self.share, length).map_err(Stopped::Cut)?;
        Ok(vec![0; length])
    }

    fn take_message(&mut self) -> Result<Progress, Stopped> {
        let wire = std::mem::take(&mut self.wire).into_boxed_slice();
        let message = Message::parse(&wire)
            .map_err(|_| "Could not parse the zone transfer response".to_string())?;
        let last = message.header.rcode != 0 || self.boundary.accept(&message)?;
        self.messages.push(XfrFrame {
            wire,
            received: unix_now(),
        });
        Ok(if last {
            Progress::Finished
        } else {
            Progress::Waiting
        })
    }

    fn is_refused_as_busy(&self) -> bool {
        let rcode = self.messages.first().map(|message| message.wire[3] & 0x0f);
        rcode.map(u16::from) == Some(ResponseCode::ServFail.0)
    }

    fn into_prepared(self) -> PreparedSecondaryXfr {
        PreparedSecondaryXfr {
            job: self.job,
            remote_serial: self.remote_serial,
            current: self.current,
            io: PreparedXfrIo {
                query: self.request.query,
                request_mac: self.request.request_mac,
                messages: self.messages,
                share: self.share,
            },
        }
    }
}

#[derive(Default)]
struct Primary {
    unanswered: Window,
    open: usize,
    most_open: Option<usize>,
    received: usize,
}

impl Primary {
    fn turned_away(&mut self) {
        self.most_open = Some(self.open);
        self.received = 0;
    }

    fn received(&mut self) {
        self.received += 1;
        if let Some(most) = self
            .most_open
            .as_mut()
            .filter(|most| self.received >= **most)
        {
            *most += 1;
            self.received = 0;
        }
    }
}

pub(super) struct Transfers {
    silence: Duration,
    slots: Vec<Option<Transfer>>,
    free: Vec<usize>,
    timers: Timers,
    primaries: HashMap<SocketAddr, Primary>,
    touched: HashSet<SocketAddr>,
}

impl Transfers {
    pub(super) fn new(silence: Duration) -> Self {
        Self {
            silence,
            slots: Vec::new(),
            free: Vec::new(),
            timers: Timers::default(),
            primaries: HashMap::new(),
            touched: HashSet::new(),
        }
    }

    pub(super) fn touch(&mut self, primary: SocketAddr) {
        self.touched.insert(primary);
    }

    pub(super) fn take_touched(&mut self) -> HashSet<SocketAddr> {
        std::mem::take(&mut self.touched)
    }

    pub(super) fn wake_at(&self) -> Option<Instant> {
        self.timers.next_due()
    }

    fn open(&self) -> usize {
        self.slots.len() - self.free.len()
    }

    /// An equal part of the sockets for each primary, so one that stalls holds back no other.
    pub(super) fn room(&mut self, primary: SocketAddr, waiting: usize, primaries: usize) -> usize {
        let left = upstream::left();
        let part = (self.open() + left) / 2 / primaries.max(1);
        let primary = self.primaries.entry(primary).or_default();
        let wanted = waiting + primary.unanswered.in_flight();
        let asked = primary.unanswered.room(wanted, Duration::ZERO);
        let most = primary.most_open.unwrap_or(usize::MAX);
        let most = most.min(part).min(primary.open + left).max(1);
        asked.min(most.saturating_sub(primary.open))
    }

    pub(super) fn start(
        &mut self,
        poller: &Poller,
        job: SecondaryRefreshJob,
        remote_serial: Option<u32>,
        current: Option<Zone>,
        tsig_keys: &TsigKeys,
    ) -> Result<(), Box<(SecondaryRefreshJob, String)>> {
        let current = current.filter(|_| !job.force_axfr);
        let (query, boundary) = match &current {
            Some(current) => (
                build_ixfr_query(current),
                Boundary::Ixfr(IxfrSequence::new(current)),
            ),
            None => (
                build_axfr_query(&job.entry.name),
                Boundary::Axfr(AxfrSequence::new(&job.entry.name)),
            ),
        };
        let address = job.entry.primary_addr();
        let slot = self.free.pop().unwrap_or_else(|| {
            self.slots.push(None);
            self.slots.len() - 1
        });
        let asked = encode(&job, query, tsig_keys)
            .and_then(|request| Ok((request, connect(poller, address, slot as u32)?)));
        let (request, (stream, watch)) = match asked {
            Ok(asked) => asked,
            Err(error) => {
                self.free.push(slot);
                return Err(Box::new((job, error)));
            }
        };
        let now = Instant::now();
        self.slots[slot] = Some(Transfer {
            job,
            remote_serial,
            current,
            stream,
            watch,
            request,
            boundary,
            step: Step::Connecting,
            length: [0; 2],
            wire: Vec::new(),
            length_and_wire_read: 0,
            messages: Vec::new(),
            share: budget::share(),
            unanswered_since: Some(now),
            last_moved: now,
        });
        self.timers.arm(slot, now + self.silence);
        let primary = self.primaries.entry(address).or_default();
        primary.unanswered.departed();
        primary.open += 1;
        Ok(())
    }

    pub(super) fn retain(&mut self, mut keep: impl FnMut(&SecondaryRefreshJob) -> bool) {
        for slot in 0..self.slots.len() {
            let dropped = self.slots[slot].take_if(|transfer| !keep(&transfer.job));
            if let Some(transfer) = dropped {
                self.close(slot, &transfer, |window, _| window.landed(None));
            }
        }
    }

    fn close(
        &mut self,
        slot: usize,
        transfer: &Transfer,
        never_answered: impl FnOnce(&mut Window, Instant),
    ) -> &mut Primary {
        self.free.push(slot);
        let address = transfer.job.entry.primary_addr();
        self.touched.insert(address);
        let primary = self.primaries.entry(address).or_default();
        primary.open -= 1;
        if let Some(asked) = transfer.unanswered_since {
            never_answered(&mut primary.unanswered, asked);
        }
        primary
    }

    fn end(
        &mut self,
        slot: usize,
        transfer: Transfer,
        result: Result<(), Stopped>,
        now: Instant,
    ) -> Ended {
        let primary = self.close(slot, &transfer, |window, asked| window.lost(asked, now));
        let crowded = match &result {
            Ok(()) => transfer.is_refused_as_busy(),
            Err(stopped) => matches!(stopped, Stopped::Cut(_)),
        };
        if crowded && primary.open > 0 {
            primary.turned_away();
            return Ended::TurnedAway(transfer.job, transfer.remote_serial);
        }
        match result {
            Ok(()) => {
                primary.received();
                Ended::Received(Box::new(transfer.into_prepared()))
            }
            Err(Stopped::Cut(error) | Stopped::Broken(error)) => Ended::Failed(transfer.job, error),
        }
    }

    pub(super) fn poll(&mut self, poller: &Poller, ready: &[Ready], now: Instant) -> Vec<Ended> {
        let mut ended = Vec::new();
        for &Ready { tag, .. } in ready.iter().filter(|event| event.tag & WAITER == 0) {
            let slot = tag as usize;
            let Some(mut transfer) = self.slots[slot].take() else {
                continue;
            };
            let advanced = transfer.advance(now).and_then(|progress| {
                if let Progress::Waiting = progress {
                    let interest = transfer.interest();
                    transfer
                        .watch
                        .follow(poller, &transfer.stream, interest, tag)
                        .map_err(|error| {
                            Stopped::Cut(format!("Could not watch the XFR connection: {error}"))
                        })?;
                }
                Ok(progress)
            });
            if !transfer.messages.is_empty() {
                self.answered(&mut transfer, now);
            }
            let result = match advanced {
                Ok(Progress::Waiting) => {
                    self.slots[slot] = Some(transfer);
                    continue;
                }
                Ok(Progress::Finished) => Ok(()),
                Err(stopped) => Err(stopped),
            };
            ended.push(self.end(slot, transfer, result, now));
        }
        while let Some(slot) = self.timers.due(now) {
            let Some(transfer) = &self.slots[slot] else {
                continue;
            };
            let until = transfer.last_moved + self.silence;
            if until > now {
                self.timers.arm(slot, until);
            } else if let Some(transfer) = self.slots[slot].take() {
                let silent = Stopped::Cut("Timed out waiting for the primary".into());
                ended.push(self.end(slot, transfer, Err(silent), now));
            }
        }
        ended
    }

    fn answered(&mut self, transfer: &mut Transfer, now: Instant) {
        let Some(asked) = transfer.unanswered_since.take() else {
            return;
        };
        let address = transfer.job.entry.primary_addr();
        let round_trip = now.saturating_duration_since(asked);
        let primary = self.primaries.entry(address).or_default();
        primary.unanswered.landed(Some(round_trip));
        self.touched.insert(address);
    }
}

fn encode(
    job: &SecondaryRefreshJob,
    mut query: Message,
    tsig_keys: &TsigKeys,
) -> Result<EncodedXfrRequest, String> {
    let key = tsig_keys
        .find(job.entry.tsig_key.as_deref())
        .map(Arc::as_ref);
    if job.entry.tsig_key.is_some() && key.is_none() {
        return Err("Could not find the TSIG key for the secondary zone".into());
    }
    query.header.id = u16::from_ne_bytes(onetdns_core::random_array());
    encode_xfr_request(query, key)
}

fn connect(
    poller: &Poller,
    address: SocketAddr,
    tag: u32,
) -> Result<(upstream::Socket<TcpStream>, Watch), String> {
    let any = match address {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let started = upstream::start_connect(address, any).and_then(|stream| {
        let _ = stream.set_nodelay(true);
        let mut watch = Watch::default();
        watch.follow(poller, &stream, Interest::Write, tag)?;
        Ok((stream, watch))
    });
    started.map_err(|error| format!("Could not start the XFR TCP connection: {error}"))
}

#[cfg(test)]
#[path = "../../../tests/unit/zones/secondary/receive.rs"]
mod tests;
