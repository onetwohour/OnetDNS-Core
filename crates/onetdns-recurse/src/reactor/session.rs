//! One resolution's exchanges: its own socket, the servers of the current step asked in turn, and
//! replies matched to what was sent.

use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use onetdns_core::poll::{Interest, Poller};
use onetdns_core::upstream;
use onetdns_proto::{Message, Name, RecordType};

use super::budget::QueryBudget;
use super::Parked;
use crate::exchange::{make_query, MAX_EXCHANGES_PER_QUERY};
use crate::response::response_usable_for_iteration;
use crate::ttl::min_optional_ttl;
use crate::walk::{
    IterationContext, IterationState, NextQuery, PendingReferral, StepOutcome, WalkStart,
};
use crate::{RecurseError, Recursor};

pub(super) enum Start {
    /// At the closest cached delegation, else the root. When the answer is `validated`, only a
    /// delegation whose keys are known will do.
    Closest {
        validated: bool,
    },
    At(WalkStart),
}

#[derive(Clone, Copy)]
pub(super) struct Place<'a> {
    pub(super) poller: &'a Poller,
    pub(super) slot: usize,
}

struct Socket {
    socket: upstream::Socket<UdpSocket>,
    v6: bool,
}

/// An outstanding query to one server.
pub(super) struct Attempt {
    /// Kept as sent; replies are matched against it.
    sent: Message,
    target: SocketAddr,
    deadline: Instant,
    sent_at: Instant,
}

/// State of one resolution; the sync path keeps the same things in locals.
pub(super) struct Session {
    pub(super) qname: Name,
    pub(super) qtype: RecordType,
    pub(super) state: IterationState,
    from_cache: bool,
    plan: NextQuery,
    /// Servers to ask at this step, in order.
    ladder: Vec<SocketAddr>,
    /// Index of the next server in `ladder`.
    next_idx: usize,
    per_server: Duration,
    /// Outstanding exchanges. The next server is asked while earlier ones are still pending, so
    /// there can be several; the first usable reply wins. Same rule as the sync path's
    /// `query_any_reserving`.
    attempts: Vec<Attempt>,
    /// Ask the next server too if nothing usable has arrived by then.
    ask_next_at: Instant,
    /// A server of this step was skipped because no socket was free for its address family, so
    /// failing the step proves nothing about the name.
    unasked: bool,
    /// The last reply to this step that could not be used. A minimized name still leads on from it.
    unusable: Option<Message>,
    /// Socket for this resolution alone, which randomizes the source port. Open from the first
    /// query until the session ends or waits on another slot.
    sock: Option<Socket>,
    pub(super) budget: QueryBudget,
    steps: usize,
    /// Stops the walk even when referrals loop.
    step_cap: usize,
    /// Collect DS evidence at each delegation; set only when validating.
    ///
    /// Children resolving nameserver addresses turn it off: their results are not validated, and
    /// with it on, a zone cut seen in the answer section would push the parent to the sync path to
    /// fetch DS.
    pub(super) collect_ds: bool,
    /// Chain steps already looked at for a DNSKEY fetch ahead of validation; the chain only grows.
    pub(super) keys_seen: usize,
    /// Zone of the last fetch started ahead.
    pub(super) keys_ahead: Option<Vec<u8>>,
}

thread_local! {

    static RECV_BUFFER: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(vec![0; 65_535]);
}

/// `QuotaExceeded` means no socket was to be had, so the server goes unasked.
fn open_outgoing(
    target: SocketAddr,
    place: Place<'_>,
) -> std::io::Result<upstream::Socket<UdpSocket>> {
    let opened = upstream::udp(onetdns_forward::outgoing_bind(target)).and_then(|sock| {
        sock.set_nonblocking(true)?;
        place
            .poller
            .add(&*sock, Interest::Read, place.slot as u32)?;
        Ok(sock)
    });
    if let Err(error) = &opened {
        record_open_failure(error);
    }
    opened
}

/// Running out of upstream sockets or file descriptors fails here first. This runs per query, so
/// only power-of-two counts are logged.
fn record_open_failure(error: &std::io::Error) {
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let count = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        onetdns_core::warn!(event = "recurse.outgoing_bind_failed", count = count, %error, "Could not open a socket for recursive queries");
    }
}

pub(super) enum SessionEnd {
    Done(Message),
    Failed(RecurseError),

    NeedsSync,
    NeedAddrs {
        missing: Vec<Name>,
        pending: Box<PendingReferral>,
    },
}

fn make_ctx(qname: &Name, qtype: RecordType, collect_ds: bool) -> IterationContext<'_> {
    IterationContext {
        qname,
        qtype,
        total: qname.num_labels(),
        do_bit: true,
        collect_ds,
    }
}

impl Session {
    pub(super) fn start(
        r: &Recursor,
        qname: Name,
        qtype: RecordType,
        start: Start,
        budget: QueryBudget,
        place: Place<'_>,
        now: Instant,
    ) -> Result<Self, RecurseError> {
        let collect_ds = r.is_validating() && !matches!(start, Start::Closest { validated: false });
        let (start, from_cache) = match start {
            Start::At(start) => (start, false),
            Start::Closest { validated } => match r.cached_walk_start(&qname, qtype, validated) {
                Some(start) => (start, true),
                None => (WalkStart::root(r.roots.clone()), false),
            },
        };
        let state = IterationState::start(start);
        let step_cap = r.max_referrals + qname.num_labels() + 2;
        let mut s = Self {
            qname,
            qtype,
            state,
            from_cache,
            plan: NextQuery {
                target: 0,
                is_final: false,
                mname: Name::root(),
                mtype: qtype,
            },
            ladder: Vec::new(),
            next_idx: 0,
            per_server: Duration::ZERO,
            attempts: Vec::new(),
            ask_next_at: now,
            unasked: false,
            unusable: None,
            sock: None,
            budget,
            steps: 0,
            step_cap,
            collect_ds,
            keys_seen: 0,
            keys_ahead: None,
        };
        let end = match s.send_next(r, place, now) {
            Err(SessionEnd::Failed(error)) => s.start_over(r, place, error, now),
            sent => sent.err(),
        };
        match end {
            None => Ok(s),
            Some(SessionEnd::Failed(error)) => Err(error),
            // A walk's first step has no name servers left to resolve and no reply to go on from.
            Some(_) => Err(RecurseError::NoReachableNs),
        }
    }

    /// What `error` leads to: a walk that began at a cached delegation begins again at the root,
    /// as the servers cached may be gone.
    pub(super) fn start_over(
        &mut self,
        r: &Recursor,
        place: Place<'_>,
        error: RecurseError,
        now: Instant,
    ) -> Option<SessionEnd> {
        if !self.from_cache || error.is_shortage() {
            return Some(SessionEnd::Failed(error));
        }
        r.deleg_evict_path(&self.qname);
        self.from_cache = false;
        self.state = IterationState::start(WalkStart::root(r.roots.clone()));
        self.steps = 0;
        self.keys_seen = 0;
        // The servers that failed know its port, and could forge what the root answers there.
        self.close();
        self.send_next(r, place, now).err()
    }

    /// Sends the next query, or says how the session ends when it cannot.
    fn send_next(
        &mut self,
        r: &Recursor,
        place: Place<'_>,
        now: Instant,
    ) -> Result<(), SessionEnd> {
        self.steps += 1;
        if self.steps > self.step_cap {
            return Err(SessionEnd::Failed(RecurseError::TooManyReferrals));
        }
        if !self.budget.take_query() {
            return Err(SessionEnd::Failed(RecurseError::TooManyQueries));
        }
        if now >= self.budget.deadline {
            return Err(SessionEnd::Failed(RecurseError::NoResponse));
        }
        self.attempts.clear();
        self.unasked = false;
        self.unusable = None;
        let ctx = make_ctx(&self.qname, self.qtype, self.collect_ds);
        self.plan = self.state.next_query(&ctx);
        let ladder = r
            .ask_order(&self.state.servers, &self.state.zone)
            .map_err(|error| self.exhausted(error, now))?;
        // Names whose addresses are not resolved yet get a share too, as in `query_any_reserving`.
        self.per_server = r.per_server_timeout(ladder.len() + self.state.unresolved_ns.len());
        self.ladder = ladder;
        self.next_idx = 0;
        self.fire_next(r, place, now)
            .map_err(|()| self.exhausted(RecurseError::NoResponse, now))
    }

    pub(super) fn budget_left(&self, now: Instant) -> Option<QueryBudget> {
        (now < self.budget.deadline).then(|| self.budget.clone())
    }

    /// Gives up the socket, and with it its port and its place among the upstream sockets.
    pub(super) fn close(&mut self) {
        self.sock = None;
    }

    /// How the session ends once no server of this step is left to ask, or no time: `otherwise`
    /// says why, unless one was skipped for want of a socket.
    pub(super) fn exhausted(&self, otherwise: RecurseError, now: Instant) -> SessionEnd {
        if self.unasked {
            SessionEnd::Failed(RecurseError::Busy)
        } else if self.state.unresolved_ns.is_empty() || now >= self.budget.deadline {
            SessionEnd::Failed(otherwise)
        } else {
            // Some names still lack addresses. The lane cannot go back and resolve them, so the
            // sync path takes over.
            SessionEnd::NeedsSync
        }
    }

    /// Sends to the next server in `ladder`, moving on past one that cannot be sent to. Running out
    /// of servers is not an error while exchanges are pending. 0x20 case mixing happens here.
    fn fire_next(&mut self, r: &Recursor, place: Place<'_>, now: Instant) -> Result<(), ()> {
        while let Some(&target) = self.ladder.get(self.next_idx) {
            let other_family = self
                .sock
                .as_ref()
                .is_some_and(|sock| sock.v6 != target.is_ipv6());
            if other_family && !self.attempts.is_empty() {
                // A new socket cannot receive replies to pending exchanges, so wait for them to
                // finish.
                self.ask_next_at = self
                    .attempts
                    .iter()
                    .map(|attempt| attempt.deadline)
                    .max()
                    .unwrap_or(now);
                return Ok(());
            }
            self.next_idx += 1;
            let ctx = make_ctx(&self.qname, self.qtype, self.collect_ds);
            let mut q = make_query(&self.plan.mname, self.plan.mtype, ctx.do_bit);
            q.header.id = u16::from_le_bytes(onetdns_core::rng::ephemeral_random_array::<2>());
            r.apply_outgoing_case(&mut q);
            let sent = onetdns_forward::with_query_wire(&q, |wire| {
                self.socket_for(target, place)
                    .and_then(|sock| sock.send_to(wire, target))
            })
            .map_err(|_| ())?;
            if let Err(error) = sent {
                self.not_sent(r, target, &error);
                continue;
            }
            self.attempts.push(Attempt {
                sent: q,
                target,
                deadline: now
                    + self
                        .per_server
                        .min(self.budget.deadline.saturating_duration_since(now)),
                sent_at: now,
            });
            self.ask_next_at = now + r.server_patience(target.ip()).min(self.per_server);
            return Ok(());
        }
        if self.attempts.is_empty() {
            Err(())
        } else {
            Ok(())
        }
    }

    /// Holds a failed send against `target`, unless no socket was free for it, which says nothing
    /// about the server.
    pub(super) fn not_sent(&mut self, r: &Recursor, target: SocketAddr, error: &std::io::Error) {
        if error.kind() == ErrorKind::QuotaExceeded {
            self.unasked = true;
        } else {
            r.infra_fail(target.ip(), &self.state.zone);
        }
    }

    fn socket_for(&mut self, target: SocketAddr, place: Place<'_>) -> std::io::Result<&UdpSocket> {
        let v6 = target.is_ipv6();
        // One of the other family closes first, so the new one can take its place.
        let sock = match self.sock.take().filter(|sock| sock.v6 == v6) {
            Some(sock) => sock,
            None => Socket {
                socket: open_outgoing(target, place)?,
                v6,
            },
        };
        Ok(&self.sock.insert(sock).socket)
    }

    /// The step is over once no server is left and nothing is pending, or the query's time is up.
    pub(super) fn on_timers(
        &mut self,
        r: &Recursor,
        place: Place<'_>,
        now: Instant,
    ) -> Option<SessionEnd> {
        let (zone, per_server) = (&self.state.zone, self.per_server);
        self.attempts.retain(|attempt| {
            let live = now < attempt.deadline;
            if !live {
                let given = attempt.deadline - attempt.sent_at;
                r.infra_timeout(attempt.target.ip(), zone, given, per_server);
            }
            live
        });
        let ask_next = self.attempts.is_empty()
            || (now >= self.ask_next_at && self.attempts.len() < MAX_EXCHANGES_PER_QUERY);
        if now < self.budget.deadline && (!ask_next || self.fire_next(r, place, now).is_ok()) {
            return None;
        }
        let error = match self.unusable.take() {
            None => RecurseError::NoResponse,
            // Servers that cannot answer a minimized name may answer the whole one.
            Some(resp) if !self.plan.is_final && !self.unasked => {
                return self.go_on_from(r, place, resp, now);
            }
            Some(_) => RecurseError::NoReachableNs,
        };
        Some(self.exhausted(error, now))
    }

    /// Earliest exchange deadline or `ask_next_at`.
    pub(super) fn next_wake(&self) -> Option<Instant> {
        let deadline = self.attempts.iter().map(|attempt| attempt.deadline).min();
        let ask_next = (self.next_idx < self.ladder.len()
            && self.attempts.len() < MAX_EXCHANGES_PER_QUERY)
            .then_some(self.ask_next_at);
        deadline.into_iter().chain(ask_next).min()
    }

    /// The next datagram, with the exchange it answers; None when none has arrived or it answers
    /// none. One datagram per call, so a flood of forged ones at this port cannot keep the thread
    /// from the other sockets; the poller reports the socket again while more wait.
    ///
    /// Transaction ID, question, and 0x20 case must all match; this is the check that stops forged
    /// replies.
    pub(super) fn try_recv(&mut self, r: &Recursor) -> Option<(Message, Attempt)> {
        let sock = &self.sock.as_ref()?.socket;
        let (resp, from) = RECV_BUFFER.with(|buf| {
            let mut buf = buf.borrow_mut();
            let (n, from) = sock.recv_from(&mut buf).ok()?;
            Some((Message::parse_udp_reply(&buf[..n])?, from))
        })?;
        let idx = self
            .attempts
            .iter()
            .position(|Attempt { target, sent, .. }| {
                *target == from
                    && onetdns_forward::validate_response(sent, &resp, Some(sent.header.id)).is_ok()
                    && (!r.caps_for_id || resp.questions == sent.questions)
            })?;
        Some((resp, self.attempts.swap_remove(idx)))
    }

    /// Asks the next server at once when the reply to `answered` is of no use.
    pub(super) fn on_response(
        &mut self,
        r: &Recursor,
        place: Place<'_>,
        resp: Message,
        answered: Attempt,
        now: Instant,
    ) -> Option<SessionEnd> {
        let (ip, zone) = (answered.target.ip(), &self.state.zone);
        // A truncated reply has empty sections, which look of no use.
        if !resp.header.truncated && !response_usable_for_iteration(&resp, &answered.sent, zone) {
            r.infra_protocol_error(ip, zone);
            self.unusable = Some(resp);
            self.ask_next_at = now;
            return self.on_timers(r, place, now);
        }
        r.infra_success(ip, zone, answered.sent_at.elapsed());
        for attempt in self.attempts.drain(..) {
            r.record_rtt_at_least(attempt.target.ip(), attempt.sent_at.elapsed());
        }
        if resp.header.truncated {
            return Some(SessionEnd::NeedsSync);
        }
        self.go_on_from(r, place, resp, now)
    }

    /// Advances one step; decisions come from the sync path's `advance`.
    fn go_on_from(
        &mut self,
        r: &Recursor,
        place: Place<'_>,
        resp: Message,
        now: Instant,
    ) -> Option<SessionEnd> {
        let ctx = make_ctx(&self.qname, self.qtype, self.collect_ds);
        let outcome = r.advance(&mut self.state, resp, &self.plan, &ctx);
        self.follow(r, place, outcome, now)
    }

    fn follow(
        &mut self,
        r: &Recursor,
        place: Place<'_>,
        outcome: StepOutcome,
        now: Instant,
    ) -> Option<SessionEnd> {
        match outcome {
            StepOutcome::Done(answer) => Some(SessionEnd::Done(answer)),
            StepOutcome::Continue => self.send_next(r, place, now).err(),
            StepOutcome::NeedNsAddrs { missing, pending } => {
                Some(SessionEnd::NeedAddrs { missing, pending })
            }
            // The lane has no separate DS query; this rare zone cut goes to the sync path.
            StepOutcome::NeedDs { .. } => Some(SessionEnd::NeedsSync),
            StepOutcome::Failed(error) => Some(SessionEnd::Failed(error)),
        }
    }

    pub(super) fn resume(
        &mut self,
        r: &Recursor,
        place: Place<'_>,
        parked: Parked,
        now: Instant,
    ) -> Option<SessionEnd> {
        let mut pending = *parked.pending;
        pending.addrs.extend(parked.addrs);
        pending.address_ttl = min_optional_ttl(pending.address_ttl, parked.addr_ttl);
        pending.unresolved = parked.missing.collect();
        let ctx = make_ctx(&self.qname, self.qtype, self.collect_ds);
        let outcome = r.finish_referral(&mut self.state, &ctx, pending);
        self.follow(r, place, outcome, now)
    }
}
