//! One resolution's exchanges: its own socket, the servers of the current step asked in turn, and
//! replies matched to what was sent.

use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use onetdns_proto::{Message, Name, RecordType};

use crate::exchange::{make_query, questions_case_exact, MAX_EXCHANGES_PER_QUERY};
use crate::response::response_usable_for_iteration;
use crate::walk::{IterationContext, IterationState, NextQuery, PendingReferral, StepOutcome};
use crate::Recursor;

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
    /// Socket for this resolution alone, which randomizes the source port.
    pub(super) sock: UdpSocket,

    /// Family of `sock`; a target in the other family needs a new socket.
    sock_v6: bool,
    pub(super) session_deadline: Instant,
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

/// Non-blocking socket bound for the target's address family.
fn bind_outgoing(target: SocketAddr) -> Option<UdpSocket> {
    let sock = match onetdns_core::udp::bind(onetdns_forward::outgoing_bind(target)) {
        Ok(sock) => sock,
        Err(error) => {
            record_bind_failure(&error);
            return None;
        }
    };
    if let Err(error) = sock.set_nonblocking(true) {
        record_bind_failure(&error);
        return None;
    }
    Some(sock)
}

/// Running out of file descriptors fails here first. This runs per query, so only power-of-two
/// counts are logged.
fn record_bind_failure(error: &std::io::Error) {
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let count = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        onetdns_core::warn!(event = "recurse.outgoing_bind_failed", count = count, %error, "Could not open a socket for recursive queries");
    }
}

pub(super) enum SessionEnd {
    Done(Message),
    Failed(crate::RecurseError),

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
    /// Starts from the cached delegation, else from the root.
    pub(super) fn start(
        r: &Recursor,
        qname: Name,
        qtype: RecordType,
        budget: Duration,
        now: Instant,
    ) -> Option<Self> {
        let start = r
            .cached_walk_start(&qname, qtype, true)
            .unwrap_or_else(|| crate::walk::WalkStart::root(r.roots.clone()));
        Self::start_at(r, qname, qtype, start, budget, now)
    }

    pub(super) fn start_at(
        r: &Recursor,
        qname: Name,
        qtype: RecordType,
        start: crate::walk::WalkStart,
        budget: Duration,
        now: Instant,
    ) -> Option<Self> {
        let state = IterationState::start(start);
        let step_cap = r.max_referrals + qname.num_labels() + 2;

        let sock = bind_outgoing((std::net::Ipv4Addr::UNSPECIFIED, 0).into())?;
        let mut s = Self {
            qname,
            qtype,
            state,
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
            sock,
            sock_v6: false,
            session_deadline: now + budget,
            steps: 0,
            step_cap,
            collect_ds: r.is_validating(),
            keys_seen: 0,
            keys_ahead: None,
        };
        if s.send_next(r, now).is_err() {
            return None;
        }
        Some(s)
    }

    /// Sends the next query; an error means no server is left.
    fn send_next(&mut self, r: &Recursor, now: Instant) -> Result<(), crate::RecurseError> {
        self.steps += 1;
        if self.steps > self.step_cap {
            return Err(crate::RecurseError::NoReachableNs);
        }
        let ctx = make_ctx(&self.qname, self.qtype, self.collect_ds);
        self.plan = self.state.next_query(&ctx);
        let ladder = r.ask_order(&self.state.servers, &self.state.zone)?;
        // Reserve time for names whose addresses are not resolved yet. Same rule as the sync path's
        // `query_any_reserving`.
        let candidates = ladder.len() + self.state.unresolved_ns.len();
        self.per_server =
            (r.timeout / candidates.clamp(1, 4) as u32).max(Duration::from_millis(300));
        self.ladder = ladder;
        self.next_idx = 0;
        self.attempts.clear();
        self.fire_next(r, now)
            .map_err(|()| crate::RecurseError::NoReachableNs)
    }

    /// Sends to the next server in `ladder`, recording a server that cannot be sent to as failed
    /// and moving on. Running out of servers is not an error while exchanges are pending. 0x20 case
    /// mixing happens here.
    fn fire_next(&mut self, r: &Recursor, now: Instant) -> Result<(), ()> {
        while let Some(&target) = self.ladder.get(self.next_idx) {
            if !self.attempts.is_empty() && self.sock_v6 != target.is_ipv6() {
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
            let wire = q.try_encode().map_err(|_| ())?;
            if !self.use_socket_for(target) || self.sock.send_to(&wire, target).is_err() {
                r.infra_fail(target.ip(), &self.state.zone);
                continue;
            }
            self.attempts.push(Attempt {
                sent: q,
                target,
                deadline: (now + self.per_server).min(self.session_deadline),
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

    /// Reopens `sock` when the target's family differs; false if that fails.
    fn use_socket_for(&mut self, target: SocketAddr) -> bool {
        if self.sock_v6 == target.is_ipv6() {
            return true;
        }
        match bind_outgoing(target) {
            Some(sock) => {
                self.sock = sock;
                self.sock_v6 = target.is_ipv6();
                true
            }
            None => false,
        }
    }

    /// Drops timed-out exchanges as failures, then asks the next server when nothing is pending or
    /// `ask_next_at` has passed. Errors when no server is left and nothing is pending.
    pub(super) fn on_timers(&mut self, r: &Recursor, now: Instant) -> Result<(), ()> {
        let zone = &self.state.zone;
        self.attempts.retain(|attempt| {
            let live = now < attempt.deadline;
            if !live {
                r.infra_fail(attempt.target.ip(), zone);
            }
            live
        });
        if self.attempts.is_empty()
            || (now >= self.ask_next_at && self.attempts.len() < MAX_EXCHANGES_PER_QUERY)
        {
            if self.next_idx >= self.ladder.len() && self.attempts.is_empty() {
                return Err(());
            }
            if self.next_idx < self.ladder.len() {
                return self.fire_next(r, now);
            }
        }
        Ok(())
    }

    /// Earliest exchange deadline or `ask_next_at`.
    pub(super) fn next_wake(&self) -> Option<Instant> {
        let deadline = self.attempts.iter().map(|attempt| attempt.deadline).min();
        let ask_next = (self.next_idx < self.ladder.len()
            && self.attempts.len() < MAX_EXCHANGES_PER_QUERY)
            .then_some(self.ask_next_at);
        deadline.into_iter().chain(ask_next).min()
    }

    /// Reads a reply and returns it with the exchange it answers.
    ///
    /// Transaction ID, question, and 0x20 case must all match; this is the check that stops forged
    /// replies.
    pub(super) fn try_recv(&mut self, r: &Recursor) -> Option<(Message, Attempt)> {
        if self.attempts.is_empty() {
            return None;
        }
        let matched = RECV_BUFFER.with(|slot| {
            let mut buf = slot.borrow_mut();
            loop {
                match self.sock.recv_from(&mut buf) {
                    Ok((n, from)) => {
                        let Some(resp) = Message::parse_udp_reply(&buf[..n]) else {
                            continue;
                        };
                        let Some(idx) = self.attempts.iter().position(|attempt| {
                            attempt.target == from && attempt.sent.header.id == resp.header.id
                        }) else {
                            continue;
                        };
                        let sent = &self.attempts[idx].sent;
                        if r.caps_for_id && !questions_case_exact(&resp.questions, &sent.questions)
                        {
                            continue;
                        }
                        // A truncated reply has empty sections and fails the checks below. Dropping
                        // it there skips the TCP fallback and waits out the exchange timeout.
                        if resp.header.truncated {
                            return Some((resp, idx));
                        }
                        if !response_usable_for_iteration(&resp, sent, &self.state.zone) {
                            continue;
                        }
                        return Some((resp, idx));
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => return None,
                    Err(_) => return None,
                }
            }
        });
        matched.map(|(resp, idx)| (resp, self.attempts.swap_remove(idx)))
    }

    /// Advances one step; decisions come from the sync path's `advance`.
    pub(super) fn on_response(
        &mut self,
        r: &Recursor,
        resp: Message,
        answered: Attempt,
        now: Instant,
    ) -> Option<SessionEnd> {
        r.infra_success(
            answered.target.ip(),
            &self.state.zone,
            answered.sent_at.elapsed(),
        );
        for attempt in self.attempts.drain(..) {
            r.record_rtt_at_least(attempt.target.ip(), attempt.sent_at.elapsed());
        }

        if resp.header.truncated {
            return Some(SessionEnd::NeedsSync);
        }
        let ctx = make_ctx(&self.qname, self.qtype, self.collect_ds);
        match r.advance(&mut self.state, resp, &self.plan, &ctx) {
            StepOutcome::Done(final_msg) => Some(SessionEnd::Done(final_msg)),
            StepOutcome::Continue => match self.send_next(r, now) {
                Ok(()) => None,
                Err(error) => Some(SessionEnd::Failed(error)),
            },
            StepOutcome::NeedNsAddrs { missing, pending } => {
                Some(SessionEnd::NeedAddrs { missing, pending })
            }
            // The lane has no separate DS query; this rare zone cut goes to the sync path.
            StepOutcome::NeedDs { .. } => Some(SessionEnd::NeedsSync),
            StepOutcome::Failed(error) => Some(SessionEnd::Failed(error)),
        }
    }

    pub(super) fn resume_with_addrs(
        &mut self,
        r: &Recursor,
        mut pending: PendingReferral,
        addrs: Vec<SocketAddr>,
        addr_ttl: Option<u32>,
        now: Instant,
    ) -> Option<SessionEnd> {
        pending.addrs.extend(addrs);

        pending.address_ttl = crate::ttl::min_optional_ttl(pending.address_ttl, addr_ttl);
        let ctx = make_ctx(&self.qname, self.qtype, self.collect_ds);
        match r.finish_referral(&mut self.state, &ctx, pending) {
            StepOutcome::Done(final_msg) => Some(SessionEnd::Done(final_msg)),
            StepOutcome::Continue => match self.send_next(r, now) {
                Ok(()) => None,
                Err(error) => Some(SessionEnd::Failed(error)),
            },
            StepOutcome::NeedNsAddrs { .. } | StepOutcome::NeedDs { .. } => {
                Some(SessionEnd::Failed(crate::RecurseError::NoReachableNs))
            }
            StepOutcome::Failed(error) => Some(SessionEnd::Failed(error)),
        }
    }
}
