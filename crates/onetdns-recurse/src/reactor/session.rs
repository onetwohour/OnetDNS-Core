//! One walk and its exchanges: the servers of each step asked in turn, and replies matched to what
//! was sent.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use onetdns_core::poll::{handle, Handle};
use onetdns_core::upstream::{Udp, UdpSockets};
use onetdns_forward::{AuthorityExchange, EncryptedRoute, ForwardError};
use onetdns_proto::{Message, Name, RecordType};

use super::budget::QueryBudget;
use crate::exchange::{make_query, Over, Rung, MAX_EXCHANGES_PER_QUERY};
use crate::keys::keyed_steps;
use crate::nameservers::NsLookups;
use crate::response::response_usable_for_iteration;
use crate::trace::rtrace;
use crate::ttl::min_optional_ttl;
use crate::walk::{NextQuery, PendingReferral, StepOutcome, Walk, WalkStart};
use crate::{RecurseError, Recursor};

/// What a session opens and watches its sockets with.
pub(super) struct Place<'p, 'a> {
    pub(super) udp: &'p mut UdpSockets<'a>,
    /// The session's slot.
    pub(super) tag: u32,
    /// No socket is left for a session that already has one.
    pub(super) crowded: bool,
}

struct Attempt {
    rung: Rung,
    /// Kept as sent; the reply is matched against it.
    sent: Message,
    sent_at: Instant,
    deadline: Instant,
    /// When to look at it though its socket is quiet.
    due: Instant,
    /// None for one over the session's UDP socket.
    connection: Option<Box<AuthorityExchange>>,
}

impl Attempt {
    fn is_over_udp(&self) -> bool {
        self.connection.is_none()
    }

    /// Whether `socket` is its connection's.
    fn waits_on(&self, socket: Handle) -> bool {
        let connection = self.connection.as_ref();
        connection.is_some_and(|connection| connection.waits_on(socket))
    }
}

/// A walk without a server to ask, until an address is found for one.
pub(super) struct AddressWait {
    pub(super) lookups: NsLookups,
    pub(super) found: Vec<SocketAddr>,
    ttl: Option<u32>,
    after: After,
}

enum After {
    /// A delegation that came without a usable address.
    Descend(Box<PendingReferral>),
    /// Every server known failed, for this reason.
    AskAgain(RecurseError),
}

impl AddressWait {
    fn new(lookups: NsLookups, after: After) -> Self {
        Self {
            lookups,
            found: Vec::new(),
            ttl: None,
            after,
        }
    }

    /// Leaves out a server of `walk` that failed already.
    pub(super) fn add(&mut self, r: &Recursor, walk: &Walk, addrs: &[IpAddr], ttl: u32) {
        let failed: &[SocketAddr] = match &self.after {
            After::AskAgain(_) => &walk.step().servers,
            After::Descend(_) => &[],
        };
        let known = self.found.len();
        let servers = addrs.iter().map(|&ip| SocketAddr::new(ip, r.port));
        self.found
            .extend(servers.filter(|server| !failed.contains(server)));
        if self.found.len() > known {
            self.ttl = min_optional_ttl(self.ttl, Some(ttl));
        }
    }
}

pub(super) enum SessionEnd {
    Done(Message),
    Failed(RecurseError),
    /// Not over: `resume` it once an address is found.
    NeedAddress(AddressWait),
}

pub(super) struct Session {
    pub(super) walk: Walk,
    pub(super) validate: bool,
    /// The walk began at a cached delegation.
    from_cache: bool,
    pub(super) budget: QueryBudget,
    steps: usize,
    /// One step a label and one a delegation; only answers that lead nowhere take more.
    step_cap: usize,
    plan: NextQuery,
    /// The cut whose DS the step asks for.
    ds_of: Option<Box<PendingReferral>>,
    /// Exchanges the step has not started, the next one last.
    left: Vec<Rung>,
    per_server: Duration,
    attempts: Vec<Attempt>,
    /// When to start the next exchange beside the one under way. None while no socket is to be had
    /// for it, until that one ends.
    ask_next_at: Option<Instant>,
    /// The step's last reply that could not be used.
    unusable: Option<Message>,
    /// The server whose reply the walk went on from last.
    pub(super) answered_by: Option<SocketAddr>,
    /// For IPv4 and IPv6, this walk's alone and kept from step to step.
    udp: [Option<Udp>; 2],
}

impl Session {
    /// Begins at `start`, else at the closest cached delegation, else at the root. `ask` sends the
    /// first query.
    pub(super) fn new(
        r: &Recursor,
        qname: Name,
        qtype: RecordType,
        validate: bool,
        start: Option<WalkStart>,
        budget: QueryBudget,
    ) -> Self {
        let cached = match start {
            Some(_) => None,
            None => r.cached_walk_start(&qname, qtype, validate),
        };
        let from_cache = cached.is_some();
        let step_cap = r.max_referrals + qname.num_labels() + 2;
        let start = start
            .or(cached)
            .unwrap_or_else(|| WalkStart::root(r.roots.clone()));
        let walk = Walk::start(qname, qtype, start, validate);
        Self {
            plan: walk.next_query(),
            walk,
            validate,
            from_cache,
            budget,
            steps: 1,
            step_cap,
            ds_of: None,
            left: Vec::new(),
            per_server: Duration::ZERO,
            attempts: Vec::new(),
            ask_next_at: None,
            unusable: None,
            answered_by: None,
            udp: [None, None],
        }
    }

    pub(super) fn ask(
        &mut self,
        r: &Recursor,
        place: &mut Place<'_, '_>,
        now: Instant,
    ) -> Option<SessionEnd> {
        if !self.budget.take_query() {
            return Some(SessionEnd::Failed(RecurseError::TooManyQueries));
        }
        if now >= self.budget.deadline {
            return Some(SessionEnd::Failed(RecurseError::NoResponse));
        }
        self.unusable = None;
        let (servers, zone) = (self.walk.servers(), self.walk.zone());
        if let Err(error) = r.rungs(servers, zone, now, &mut self.left) {
            return Some(self.exhausted(r, error, now));
        }
        self.per_server = r.per_server_timeout(&self.left, self.walk.lookups.left(r));
        self.go_on_asking(r, place, now)
    }

    fn step(
        &mut self,
        r: &Recursor,
        place: &mut Place<'_, '_>,
        now: Instant,
    ) -> Option<SessionEnd> {
        self.steps += 1;
        if self.steps > self.step_cap {
            return Some(SessionEnd::Failed(RecurseError::TooManyReferrals));
        }
        self.plan = self.walk.next_query();
        self.ask(r, place, now)
    }

    /// What `error` leads to: a walk that began at a cached delegation begins again at the root,
    /// as the servers cached may be gone.
    pub(super) fn start_over(
        &mut self,
        r: &Recursor,
        place: &mut Place<'_, '_>,
        error: RecurseError,
        now: Instant,
    ) -> Option<SessionEnd> {
        if !self.from_cache || error.is_shortage() {
            return Some(SessionEnd::Failed(error));
        }
        r.deleg_evict_path(&self.walk.qname);
        // The servers that failed know its ports, and could forge what the root answers there.
        self.close(place.udp);
        self.walk = Walk::start(
            std::mem::take(&mut self.walk.qname),
            self.walk.qtype,
            WalkStart::root(r.roots.clone()),
            self.validate,
        );
        self.from_cache = false;
        self.ds_of = None;
        self.steps = 1;
        self.plan = self.walk.next_query();
        self.ask(r, place, now)
    }

    /// Starts the exchanges that are due. The step is over once none is under way and none is left
    /// to start.
    fn go_on_asking(
        &mut self,
        r: &Recursor,
        place: &mut Place<'_, '_>,
        now: Instant,
    ) -> Option<SessionEnd> {
        if now >= self.budget.deadline {
            self.left.clear();
        }
        loop {
            let under_way = self.attempts.len();
            let due = under_way == 0
                || under_way < MAX_EXCHANGES_PER_QUERY
                    && self.ask_next_at.is_some_and(|at| at <= now);
            if !due {
                return None;
            }
            let Some(rung) = self.left.pop() else {
                return (under_way == 0)
                    .then(|| self.step_over(r, place, now))
                    .flatten();
            };
            match self.start_attempt(r, rung, place, now) {
                Ok(()) => {
                    self.ask_next_at = Some(now + r.rung_patience(rung).min(self.per_server));
                }
                Err(error) => {
                    let failed = self.failed(r, rung, &error, Duration::ZERO, now);
                    if failed.is_some() {
                        return failed;
                    }
                }
            }
        }
    }

    fn start_attempt(
        &mut self,
        r: &Recursor,
        rung: Rung,
        place: &mut Place<'_, '_>,
        now: Instant,
    ) -> Result<(), ForwardError> {
        let server = rung.endpoint;
        let over_udp = matches!(rung.over, Over::Plain) && !r.authority_over_tcp();
        self.close_idle(over_udp.then_some(server), place.udp);
        let udp = &mut self.udp[family(server)];
        if place.crowded && !self.attempts.is_empty() && !(over_udp && udp.is_some()) {
            return Err(ForwardError::Busy);
        }

        let mut sent = make_query(&self.plan.mname, self.plan.mtype);
        sent.header.id = u16::from_le_bytes(onetdns_core::rng::ephemeral_random_array::<2>());
        r.apply_outgoing_case(&mut sent);
        let time_left = self.budget.deadline.saturating_duration_since(now);
        let deadline = now + self.per_server.min(time_left);
        let connection = match rung.over {
            Over::Plain if over_udp => {
                let udp = match udp {
                    Some(udp) => udp,
                    closed => {
                        let source = onetdns_forward::outgoing_bind(server);
                        let opened = place.udp.open(source, place.tag);
                        closed.insert(opened.inspect_err(note_no_socket)?)
                    }
                };
                onetdns_forward::with_query_wire(&sent, |wire| udp.send_to(wire, server))??;
                None
            }
            Over::Plain | Over::Tcp => Some(AuthorityExchange::tcp(server, &sent, deadline)?),
            Over::Encrypted(encryption) => {
                let route = EncryptedRoute {
                    endpoint: server,
                    encryption,
                };
                Some(AuthorityExchange::encrypted(route, &sent, deadline)?)
            }
        };
        self.attempts.push(Attempt {
            rung,
            sent,
            sent_at: now,
            deadline,
            due: if over_udp { deadline } else { now },
            connection: connection.map(Box::new),
        });
        Ok(())
    }

    /// Closes the UDP sockets no exchange is waited for on, except the one to ask `next` from.
    fn close_idle(&mut self, next: Option<SocketAddr>, sockets: &mut UdpSockets<'_>) {
        for (of, udp) in self.udp.iter_mut().enumerate() {
            let waiting = self.attempts.iter().filter(|attempt| attempt.is_over_udp());
            let mut servers = waiting.map(|attempt| attempt.rung.endpoint).chain(next);
            let idle = !servers.any(|server| family(server) == of);
            if let Some(udp) = udp.take_if(|_| idle) {
                sockets.close(udp);
            }
        }
    }

    /// An exchange ended without an answer after `given`, so the next is due.
    fn failed(
        &mut self,
        r: &Recursor,
        rung: Rung,
        error: &ForwardError,
        given: Duration,
        now: Instant,
    ) -> Option<SessionEnd> {
        rtrace!(
            "No answer from {}: name={}, type={:?}, error={:?}",
            rung.endpoint,
            self.plan.mname.to_ascii_lower(),
            self.plan.mtype,
            error
        );
        let (ip, zone) = (rung.endpoint.ip(), self.walk.zone());
        self.ask_next_at = Some(now);
        match error {
            ForwardError::Busy if !self.attempts.is_empty() => {
                self.left.push(rung);
                self.ask_next_at = None;
            }
            // It says nothing about the server in plaintext, which is asked next.
            _ if rung.is_encrypted() => {}
            ForwardError::Busy => return Some(SessionEnd::Failed(RecurseError::Busy)),
            ForwardError::Timeout => r.infra_timeout(ip, zone, given, self.per_server),
            _ => r.infra_fail(ip, zone),
        }
        None
    }

    /// No server is left to ask, or no time.
    fn step_over(
        &mut self,
        r: &Recursor,
        place: &mut Place<'_, '_>,
        now: Instant,
    ) -> Option<SessionEnd> {
        match self.unusable.take() {
            None => Some(self.exhausted(r, RecurseError::NoResponse, now)),
            // Servers that cannot answer a minimized name may answer the whole one.
            Some(reply) if !self.plan.is_final => self.go_on_from(r, place, reply, now),
            Some(_) => Some(self.exhausted(r, RecurseError::NoReachableNs, now)),
        }
    }

    /// Every server known failed for `error`; the zone may have others whose address is not known.
    fn exhausted(&mut self, r: &Recursor, error: RecurseError, now: Instant) -> SessionEnd {
        if now < self.budget.deadline && self.walk.lookups.left(r) > 0 {
            let lookups = std::mem::take(&mut self.walk.lookups);
            SessionEnd::NeedAddress(AddressWait::new(lookups, After::AskAgain(error)))
        } else {
            SessionEnd::Failed(error)
        }
    }

    pub(super) fn waits_on(&self, socket: Handle) -> bool {
        let mut udp = self.udp.iter().flatten();
        udp.any(|udp| handle(&**udp) == socket)
            || self.attempts.iter().any(|attempt| attempt.waits_on(socket))
    }

    /// The poller found `socket` ready, which the session waits on.
    pub(super) fn on_ready(
        &mut self,
        r: &Recursor,
        place: &mut Place<'_, '_>,
        socket: Handle,
        now: Instant,
    ) -> Option<SessionEnd> {
        let connection = self.attempts.iter_mut().find(|at| at.waits_on(socket));
        if let Some(attempt) = connection {
            attempt.due = now;
            return self.on_timers(r, place, now);
        }
        let mut open = self.udp.iter().flatten();
        let udp = open.find(|udp| handle(&***udp) == socket)?;
        // One datagram per call, so a flood of forged ones at this port cannot keep the thread from
        // the other sockets; the poller reports the socket again while more wait.
        let received = onetdns_core::udp::receive(udp, |bytes, from| {
            Message::parse_udp_reply(bytes).map(|reply| (reply, from))
        });
        let (reply, from) = received.ok().flatten()?;
        self.on_datagram(r, place, reply, from, now)
    }

    /// The server's address, the ID and the question must match what was sent, or the reply may be
    /// forged. One that is cut short, or does not echo the name's case, sends the query to the same
    /// server over TCP, which a forger cannot answer.
    fn on_datagram(
        &mut self,
        r: &Recursor,
        place: &mut Place<'_, '_>,
        reply: Message,
        from: SocketAddr,
        now: Instant,
    ) -> Option<SessionEnd> {
        let at = self.attempts.iter().position(|attempt| {
            let sent = &attempt.sent;
            attempt.is_over_udp()
                && attempt.rung.endpoint == from
                && onetdns_forward::validate_response(sent, &reply, Some(sent.header.id)).is_ok()
        })?;
        let answered = self.attempts.swap_remove(at);
        let rtt = now.saturating_duration_since(answered.sent_at);
        let echoed = !r.caps_for_id || reply.questions == answered.sent.questions;
        if echoed && !reply.header.truncated {
            return self.on_reply(r, place, answered, reply, Some(rtt), now);
        }
        if echoed {
            r.record_rtt(from.ip(), rtt);
        }
        self.left.push(Rung {
            over: Over::Tcp,
            ..answered.rung
        });
        self.ask_next_at = Some(now);
        self.go_on_asking(r, place, now)
    }

    pub(super) fn on_timers(
        &mut self,
        r: &Recursor,
        place: &mut Place<'_, '_>,
        now: Instant,
    ) -> Option<SessionEnd> {
        let mut at = 0;
        while let Some(attempt) = self.attempts.get_mut(at) {
            if attempt.due > now {
                at += 1;
                continue;
            }
            let result = match &mut attempt.connection {
                None => Err(ForwardError::Timeout),
                Some(connection) => {
                    match connection.advance(&attempt.sent, place.udp.poller, place.tag) {
                        Some(result) => result,
                        None => {
                            attempt.due = connection.wake_by();
                            at += 1;
                            continue;
                        }
                    }
                }
            };
            let mut ended = self.attempts.swap_remove(at);
            let mut rtt = None;
            if let Some(connection) = ended.connection.take() {
                rtt = connection.rtt();
                connection.close(place.udp.poller, &result);
            }
            let end = match result {
                Ok(reply) => return self.on_reply(r, place, ended, reply, rtt, now),
                Err(error) => {
                    let given = ended.deadline.saturating_duration_since(ended.sent_at);
                    self.failed(r, ended.rung, &error, given, now)
                }
            };
            if end.is_some() {
                return end;
            }
        }
        self.go_on_asking(r, place, now)
    }

    fn on_reply(
        &mut self,
        r: &Recursor,
        place: &mut Place<'_, '_>,
        answered: Attempt,
        reply: Message,
        rtt: Option<Duration>,
        now: Instant,
    ) -> Option<SessionEnd> {
        let (ip, zone) = (answered.rung.endpoint.ip(), self.walk.zone());
        let encrypted = answered.rung.is_encrypted();
        if encrypted {
            // It would answer the same in plaintext.
            self.left.retain(|rung| rung.endpoint.ip() != ip);
        }
        if !response_usable_for_iteration(&reply, &answered.sent, zone) {
            r.infra_protocol_error(ip, zone);
            self.unusable = Some(reply);
            self.ask_next_at = Some(now);
            return self.go_on_asking(r, place, now);
        }
        match rtt {
            Some(rtt) => r.infra_success(ip, zone, rtt),
            None => r.infra_answered(ip, zone),
        }
        if !encrypted {
            self.probe_encryption(r, ip, &answered.sent);
        }
        self.give_up_the_rest(r, now);
        self.answered_by = Some(answered.rung.endpoint);
        self.go_on_from(r, place, reply, now)
    }

    /// Also at the zone's other servers, which the next query may ask.
    fn probe_encryption(&self, r: &Recursor, answered: IpAddr, request: &Message) {
        let Some(encryption) = r.opportunistic else {
            return;
        };
        encryption.probe(answered, request);
        let under_way = self.attempts.iter().map(|attempt| &attempt.rung);
        for rung in self.left.iter().rev().chain(under_way) {
            if !rung.is_encrypted() {
                encryption.probe(rung.endpoint.ip(), request);
            }
        }
    }

    /// Drops the exchanges still under way, noting how long each went unanswered. One over
    /// encryption may include a handshake, so it is no RTT sample; when it outlasted its patience,
    /// later queries do not wait on that route.
    fn give_up_the_rest(&mut self, r: &Recursor, now: Instant) {
        for attempt in self.attempts.drain(..) {
            let Rung { endpoint, over, .. } = attempt.rung;
            let waited = now.saturating_duration_since(attempt.sent_at);
            match (over, r.opportunistic) {
                (Over::Encrypted(encryption), Some(routes)) => {
                    if waited >= r.rung_patience(attempt.rung) {
                        routes.outlasted(EncryptedRoute {
                            endpoint,
                            encryption,
                        });
                    }
                }
                _ => {
                    let connecting = attempt.connection.and_then(|connection| connection.rtt());
                    let asked = waited.saturating_sub(connecting.unwrap_or_default());
                    r.record_rtt_at_least(endpoint.ip(), asked);
                }
            }
        }
    }

    fn go_on_from(
        &mut self,
        r: &Recursor,
        place: &mut Place<'_, '_>,
        reply: Message,
        now: Instant,
    ) -> Option<SessionEnd> {
        let outcome = match self.ds_of.take() {
            Some(mut cut) => {
                let mut evidence = reply.answers;
                evidence.extend(reply.authorities);
                cut.ds_evidence = Some(evidence);
                r.descend(&mut self.walk, *cut)
            }
            None => r.advance(&mut self.walk, reply, &self.plan),
        };
        self.follow(r, place, outcome, now)
    }

    fn follow(
        &mut self,
        r: &Recursor,
        place: &mut Place<'_, '_>,
        outcome: StepOutcome,
        now: Instant,
    ) -> Option<SessionEnd> {
        match outcome {
            StepOutcome::Done(answer) => Some(SessionEnd::Done(answer)),
            StepOutcome::Continue => self.step(r, place, now),
            StepOutcome::NeedAddress(mut pending) => {
                let lookups = std::mem::take(&mut pending.lookups);
                Some(SessionEnd::NeedAddress(AddressWait::new(
                    lookups,
                    After::Descend(pending),
                )))
            }
            StepOutcome::NeedDs(cut) => {
                self.plan = NextQuery::ds(&cut.zone);
                self.ds_of = Some(cut);
                self.ask(r, place, now)
            }
            StepOutcome::Failed(error) => Some(SessionEnd::Failed(error)),
        }
    }

    pub(super) fn resume(
        &mut self,
        r: &Recursor,
        place: &mut Place<'_, '_>,
        wait: AddressWait,
        now: Instant,
    ) -> Option<SessionEnd> {
        let AddressWait {
            lookups,
            found,
            ttl,
            after,
        } = wait;
        match after {
            After::Descend(mut pending) => {
                pending.lookups = lookups;
                pending.addrs.extend(found);
                pending.address_ttl = min_optional_ttl(pending.address_ttl, ttl);
                let outcome = r.finish_referral(&mut self.walk, *pending);
                self.follow(r, place, outcome, now)
            }
            After::AskAgain(error) if found.is_empty() => Some(SessionEnd::Failed(error)),
            After::AskAgain(_) => {
                self.walk.lookups = lookups;
                self.walk.add_servers(&found);
                r.deleg_extend(self.walk.zone(), &found, ttl.unwrap_or(0));
                self.ask(r, place, now)
            }
        }
    }

    /// Where to ask for the keys of the next zone the walk entered, unless they are known, being
    /// fetched, or not needed to validate the answer.
    pub(super) fn next_unkeyed(
        &mut self,
        r: &Recursor,
        fetches: &HashMap<Vec<u8>, usize>,
    ) -> Option<WalkStart> {
        let Walk {
            qname,
            chain,
            keys_seen,
            ..
        } = &mut self.walk;
        let seen = std::mem::replace(keys_seen, chain.len());
        if !self.validate || seen == chain.len() || r.is_domain_insecure(qname) {
            return None;
        }
        let mut key = [0; 255];
        let mut under_way = |zone: &Name| {
            let key = zone.canonical_key_into(&mut key);
            key.is_some_and(|key| fetches.contains_key(key))
        };
        let (at, step) = keyed_steps(chain)
            .enumerate()
            .skip(seen)
            .find(|(_, step)| r.lacks_keys(step) && !under_way(&step.zone))?;
        *keys_seen = at + 1;
        Some(WalkStart::at(step))
    }

    /// When to call `on_timers` though no socket is ready.
    pub(super) fn next_wake(&self) -> Option<Instant> {
        let may_ask = !self.left.is_empty() && self.attempts.len() < MAX_EXCHANGES_PER_QUERY;
        let ask_next = self.ask_next_at.filter(|_| may_ask);
        let due = self.attempts.iter().map(|attempt| attempt.due);
        due.chain(ask_next).min()
    }

    pub(super) fn sockets(&self) -> usize {
        let connections = self
            .attempts
            .iter()
            .filter(|attempt| !attempt.is_over_udp());
        self.udp.iter().flatten().count() + connections.count()
    }

    /// Gives up its UDP sockets, and with them their ports.
    pub(super) fn close(&mut self, sockets: &mut UdpSockets<'_>) {
        for udp in self.udp.iter_mut().filter_map(Option::take) {
            sockets.close(udp);
        }
    }
}

/// Which of a session's UDP sockets reaches `server`.
fn family(server: SocketAddr) -> usize {
    usize::from(server.is_ipv6())
}

/// Running out of upstream sockets or file descriptors fails here first. This runs per query, so
/// only power-of-two counts are logged.
fn note_no_socket(error: &std::io::Error) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let count = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        onetdns_core::warn!(event = "recurse.outgoing_bind_failed", count = count, %error, "Could not open a socket for recursive queries");
    }
}
