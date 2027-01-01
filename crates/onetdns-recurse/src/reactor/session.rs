use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use onetdns_core::poll::{handle, Handle};
use onetdns_core::upstream::{Udp, UdpSockets};
use onetdns_forward::{ConnectionExchange, EncryptedRoute, ForwardError, Resend};
use onetdns_proto::{Message, Name, RecordType};

use super::budget::QueryBudget;
use crate::chain::keyed_steps;
use crate::exchange::{answers_within, Asked, Over, Rung, MAX_EXCHANGES_PER_QUERY};
use crate::keys::DsEvidence;
use crate::nameservers::NsLookups;
use crate::response::{is_within, response_usable_for_iteration};
use crate::trace::rtrace;
use crate::ttl::min_optional_ttl;
use crate::walk::{NextQuery, PendingReferral, StepOutcome, Walk, WalkStart};
use crate::{RecurseError, Recursor};

pub(super) struct Place<'p, 'a> {
    pub(super) udp: &'p mut UdpSockets<'a>,
    pub(super) tag: u32,
    pub(super) crowded: bool,
}

struct Attempt {
    rung: Rung,
    asked: Asked,
    sent_at: Instant,
    deadline: Instant,
    due: Instant,
    via: Via,
}

enum Via {
    Udp(Resend),
    Connection(Box<Connected>),
}

struct Connected {
    request: Message,
    exchange: ConnectionExchange,
}

impl Connected {
    fn open(
        asked: &Asked,
        over: Over,
        server: SocketAddr,
        timeout: Duration,
        now: Instant,
    ) -> Result<Self, ForwardError> {
        let request = asked.message();
        let exchange = match over {
            Over::Plain | Over::Tcp => ConnectionExchange::tcp(server, &request, timeout, now),
            Over::Encrypted(encryption) => {
                let route = EncryptedRoute {
                    endpoint: server,
                    encryption,
                };
                ConnectionExchange::encrypted(route, &request, timeout, now)
            }
        };
        Ok(Self {
            exchange: exchange?,
            request,
        })
    }
}

struct Answered {
    rung: Rung,
    asked: Asked,
    rtt: Option<Duration>,
}

impl Attempt {
    fn is_over_udp(&self) -> bool {
        matches!(self.via, Via::Udp(_))
    }

    fn waits_on(&self, socket: Handle) -> bool {
        matches!(&self.via, Via::Connection(connected) if connected.exchange.waits_on(socket))
    }

    fn go_on(
        &mut self,
        udp: &[Option<Udp>; 2],
        place: &Place<'_, '_>,
        now: Instant,
    ) -> Option<Result<Message, ForwardError>> {
        self.due = match &mut self.via {
            Via::Udp(_) if self.deadline <= now => return Some(Err(ForwardError::Timeout)),
            Via::Udp(resend) => {
                if resend.due(now) {
                    if let Err(error) = send(udp, &self.asked, self.rung.endpoint) {
                        return Some(Err(error));
                    }
                }
                resend.at().min(self.deadline)
            }
            Via::Connection(connected) => {
                let Connected { request, exchange } = &mut **connected;
                let result = exchange.advance(request, place.udp.poller, place.tag, now);
                if result.is_some() {
                    return result;
                }
                exchange.wake_by()
            }
        };
        None
    }
}

pub(super) struct AddressWait {
    pub(super) lookups: NsLookups,
    pub(super) found: Vec<SocketAddr>,
    ttl: Option<u32>,
    after: After,
    pub(super) kept: usize,
}

enum After {
    Descend(Box<PendingReferral>),
    AskAgain(RecurseError),
}

impl AddressWait {
    fn new(lookups: NsLookups, after: After) -> Self {
        let pending = match &after {
            After::Descend(pending) => pending.footprint(),
            After::AskAgain(_) => 0,
        };
        Self {
            kept: lookups.footprint() + pending,
            lookups,
            found: Vec::new(),
            ttl: None,
            after,
        }
    }

    pub(super) fn is_for_a_new_zone(&self) -> bool {
        matches!(self.after, After::Descend(_))
    }

    pub(super) fn blocks(&self, walk: &Walk, name: &Name, start: &Name) -> bool {
        let (zone, reached) = match &self.after {
            After::Descend(pending) => (&pending.zone, start.num_labels()),
            After::AskAgain(_) => (walk.zone(), start.num_labels().saturating_sub(1)),
        };
        is_within(name, zone) && reached < zone.num_labels()
    }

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
    NeedAddress(AddressWait),
}

pub(super) struct Session {
    pub(super) walk: Walk,
    pub(super) validate: bool,
    from_cache: bool,
    pub(super) budget: QueryBudget,
    plan: NextQuery,
    ds_of: Option<Box<PendingReferral>>,
    left: Vec<Rung>,
    per_server: Duration,
    attempts: Vec<Attempt>,
    ask_next_at: Option<Instant>,
    unusable: Option<Message>,
    kept: usize,
    pub(super) answered_by: Option<SocketAddr>,
    udp: [Option<Udp>; 2],
}

impl Session {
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
            ds_of: None,
            left: Vec::new(),
            per_server: Duration::ZERO,
            attempts: Vec::new(),
            ask_next_at: None,
            unusable: None,
            kept: 0,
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
        self.kept = self.ds_of.as_ref().map_or(0, |cut| cut.footprint());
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
        self.plan = self.walk.next_query();
        self.ask(r, place, now)
    }

    pub(super) fn start_over(
        &mut self,
        r: &Recursor,
        place: &mut Place<'_, '_>,
        error: RecurseError,
        now: Instant,
    ) -> Option<SessionEnd> {
        if !self.from_cache || self.walk.chain.len() > 1 || error.is_shortage() {
            return Some(SessionEnd::Failed(error));
        }
        r.deleg_evict(self.walk.zone());
        // The servers that failed know its ports, and could forge what those above answer there.
        self.close(place.udp);
        let qname = std::mem::take(&mut self.walk.qname);
        let cached = r.cached_walk_start(&qname, self.walk.qtype, self.validate);
        self.from_cache = cached.is_some();
        let start = cached.unwrap_or_else(|| WalkStart::root(r.roots.clone()));
        self.walk = Walk::start(qname, self.walk.qtype, start, self.validate);
        self.ds_of = None;
        self.plan = self.walk.next_query();
        self.ask(r, place, now)
    }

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
            let Some(rung) = self.next_rung(r, now) else {
                return (under_way == 0)
                    .then(|| self.step_over(r, place, now))
                    .flatten();
            };
            if let Err(error) = self.start_attempt(r, rung, place, now) {
                let failed = self.failed(r, rung, &error, Duration::ZERO, now);
                if failed.is_some() {
                    return failed;
                }
            }
        }
    }

    fn next_rung(&mut self, r: &Recursor, now: Instant) -> Option<Rung> {
        let may_answer = |rung: &Rung| r.network.family(rung.endpoint.is_ipv6()).claim(now);
        match self.left.iter().rposition(may_answer) {
            Some(at) => Some(self.left.remove(at)),
            None => self.left.pop(),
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
        let tcp_only = r.network.family(server.is_ipv6()).is_tcp_only();
        let over_udp = matches!(rung.over, Over::Plain) && !tcp_only;
        self.close_idle(over_udp.then_some(server), place.udp);
        let udp = &mut self.udp[family(server)];
        if place.crowded && !self.attempts.is_empty() && !(over_udp && udp.is_some()) {
            return Err(ForwardError::Busy);
        }

        let NextQuery { mname, mtype, .. } = &self.plan;
        let asked = Asked::new(mname.clone(), *mtype, r.outgoing_case());
        let time_left = self.budget.deadline.saturating_duration_since(now);
        let timeout = self.per_server.min(time_left);
        let deadline = now + timeout;
        let (via, due) = if over_udp {
            if udp.is_none() {
                let source = onetdns_forward::outgoing_bind(server);
                let opened = place.udp.open(source, place.tag);
                *udp = Some(opened.inspect_err(note_no_socket)?);
            }
            send(&self.udp, &asked, server)?;
            let resend = Resend::new(answers_within(rung.srtt), now);
            (Via::Udp(resend), resend.at().min(deadline))
        } else {
            let connected = Connected::open(&asked, rung.over, server, timeout, now)?;
            (Via::Connection(Box::new(connected)), now)
        };
        self.ask_next_at = Some(now + rung.patience());
        // `push` alone would make room for four, and most steps have one.
        self.attempts.reserve_exact(1);
        self.attempts.push(Attempt {
            rung,
            asked,
            sent_at: now,
            deadline,
            due,
            via,
        });
        Ok(())
    }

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
            ForwardError::Timeout => r.infra_timeout(ip, zone, given, self.per_server, now),
            _ => r.infra_fail(ip, zone, now),
        }
        None
    }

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
        // One a call, so a flood of forged datagrams cannot keep the thread from other sockets.
        let received = onetdns_core::udp::receive(udp, |bytes, from| {
            Message::parse_udp_reply(bytes, None).map(|reply| (reply, from))
        });
        let (reply, from) = received.ok().flatten()?;
        self.on_datagram(r, place, reply, from, now)
    }

    /// A mismatch may be forged. A forger cannot answer over TCP.
    fn on_datagram(
        &mut self,
        r: &Recursor,
        place: &mut Place<'_, '_>,
        reply: Message,
        from: SocketAddr,
        now: Instant,
    ) -> Option<SessionEnd> {
        let at = self.attempts.iter().position(|attempt| {
            attempt.is_over_udp()
                && attempt.rung.endpoint == from
                && attempt.asked.is_answered_by(&reply)
        })?;
        let Attempt {
            rung,
            asked,
            sent_at,
            ..
        } = self.attempts.swap_remove(at);
        let rtt = now.saturating_duration_since(sent_at);
        let echoed = !r.caps_for_id || asked.is_name_echoed_by(&reply);
        if echoed && !reply.header.truncated {
            let rtt = Some(rtt);
            return self.on_reply(r, place, Answered { rung, asked, rtt }, reply, now);
        }
        if echoed {
            r.record_rtt(from.ip(), rtt);
        }
        r.network.family(from.is_ipv6()).answered();
        self.left.push(Rung {
            over: Over::Tcp,
            srtt: r.srtt(from.ip()),
            ..rung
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
            let gone_on = (attempt.due <= now).then(|| attempt.go_on(&self.udp, place, now));
            let Some(result) = gone_on.flatten() else {
                at += 1;
                continue;
            };
            let Attempt {
                rung,
                asked,
                sent_at,
                deadline,
                via,
                ..
            } = self.attempts.swap_remove(at);
            let mut rtt = None;
            if let Via::Connection(connected) = via {
                rtt = connected.exchange.rtt();
                connected.exchange.close(place.udp.poller, &result, now);
            }
            let end = match result {
                Ok(reply) => {
                    return self.on_reply(r, place, Answered { rung, asked, rtt }, reply, now)
                }
                Err(error) => {
                    let given = deadline.saturating_duration_since(sent_at);
                    self.failed(r, rung, &error, given, now)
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
        answered: Answered,
        reply: Message,
        now: Instant,
    ) -> Option<SessionEnd> {
        let (ip, zone) = (answered.rung.endpoint.ip(), self.walk.zone());
        r.network.family(ip.is_ipv6()).answered();
        let encrypted = answered.rung.is_encrypted();
        if encrypted {
            // It would answer the same in plaintext.
            self.left.retain(|rung| rung.endpoint.ip() != ip);
        }
        if !response_usable_for_iteration(&reply, &answered.asked.question, zone) {
            r.infra_protocol_error(ip, zone, now);
            if self.unusable.is_none() {
                self.kept += reply.footprint();
                self.unusable = Some(reply);
            }
            self.ask_next_at = Some(now);
            return self.go_on_asking(r, place, now);
        }
        match answered.rtt {
            Some(rtt) => r.infra_success(ip, zone, rtt),
            None => r.infra_answered(ip, zone),
        }
        if !encrypted {
            self.probe_encryption(r, ip, &answered.asked);
        }
        self.give_up_the_rest(r, now);
        if self.ds_of.is_none() {
            self.answered_by = Some(answered.rung.endpoint);
        }
        self.go_on_from(r, place, reply, now)
    }

    fn probe_encryption(&self, r: &Recursor, answered: IpAddr, asked: &Asked) {
        let Some(encryption) = r.opportunistic else {
            return;
        };
        encryption.probe(answered, || asked.message());
        let under_way = self.attempts.iter().map(|attempt| &attempt.rung);
        for rung in self.left.iter().rev().chain(under_way) {
            if !rung.is_encrypted() {
                encryption.probe_unanswered(rung.endpoint.ip(), || asked.message());
            }
        }
    }

    /// One over encryption may include a handshake, so it is no RTT sample.
    fn give_up_the_rest(&mut self, r: &Recursor, now: Instant) {
        for attempt in self.attempts.drain(..) {
            let Rung { endpoint, over, .. } = attempt.rung;
            let waited = now.saturating_duration_since(attempt.sent_at);
            match (over, r.opportunistic) {
                (Over::Encrypted(encryption), Some(routes)) => {
                    if waited >= attempt.rung.patience() {
                        let route = EncryptedRoute {
                            endpoint,
                            encryption,
                        };
                        routes.outlasted(route, now);
                    }
                }
                _ => {
                    let connecting = match attempt.via {
                        Via::Udp(_) => None,
                        Via::Connection(connected) => connected.exchange.rtt(),
                    };
                    if connecting.is_none() && waited >= attempt.rung.patience() {
                        r.network.family(endpoint.is_ipv6()).unanswered(now);
                    }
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
        self.unusable = None;
        self.kept = 0;
        let outcome = match self.ds_of.take() {
            Some(mut cut) => {
                let mut evidence = reply.answers;
                evidence.extend(reply.authorities);
                cut.ds = DsEvidence::of(&evidence, &cut.zone);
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
        mut outcome: StepOutcome,
        now: Instant,
    ) -> Option<SessionEnd> {
        loop {
            let end = match outcome {
                StepOutcome::Continue => return self.step(r, place, now),
                StepOutcome::Answered(answer) => {
                    let plan = self.walk.next_query();
                    outcome = r.advance(&mut self.walk, answer, &plan);
                    continue;
                }
                StepOutcome::NeedDs(cut) => {
                    self.plan = NextQuery::ds(&cut.zone);
                    self.ds_of = Some(cut);
                    return self.ask(r, place, now);
                }
                StepOutcome::NeedAddress(mut pending) => {
                    let lookups = std::mem::take(&mut pending.lookups);
                    SessionEnd::NeedAddress(AddressWait::new(lookups, After::Descend(pending)))
                }
                StepOutcome::Done(answer) => SessionEnd::Done(answer),
                StepOutcome::Failed(error) => SessionEnd::Failed(error),
            };
            return Some(end);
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
            ..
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

    pub(super) fn footprint(&self) -> usize {
        let rungs = self.left.capacity() * std::mem::size_of::<Rung>();
        self.walk.footprint() + self.kept + rungs
    }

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

    pub(super) fn close(&mut self, sockets: &mut UdpSockets<'_>) {
        for udp in self.udp.iter_mut().filter_map(Option::take) {
            sockets.close(udp);
        }
    }
}

fn send(udp: &[Option<Udp>; 2], asked: &Asked, server: SocketAddr) -> Result<(), ForwardError> {
    let udp = udp[family(server)].as_ref().ok_or(ForwardError::Busy)?;
    udp.send_to(asked.wire(&mut [0; Asked::MAX_BYTES]), server)?;
    Ok(())
}

fn family(server: SocketAddr) -> usize {
    usize::from(server.is_ipv6())
}

/// Runs per query, so only powers of two are logged.
fn note_no_socket(error: &std::io::Error) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let count = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        onetdns_core::warn!(event = "recurse.outgoing_bind_failed", count = count, %error, "Could not open a socket for recursive queries");
    }
}
