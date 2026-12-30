//! The lane of one thread that reads queries: it answers what the wire path can and keeps the other
//! queries it can resolve in flight, without a thread waiting on any of them.

use std::collections::HashMap;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use onetdns_control::{PendingResponse, RequestTimer};
use onetdns_core::isolation::{catch_request, RequestPanicked};
use onetdns_core::memory::queue_room;
use onetdns_core::poll::{Poller, Ready};
use onetdns_core::{
    AclDecision, ClientInfo, FilterVerdict, RateDecision, RateLimiter, RewriteTarget, Snapshot,
    Uptime,
};
use onetdns_filter::BlockEngine;
use onetdns_forward::reactor::{Completion, ForwardReactor, Submit, Token};
use onetdns_forward::Forwarder;
use onetdns_proto::{DnsClass, Edns, Message, RecordType, Writer};
use onetdns_recurse::reactor::{Reactor, SubmitOutcome};
use onetdns_runtime::{
    encode_for, max_udp, Asker, Lane, LaneDisposition, LaneSink, Now, RequestCtx, Tag,
    WireDisposition,
};

use crate::cache::wire::{scan_query, ScannedQuery};
use crate::cache::{CacheEpoch, CacheHandle};
use crate::native::handler::WirePacket;
use crate::native::query::{
    answer_edns, is_client_hop_option, strip_client_hop_edns, QueryScope, Resolved,
};
use crate::native::response::{answer_ips, postprocess};
use crate::native::{
    ddr_owner, forward_failure, forwarded_answer, recurse_failure, InflightGuard, LaneRuntime,
    NativeBackend, NativeFeatures, NativeServer, Recursion, ResolveOutcome, MAX_LARGE_QUERY_BYTES,
};

static SHARES: AtomicUsize = AtomicUsize::new(0);

/// An even share of the sockets the process may hold toward upstreams, which the generations of all
/// lanes split between them.
struct Share {
    whole: usize,
}

impl Share {
    fn new() -> Self {
        SHARES.fetch_add(1, Ordering::Relaxed);
        Self {
            whole: onetdns_core::upstream::limit(),
        }
    }

    fn sockets(&self) -> usize {
        (self.whole / SHARES.load(Ordering::Relaxed)).max(1)
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        SHARES.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) struct ServerLane<'a> {
    server: &'a NativeServer,
    poller: &'a Poller,
    /// The one in force, and those it replaced that still have queries in flight.
    generations: Vec<Generation<'a>>,
}

/// The queries in flight on one generation of the cache and resolver.
struct Generation<'a> {
    runtime: Arc<LaneRuntime>,
    /// None once it has panicked: it may have lost track of its queries.
    engine: Option<Box<Engine<'a>>>,
    /// No more than its share of sockets: one that joined a resolution costs less than one that
    /// started it.
    clients: HashMap<Token, Client<'a>>,
    next: Token,
    share: Share,
}

enum Engine<'a> {
    Recurse {
        recursion: Arc<Recursion>,
        reactor: Reactor<'a>,
    },
    Forward {
        forwarder: Arc<Forwarder>,
        reactor: ForwardReactor<'a>,
    },
}

struct Client<'a> {
    query: LaneQuery,
    packet: Box<[u8]>,
    permit: InflightGuard<'a>,
}

struct LaneQuery {
    asker: Asker,
    received: Instant,
    /// Without the options that end at this server.
    request: Message,
    /// The OPT of the answer.
    edns: Option<Edns>,
    client: ClientInfo<'static>,
    /// Read when the query was let in. An answer chosen under these conditions and tagged with
    /// later ones would keep going out after they changed.
    features: Snapshot<NativeFeatures>,
    filter: Snapshot<BlockEngine>,
    /// Taken before the query was resolved, and the only generation its answer is stored under.
    /// None for one that joined a resolution in flight, whose answer the first to ask stores.
    epoch: Option<CacheEpoch>,
    /// The answer suits every client, so the wire path may keep it.
    shared: bool,
}

impl Lane for ServerLane<'_> {
    fn submit(
        &mut self,
        packet: &[u8],
        ctx: &RequestCtx<'_>,
        tag: Tag,
        received: Instant,
        now: Now,
        out: &mut Writer,
    ) -> LaneDisposition {
        let packet = WirePacket::new(packet, &self.server.features);
        let arrived = Now {
            instant: received,
            ..now
        };
        match self.server.wire_local(&packet, ctx, out, arrived) {
            WireDisposition::Respond => LaneDisposition::Respond,
            WireDisposition::Drop => {
                out.clear();
                LaneDisposition::Respond
            }
            WireDisposition::Fallback => self
                .resolve(&packet, ctx, tag, received, now, out)
                .unwrap_or(LaneDisposition::Fallback),
        }
    }

    fn has_room(&mut self) -> bool {
        let features = self.server.features.load();
        match &features.lane_runtime {
            Some(runtime) if features.reactor_resolves() => {
                let mut generations = self.generations.iter_mut();
                let in_force = generations.find(|generation| generation.serves(runtime));
                in_force.is_none_or(Generation::has_room)
            }
            _ => true,
        }
    }

    fn busy(&self) -> bool {
        self.generations.iter().any(Generation::busy)
    }

    fn next_wake(&self) -> Option<Instant> {
        let wakes = self.generations.iter().filter_map(Generation::next_wake);
        wakes.min()
    }

    fn advance(
        &mut self,
        ready: &[Ready],
        now: Instant,
        out: &mut Writer,
        sink: &mut dyn LaneSink,
    ) {
        for generation in &mut self.generations {
            generation.advance(self.server, ready, now, out, sink);
        }
        let features = self.server.features.load();
        self.generations.retain(|generation| {
            let mut in_force = features.lane_runtime.iter();
            generation.busy() || in_force.any(|runtime| generation.serves(runtime))
        });
    }
}

impl<'a> ServerLane<'a> {
    pub(crate) fn new(server: &'a NativeServer, poller: &'a Poller) -> Self {
        Self {
            server,
            poller,
            generations: Vec::new(),
        }
    }

    /// None leaves the query to the synchronous path, which checks and records all of it: nothing
    /// is recorded here before the lane is sure to answer, and a limiter's charge is refunded.
    fn resolve(
        &mut self,
        packet: &WirePacket,
        ctx: &RequestCtx,
        tag: Tag,
        received: Instant,
        now: Now,
        out: &mut Writer,
    ) -> Option<LaneDisposition> {
        let server = self.server;
        let features = packet.features();
        if !features.reactor_resolves() {
            return None;
        }
        let runtime = features.lane_runtime.as_ref()?;
        let mut query = server.lane_query(packet, ctx, tag, received)?;
        let client = query.client;
        if let Some(outcome) = runtime.cache.lane_answer(&query.request) {
            if query.may_redirect(&outcome)
                || server.rate_limiters.check(&client) == RateDecision::Throttle
            {
                return None;
            }
            let _timer = RequestTimer::start_at(received);
            onetdns_forward::clear_response_source();
            if let Some(recorder) = server.events() {
                recorder.record_cache(true);
                onetdns_forward::note_cache_hit();
            }
            let scanned = packet.shared().map(|(scanned, _)| scanned);
            server.lane_reply(&mut query, outcome, scanned, now.uptime, out);
            return Some(LaneDisposition::Respond);
        }
        let generation = self.generation(runtime)?;
        let permit = InflightGuard::take(&server.inflight, features.inflight_max)?;
        if server.rate_limiters.check(&client) == RateDecision::Throttle {
            return None;
        }
        let disposition = match generation.start(query, packet.bytes, permit, now.instant) {
            Submit::Accepted | Submit::Merged => return Some(LaneDisposition::Submitted),
            Submit::Full => Some(LaneDisposition::Full),
            Submit::Rejected => None,
        };
        server.rate_limiters.refund(&client);
        disposition
    }

    /// None when `runtime` has no resolver.
    fn generation(&mut self, runtime: &Arc<LaneRuntime>) -> Option<&mut Generation<'a>> {
        let mut generations = self.generations.iter();
        let at = generations.position(|generation| generation.serves(runtime));
        if at.is_none() {
            self.generations
                .push(Generation::new(runtime, self.poller)?);
        }
        let at = at.unwrap_or(self.generations.len() - 1);
        Some(&mut self.generations[at])
    }
}

impl<'a> Generation<'a> {
    fn new(runtime: &Arc<LaneRuntime>, poller: &'a Poller) -> Option<Self> {
        let engine = Engine::new(runtime.resolver.as_ref()?, poller);
        Some(Self {
            runtime: runtime.clone(),
            engine: Some(Box::new(engine)),
            clients: HashMap::new(),
            next: 0,
            share: Share::new(),
        })
    }

    fn serves(&self, runtime: &Arc<LaneRuntime>) -> bool {
        self.engine.is_some() && Arc::ptr_eq(&self.runtime, runtime)
    }

    fn busy(&self) -> bool {
        !self.clients.is_empty()
    }

    /// Whether `start` would take a query unlike those in flight.
    fn has_room(&mut self) -> bool {
        let sockets = self.share.sockets();
        let engine = self.engine.as_mut();
        self.clients.len() < sockets && engine.is_some_and(|engine| engine.has_room(sockets))
    }

    fn next_wake(&self) -> Option<Instant> {
        match &self.engine {
            Some(engine) => engine.next_wake(),
            // Its clients are handed over at once.
            None => self.busy().then(Instant::now),
        }
    }

    fn start(
        &mut self,
        mut query: LaneQuery,
        packet: &[u8],
        permit: InflightGuard<'a>,
        now: Instant,
    ) -> Submit {
        let sockets = self.share.sockets();
        if self.clients.len() >= sockets {
            return Submit::Full;
        }
        let token = self.next;
        let submit = |engine: &mut Engine| engine.submit(&query.request, token, sockets, now);
        let submitted = drive(&mut self.engine, submit).unwrap_or(Submit::Rejected);
        match submitted {
            Submit::Accepted => {}
            Submit::Merged => query.epoch = None,
            Submit::Full | Submit::Rejected => return submitted,
        }
        self.next = token.wrapping_add(1);
        let packet = packet.into();
        let client = Client {
            query,
            packet,
            permit,
        };
        self.clients.insert(token, client);
        submitted
    }

    fn advance(
        &mut self,
        server: &NativeServer,
        ready: &[Ready],
        now: Instant,
        out: &mut Writer,
        sink: &mut dyn LaneSink,
    ) {
        let mut waiting = Waiting {
            clients: &mut self.clients,
            cache: &self.runtime.cache,
            server,
            out,
            sink,
        };
        let ran = drive(&mut self.engine, |engine| {
            engine.advance(ready, now);
            engine.settle(&mut waiting);
        });
        if ran.is_none() {
            for (_, client) in self.clients.drain() {
                client.hand_over(server, sink);
            }
        }
        if let Some(room) = queue_room(self.clients.len(), self.clients.capacity()) {
            self.clients.shrink_to(room);
        }
    }
}

/// Runs the engine out of its place, so that one that panics is gone.
fn drive<'a, T>(
    place: &mut Option<Box<Engine<'a>>>,
    run: impl FnOnce(&mut Engine<'a>) -> T,
) -> Option<T> {
    let mut engine = place.take()?;
    let result = run(&mut engine);
    *place = Some(engine);
    Some(result)
}

struct Waiting<'l, 'a> {
    clients: &'l mut HashMap<Token, Client<'a>>,
    cache: &'l CacheHandle,
    server: &'l NativeServer,
    out: &'l mut Writer,
    sink: &'l mut dyn LaneSink,
}

impl Waiting<'_, '_> {
    /// None from `outcome` leaves the query to the synchronous path. A panic ends this query alone.
    fn end(&mut self, token: Token, outcome: impl FnOnce(&Message) -> Option<ResolveOutcome>) {
        let Some(mut client) = self.clients.remove(&token) else {
            return;
        };
        let answered = catch_request(|| {
            onetdns_forward::clear_response_source();
            let outcome = outcome(&client.query.request)?;
            self.answer(&mut client, outcome)
        });
        match answered {
            Ok(Some(())) => self.sink.answer(&client.query.asker, &self.out.buf),
            Ok(None) => client.hand_over(self.server, self.sink),
            Err(RequestPanicked) => self.sink.answer(&client.query.asker, &[]),
        }
    }

    /// None when only the synchronous path can finish the query.
    fn answer(&mut self, client: &mut Client<'_>, mut outcome: ResolveOutcome) -> Option<()> {
        let Client { query, packet, .. } = client;
        self.cache
            .lane_store(query.epoch, &query.request, &mut outcome);
        if query.may_redirect(&outcome) {
            return None;
        }
        let _timer = RequestTimer::start_at(query.received);
        if let Some(recorder) = self.server.events() {
            recorder.record_cache(false);
        }
        let scanned = query.shared.then(|| scan_query(packet)).flatten();
        self.out.clear();
        self.server
            .lane_reply(query, outcome, scanned.as_ref(), Uptime::now(), self.out);
        Some(())
    }
}

impl<'a> Engine<'a> {
    fn new(backend: &NativeBackend, poller: &'a Poller) -> Self {
        match backend {
            NativeBackend::Recurse(recursion) => Engine::Recurse {
                recursion: recursion.clone(),
                reactor: Reactor::new(poller),
            },
            NativeBackend::Forward(forwarder) => Engine::Forward {
                forwarder: forwarder.clone(),
                reactor: ForwardReactor::new(poller),
            },
        }
    }

    /// Whether another query fits within `sockets`, which the reactor keeps to from now on.
    fn has_room(&mut self, sockets: usize) -> bool {
        match self {
            Engine::Recurse { reactor, .. } => {
                reactor.set_sockets(sockets);
                reactor.has_capacity()
            }
            Engine::Forward { forwarder, reactor } => {
                reactor.set_sockets(sockets);
                reactor.has_capacity(forwarder)
            }
        }
    }

    fn submit(&mut self, request: &Message, token: Token, sockets: usize, now: Instant) -> Submit {
        match self {
            Engine::Recurse { recursion, reactor } => {
                reactor.set_sockets(sockets);
                let r = &recursion.recursor;
                let question = &request.questions[0];
                let validate = r.validates(request.header.checking_disabled);
                let name = question.name.clone();
                match reactor.submit(r, name, question.qtype, validate, token, now) {
                    SubmitOutcome::Accepted => Submit::Accepted,
                    SubmitOutcome::Merged => Submit::Merged,
                    SubmitOutcome::Full => Submit::Full,
                }
            }
            Engine::Forward { forwarder, reactor } => {
                reactor.set_sockets(sockets);
                reactor.submit(forwarder, request, token, now)
            }
        }
    }

    fn advance(&mut self, ready: &[Ready], now: Instant) {
        match self {
            Engine::Recurse { recursion, reactor } => {
                reactor.advance(&recursion.recursor, ready, now);
            }
            Engine::Forward { reactor, .. } => reactor.advance(ready, now),
        }
    }

    fn settle(&mut self, waiting: &mut Waiting<'_, '_>) {
        match self {
            Engine::Recurse { recursion, reactor } => {
                for ended in reactor.done.drain(..) {
                    let mut result = ended.result;
                    let mut outcome = |request: &Message, last: bool| match &mut result {
                        Ok(found) => {
                            let answer = if last {
                                std::mem::take(&mut found.message)
                            } else {
                                found.message.clone()
                            };
                            recursion.outcome(request, answer, found)
                        }
                        Err(error) => ResolveOutcome::Failure(recurse_failure(error)),
                    };
                    for token in ended.merged {
                        waiting.end(token, |request| Some(outcome(request, false)));
                    }
                    waiting.end(ended.leader, |request| Some(outcome(request, true)));
                }
            }
            Engine::Forward { forwarder, reactor } => {
                for ended in reactor.done.drain(..) {
                    match ended {
                        Completion::Answer(token, answer, upstream) => waiting.end(token, |_| {
                            onetdns_forward::note_response_source(forwarder.label(upstream));
                            Some(ResolveOutcome::Response(forwarded_answer(answer)))
                        }),
                        Completion::Fail(token, error) => waiting.end(token, |_| {
                            Some(ResolveOutcome::Failure(forward_failure(&error)))
                        }),
                        Completion::Retry(token) => waiting.end(token, |_| None),
                    }
                }
            }
        }
    }

    fn next_wake(&self) -> Option<Instant> {
        match self {
            Engine::Recurse { reactor, .. } => reactor.next_wake(),
            Engine::Forward { reactor, .. } => reactor.next_wake(),
        }
    }
}

impl Client<'_> {
    /// The synchronous path takes a permit and charges the limiters itself.
    fn hand_over(self, server: &NativeServer, sink: &mut dyn LaneSink) {
        drop(self.permit);
        server.rate_limiters.refund(&self.query.client);
        sink.hold(self.query.asker, self.packet, self.query.received);
    }
}

impl LaneQuery {
    /// Whether a rule on the answer's addresses or name servers may give the client another name,
    /// which only the synchronous path can resolve.
    fn may_redirect(&self, outcome: &ResolveOutcome) -> bool {
        let (answer, server_rule) = match outcome {
            ResolveOutcome::Response(answer) => (answer, None),
            ResolveOutcome::NsRule(answer, rule) => (answer, Some(rule)),
            ResolveOutcome::Failure(_) => return false,
        };
        let mut rules = self
            .filter
            .rpz_ip_rules(answer_ips(&answer.answers))
            .chain(server_rule);
        rules.any(|rule| matches!(rule, FilterVerdict::Rewrite(RewriteTarget::Cname(_))))
    }
}

/// Parses a query a lane can resolve. None for one that a layer above the cache and the upstreams
/// answers.
fn resolvable(f: &NativeFeatures, packet: &[u8]) -> Option<Message> {
    if f.harden_large_queries && packet.len() > MAX_LARGE_QUERY_BYTES {
        return None;
    }
    let mut request = Message::parse(packet).ok()?;
    let [question] = request.questions.as_slice() else {
        return None;
    };
    let goes_past = |opt| Edns::options_in(opt).any(|(code, _)| !is_client_hop_option(code));
    if request.header.opcode != 0
        || question.qclass != DnsClass::IN
        || matches!(question.qtype, RecordType(251 | 252))
        || f.minimal_any(&request)
        || f.ddr_enabled && ddr_owner(&question.name)
        || f.chain_only(question.name.as_uncompressed_wire(), question.qtype.0)
        || onetdns_dnssec::tsig::contains_tsig(&request)
        || request.opt().is_some_and(goes_past)
    {
        return None;
    }
    // The synchronous path clears these too, so both find the same cache entry.
    request.header.recursion_available = false;
    request.header.rcode = 0;
    Some(request)
}

impl NativeServer {
    /// None when only the synchronous path can answer the query.
    fn lane_query(
        &self,
        packet: &WirePacket,
        ctx: &RequestCtx,
        tag: Tag,
        received: Instant,
    ) -> Option<LaneQuery> {
        let features = packet.features();
        let epoch = features.lane_runtime.as_ref()?.cache.epoch();
        // The answer is stored under this epoch without checking the conditions again. Under a set
        // replaced before the epoch was taken, it would pass for one of the new conditions.
        if !Arc::ptr_eq(features.as_arc(), self.features.load().as_arc()) {
            return None;
        }
        if self.safe_search.load(Ordering::Relaxed) {
            return None;
        }
        let mut request = resolvable(features, packet.bytes)?;
        let client = self.identify(ctx, Some(&request)).detached()?;
        if self.acl.check(&client) != AclDecision::Allow {
            return None;
        }
        let edns = answer_edns(features, &request, &client).ok()?;
        strip_client_hop_edns(&mut request);
        let shared = packet.shared();
        let filter = match shared {
            Some((_, filter)) => filter.clone(),
            None => self.filter_allowing(client, &request)?,
        };
        Some(LaneQuery {
            asker: Asker {
                src: ctx.src,
                transport: ctx.transport,
                tag,
            },
            received,
            request,
            edns,
            client,
            features: features.clone(),
            filter,
            epoch: Some(epoch),
            shared: shared.is_some(),
        })
    }

    /// The filter in force, when it lets `client` have `request` resolved as it is.
    fn filter_allowing(
        &self,
        client: ClientInfo,
        request: &Message,
    ) -> Option<Snapshot<BlockEngine>> {
        let filter = self.filter.load();
        let question = &request.questions[0];
        let client = filter.client(client);
        let allowed = filter.is_trivially_allow()
            || !client.safe_search().unwrap_or(false)
                && matches!(
                    client.verdict_uncounted(&question.name, question.qtype),
                    FilterVerdict::Allow
                );
        allowed.then_some(filter)
    }

    /// Answers `query` in `out` through the stages the synchronous path ends with, and gives the
    /// wire path the answer under the key of `scanned`. `out` stays empty when the filter drops the
    /// query.
    fn lane_reply(
        &self,
        query: &mut LaneQuery,
        outcome: ResolveOutcome,
        scanned: Option<&ScannedQuery>,
        now: Uptime,
        out: &mut Writer,
    ) {
        let (request, f) = (&query.request, &query.features);
        let question = &request.questions[0];
        let client = query.filter.client(query.client);
        Self::count_fast_answer(&client, &question.name, question.qtype);
        let mut pending = PendingResponse::open(self.events());
        let block_ttl = self.block_ttl.load(Ordering::Acquire);
        let mut scope = QueryScope::new(request, f, block_ttl, client, query.edns.take());
        let reply = match outcome.into_answer() {
            Ok((answer, rule)) => {
                let resolved = Resolved::new(answer, rule, request);
                self.finish(&mut scope, f, None, resolved)
            }
            Err(failure) => ControlFlow::Break(self.fail(&mut scope, &failure)),
        };
        let (response, completed) = match reply {
            ControlFlow::Continue(response) => (response, true),
            ControlFlow::Break(response) => (response, false),
        };
        let Some(mut response) = response else {
            return;
        };
        postprocess(f, &mut response, request);
        let wire = encode_for(query.asker.transport, request, &response, out);
        pending.sent(wire);
        // Datagrams hit what is stored, so it must fit the size they negotiate.
        let stored = completed && wire.len() <= max_udp(request);
        if let (true, Some(scanned), Some(epoch), Some(runtime)) =
            (stored, scanned, query.epoch, &f.lane_runtime)
        {
            let logged = self.events().map(|_| response.answers.as_slice());
            let tag = f.wire_tag(&query.filter);
            runtime.store_wire_response(epoch, scanned.key(), wire, tag, logged, now);
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/native/lane.rs"]
mod tests;
