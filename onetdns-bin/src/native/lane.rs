//! The lane of one UDP worker: it answers what the wire path can and keeps the other queries it can
//! resolve in flight, without a thread waiting on any of them.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use onetdns_control::{PendingResponse, RequestTimer};
use onetdns_core::memory::queue_room;
use onetdns_core::poll::{Poller, Ready};
use onetdns_core::{
    AclDecision, ClientInfo, FilterVerdict, RateDecision, RateLimiter, Snapshot, Uptime,
};
use onetdns_filter::BlockEngine;
use onetdns_forward::reactor::{Completion as Forwarded, ForwardReactor, Submit, Token};
use onetdns_forward::Forwarder;
use onetdns_proto::{DnsClass, Edns, Message, RecordType, Writer};
use onetdns_recurse::reactor::{Completion as Recursed, Reactor, SubmitOutcome};
use onetdns_recurse::{RecurseError, Recursor};
use onetdns_runtime::{
    Lane, LaneDisposition, LaneSink, Now, RequestCtx, Transport, WireDisposition,
};

use crate::cache::wire::{scan_query, ScannedQuery};
use crate::cache::CacheEpoch;
use crate::native::handler::WirePacket;
use crate::native::query::{
    answer_edns, is_client_hop_option, strip_client_hop_edns, QueryScope, Resolved,
};
use crate::native::response::postprocess;
use crate::native::{
    ddr_owner, forward_failure, forwarded_answer, recurse_failure, recursed_answer, InflightGuard,
    LaneResolver, LaneRuntime, NativeFeatures, NativeServer, ResolveFailure, MAX_LARGE_QUERY_BYTES,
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
    /// Encodes the answers, keeping its buffer and compression table between them.
    writer: Writer,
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
        recursor: Arc<Recursor>,
        reactor: Reactor<'a>,
        ended: Vec<Recursed>,
    },
    Forward {
        forwarder: Arc<Forwarder>,
        reactor: ForwardReactor<'a>,
        ended: Vec<Forwarded>,
    },
}

struct Client<'a> {
    query: LaneQuery,
    packet: Box<[u8]>,
    permit: InflightGuard<'a>,
}

struct LaneQuery {
    src: SocketAddr,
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
                .resolve(&packet, ctx, received, now, out)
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

    fn advance(&mut self, ready: &[Ready], now: Instant, sink: &mut dyn LaneSink) {
        for generation in &mut self.generations {
            generation.advance(self.server, ready, now, &mut self.writer, sink);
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
            writer: Writer::with_limit(onetdns_runtime::SERVER_UDP_MAX),
        }
    }

    /// None leaves the query to the synchronous path, which checks and records all of it: nothing
    /// is recorded here before the lane is sure to answer, and a limiter's charge is refunded.
    fn resolve(
        &mut self,
        packet: &WirePacket,
        ctx: &RequestCtx,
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
        let mut query = server.lane_query(packet, ctx, received)?;
        let client = query.client;
        if let Some(answer) = runtime.cache.lane_answer(&query.request) {
            if server.rate_limiters.check(&client) == RateDecision::Throttle {
                return None;
            }
            let _timer = RequestTimer::start_at(received);
            onetdns_forward::clear_response_source();
            if let Some(recorder) = server.events() {
                recorder.record_cache(true);
                onetdns_forward::note_cache_hit();
            }
            let scanned = packet.shared().map(|(scanned, _)| scanned);
            server.lane_reply(&mut query, Ok(answer), scanned, now.uptime, out);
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
        let live = self.engine.as_ref().map_or(0, |engine| engine.live());
        live > 0 || !self.clients.is_empty()
    }

    /// Whether `start` would take a query unlike those in flight.
    fn has_room(&mut self) -> bool {
        let sockets = self.share.sockets();
        let engine = self.engine.as_mut();
        self.clients.len() < sockets && engine.is_some_and(|engine| engine.has_room(sockets))
    }

    fn next_wake(&self) -> Option<Instant> {
        self.engine.as_ref()?.next_wake()
    }

    /// Runs the engine out of its place, so that one that panics is gone.
    fn drive<T>(&mut self, run: impl FnOnce(&mut Engine<'a>) -> T) -> Option<T> {
        let mut engine = self.engine.take()?;
        let result = run(&mut engine);
        self.engine = Some(engine);
        Some(result)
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
        let submitted = self.drive(submit).unwrap_or(Submit::Rejected);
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
        writer: &mut Writer,
        sink: &mut dyn LaneSink,
    ) {
        if self.drive(|engine| engine.advance(ready, now)).is_none() {
            for (_, client) in self.clients.drain() {
                client.hand_over(server, sink);
            }
            return;
        }
        while let Some((client, result)) = self.next_ended() {
            let Some(mut result) = result else {
                client.hand_over(server, sink);
                continue;
            };
            let Client {
                mut query,
                packet,
                permit: _permit,
            } = client;
            let cache = &self.runtime.cache;
            match &mut result {
                Ok(answer) => cache.store(query.epoch, &query.request, answer),
                Err(failure) if failure.is_remembered() => {
                    cache.lane_remember_failure(query.epoch, &query.request);
                }
                Err(_) => {}
            }
            let _timer = RequestTimer::start_at(query.received);
            if let Some(recorder) = server.events() {
                recorder.record_cache(false);
            }
            let scanned = query.shared.then(|| scan_query(&packet)).flatten();
            writer.clear();
            server.lane_reply(&mut query, result, scanned.as_ref(), Uptime::now(), writer);
            if !writer.buf.is_empty() {
                sink.answer(query.src, &writer.buf);
            }
        }
        if let Some(room) = queue_room(self.clients.len(), self.clients.capacity()) {
            self.clients.shrink_to(room);
        }
    }

    /// A query that ended, with what the synchronous path's resolver would return for it, or None
    /// when only that path can resolve it. Notes for the query log which upstream answered.
    fn next_ended(&mut self) -> Option<(Client<'a>, Option<Result<Message, ResolveFailure>>)> {
        onetdns_forward::clear_response_source();
        match self.engine.as_deref_mut()? {
            Engine::Recurse {
                recursor, ended, ..
            } => {
                let (token, result) = match ended.pop()? {
                    Recursed::Answer(token, answer) => (token, Some(Ok(answer))),
                    Recursed::Fail(token, error) => (token, Some(Err(error))),
                    Recursed::Retry(token) => (token, None),
                };
                let client = self.clients.remove(&token)?;
                let result = result.map(|result| client.query.recursed(recursor, result));
                Some((client, result))
            }
            Engine::Forward {
                forwarder, ended, ..
            } => {
                let (token, result) = match ended.pop()? {
                    Forwarded::Answer(token, answer, upstream) => {
                        onetdns_forward::note_response_source(forwarder.label(upstream));
                        (token, Some(Ok(forwarded_answer(answer))))
                    }
                    Forwarded::Fail(token, error) => (token, Some(Err(forward_failure(&error)))),
                    Forwarded::Retry(token) => (token, None),
                };
                Some((self.clients.remove(&token)?, result))
            }
        }
    }
}

impl<'a> Engine<'a> {
    fn new(resolver: &LaneResolver, poller: &'a Poller) -> Self {
        match resolver {
            LaneResolver::Recurse(recursor) => Engine::Recurse {
                recursor: recursor.clone(),
                reactor: Reactor::new(poller),
                ended: Vec::new(),
            },
            LaneResolver::Forward(forwarder) => Engine::Forward {
                forwarder: forwarder.clone(),
                reactor: ForwardReactor::new(poller),
                ended: Vec::new(),
            },
        }
    }

    /// Resolutions in flight, counting merged queries once.
    fn live(&self) -> usize {
        match self {
            Engine::Recurse { reactor, .. } => reactor.live(),
            Engine::Forward { reactor, .. } => reactor.live(),
        }
    }

    /// Whether another query fits within `sockets`, which the reactor keeps to from now on.
    fn has_room(&mut self, sockets: usize) -> bool {
        match self {
            Engine::Recurse { reactor, .. } => {
                reactor.set_sockets(sockets);
                reactor.has_capacity()
            }
            Engine::Forward {
                forwarder, reactor, ..
            } => {
                reactor.set_sockets(sockets);
                reactor.has_capacity(forwarder)
            }
        }
    }

    fn submit(&mut self, request: &Message, token: Token, sockets: usize, now: Instant) -> Submit {
        match self {
            Engine::Recurse {
                recursor, reactor, ..
            } => {
                reactor.set_sockets(sockets);
                let question = &request.questions[0];
                let cd = request.header.checking_disabled;
                let name = question.name.clone();
                match reactor.submit(recursor, name, question.qtype, token, now, cd) {
                    SubmitOutcome::Accepted => Submit::Accepted,
                    SubmitOutcome::Merged => Submit::Merged,
                    SubmitOutcome::Full => Submit::Full,
                    SubmitOutcome::Rejected => Submit::Rejected,
                }
            }
            Engine::Forward {
                forwarder, reactor, ..
            } => {
                reactor.set_sockets(sockets);
                reactor.submit(forwarder, request, token, now)
            }
        }
    }

    fn advance(&mut self, ready: &[Ready], now: Instant) {
        match self {
            Engine::Recurse {
                recursor,
                reactor,
                ended,
            } => reactor.advance(recursor, ready, now, ended),
            Engine::Forward { reactor, ended, .. } => reactor.advance(ready, now, ended),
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
        sink.hold(self.query.src, self.packet, self.query.received);
    }
}

impl LaneQuery {
    fn recursed(
        &self,
        recursor: &Arc<Recursor>,
        result: Result<Message, RecurseError>,
    ) -> Result<Message, ResolveFailure> {
        let question = &self.request.questions[0];
        result
            .map(|answer| recursed_answer(&self.request, answer))
            .map_err(|error| {
                // Out of time, it goes on in the background, as on the synchronous path. The first
                // to ask stands for those that joined it.
                if matches!(error, RecurseError::NoResponse) && self.epoch.is_some() {
                    let cd = self.request.header.checking_disabled;
                    recursor.complete_in_background(question.name.clone(), question.qtype, cd);
                }
                recurse_failure(error, &question.name)
            })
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
        // The rules on the servers and addresses behind an answer may ask upstream themselves.
        if filter.has_rpz_ns() || filter.has_rpz_ip() {
            return None;
        }
        Some(LaneQuery {
            src: ctx.src,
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
        result: Result<Message, ResolveFailure>,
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
        let (response, completed) = match result {
            Ok(answer) => match self.finish(&mut scope, f, None, Resolved::new(answer, request)) {
                ControlFlow::Continue(response) => (response, true),
                ControlFlow::Break(response) => (response, false),
            },
            Err(failure) => (self.fail(&mut scope, &failure), false),
        };
        let Some(mut response) = response else {
            return;
        };
        let ctx = RequestCtx::new(query.src, Transport::Do53Udp);
        postprocess(f, &mut response, request, &ctx);
        pending.sent(onetdns_runtime::encode_limited(request, &response, out));
        if let (true, Some(scanned), Some(epoch), Some(runtime)) =
            (completed, scanned, query.epoch, &f.lane_runtime)
        {
            let logged = self.events().map(|_| response.answers.as_slice());
            let tag = f.wire_tag(&query.filter);
            runtime.store_wire_response(epoch, scanned.key(), &out.buf, tag, logged, now);
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/native/lane.rs"]
mod tests;
