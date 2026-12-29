//! Resolves uncached UDP queries asynchronously on per-thread reactor lanes.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use onetdns_control::Action;
use onetdns_core::{ClientInfo, FilterVerdict, MutexExt};
use onetdns_proto::{Edns, Message, ResponseCode};
use onetdns_runtime::RequestCtx;

use crate::native::query::base_edns;
use crate::native::response::{
    block_resp, ede_text, error_resp, finalize, postprocess, with_ede, CloakedBlock,
};
use crate::native::{
    failure_diagnosis, forward_failure, forwarded_answer, recurse_failure, recursed_answer,
    LaneResolver, LaneRuntime, NativeFeatures, NativeServer, ResolveFailure, ResolveOutcome,
    Resolver,
};

#[cfg(unix)]
/// Lanes alive. They split the upstream socket limit evenly.
static LANES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(unix)]
/// Counts its lane in `LANES` while the lane lives.
struct Alive;

#[cfg(unix)]
impl Alive {
    fn new() -> Self {
        LANES.fetch_add(1, Ordering::Relaxed);
        Self
    }
}

#[cfg(unix)]
impl Drop for Alive {
    fn drop(&mut self) {
        LANES.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(unix)]
pub(crate) struct LaneState {
    /// Tells this lane's poll entries from those of a lane it replaced between collecting and
    /// pumping, whose slots this lane does not have.
    id: usize,
    /// The cache and resolver generation taken when this lane started.
    pub(crate) runtime: Arc<LaneRuntime>,
    engine: Engine,
    pub(crate) clients: std::collections::HashMap<u64, LaneClient>,
    pub(crate) next: u64,

    fallback: LaneFallback,
    /// What ended since the lane last settled, kept so the buffer is reused.
    pub(crate) done: Vec<LaneCompletion>,
    /// Encodes the answers, keeping its buffer and compression table between them.
    writer: onetdns_proto::Writer,
    _alive: Alive,
}

#[cfg(unix)]
/// The resolver of the lane's generation, the reactor that keeps its exchanges in flight, and
/// the buffer the reactor ends them into.
enum Engine {
    Recurse {
        recursor: Arc<onetdns_recurse::Recursor>,
        reactor: onetdns_recurse::reactor::Reactor,
        ended: Vec<onetdns_recurse::reactor::Completion>,
    },
    Forward {
        forwarder: Arc<onetdns_forward::Forwarder>,
        reactor: onetdns_forward::reactor::ForwardReactor,
        ended: Vec<onetdns_forward::reactor::Completion>,
    },
}

#[cfg(unix)]
/// How a lane query ended, from the reactor that ran it or from the chain it was handed to.
pub(crate) enum LaneCompletion {
    Recurse(onetdns_recurse::reactor::Completion),
    Forward(onetdns_forward::reactor::Completion),
    /// With where the chain's answer came from, which the query log reads on this thread.
    Chain(
        u64,
        Result<Message, ResolveFailure>,
        Option<onetdns_forward::ResponseSource>,
    ),
}

#[cfg(unix)]
/// What a query came to before the lane shapes the client's answer.
enum Settled {
    Answer(Message),
    /// The lane could not resolve it, so the chain gets it.
    Retry,
    Fail(ResolveFailure),
}

#[cfg(unix)]
/// Finishes on the normal chain what the lane could not; otherwise that query alone would get no
/// answer.
struct LaneFallback {
    /// Holds no more jobs than the lane keeps clients waiting, since each job's client waits in
    /// `clients` until its answer comes back.
    jobs: std::sync::mpsc::Sender<(u64, Message, ClientInfo<'static>)>,
    /// Failures keep their kind. Collapsing them to None would report permanent failures as
    /// transport failures, and the client would get the wrong reason.
    done: LaneFallbackResults,
    /// Rung for every answer put in `done`, which nothing else would wake the lane for. The thread
    /// holds it too, so the port it rings stays this bell's until its last ring. None when the
    /// thread did not start.
    bell: Option<Arc<onetdns_core::poll::Bell>>,
}

#[cfg(unix)]
type LaneFallbackResults = Arc<std::sync::Mutex<Vec<LaneCompletion>>>;

#[cfg(unix)]
impl LaneFallback {
    /// Without a bell or a thread, `jobs` is closed from the start, and the receive loop resolves
    /// those queries itself.
    fn new(chain: Arc<dyn Resolver>) -> Self {
        let (jobs, rx) = std::sync::mpsc::channel::<(u64, Message, ClientInfo<'static>)>();
        let done = LaneFallbackResults::default();
        let sink = done.clone();
        let started = onetdns_core::poll::Bell::new()
            .map(Arc::new)
            .and_then(|bell| {
                let ringer = bell.clone();
                std::thread::Builder::new()
                    .name("onetdns-lane-fallback".into())
                    .spawn(move || {
                        while let Ok((token, request, client)) = rx.recv() {
                            let answer = onetdns_core::isolation::catch_request(|| {
                                chain_resolve(&chain, &request, &client)
                            })
                            .unwrap_or(Err(ResolveFailure::Permanent(None)));
                            let source = onetdns_forward::take_response_source();
                            let done = LaneCompletion::Chain(token, answer, source);
                            sink.lock_recover().push(done);
                            onetdns_core::poll::ring(ringer.addr());
                        }
                    })
                    .map(|_| bell)
            });
        let bell = match started {
            Ok(bell) => Some(bell),
            Err(error) => {
                onetdns_core::error!(event = "reactor.fallback_worker_start_failed", %error, "Could not start the reactor fallback thread; queries a lane cannot resolve are handled directly on the receive loop");
                None
            }
        };
        Self { jobs, done, bell }
    }

    fn take_done(&self) -> Vec<LaneCompletion> {
        let mut slot = self.done.lock_recover();
        if slot.is_empty() {
            return Vec::new();
        }
        std::mem::take(&mut slot)
    }
}

#[cfg(unix)]
fn chain_resolve(
    chain: &Arc<dyn Resolver>,
    request: &Message,
    _client: &ClientInfo,
) -> Result<Message, ResolveFailure> {
    match chain.resolve_outcome(request) {
        // The lane takes only queries whose filter has no name server rules, so a rule here comes
        // from a filter loaded after the query arrived.
        ResolveOutcome::Response(response) | ResolveOutcome::NsRule(response, _) => Ok(response),
        ResolveOutcome::Failure(failure) => Err(failure),
    }
}

/// How the reactor took a query.
#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Taken {
    Started,
    /// Joined an identical query already in flight.
    Merged,
}

#[cfg(unix)]
pub(crate) struct LaneClient {
    pub(crate) src: std::net::SocketAddr,

    pub(crate) raw: Vec<u8>,
    pub(crate) request: Message,
    pub(crate) client: ClientInfo<'static>,

    pub(crate) submitted: std::time::Instant,
    /// Taken before submission; this query's answer and failure are stored under this generation
    /// only. None for a query that joined one in flight, which stores them under its own.
    pub(crate) epoch: Option<crate::cache::CacheEpoch>,
    /// Read at submission, and used again to shape the finished answer and store it as a wire
    /// entry. A set swapped in meanwhile would tag an answer chosen under the old conditions with
    /// the new generation, and it would keep going out after those conditions changed.
    pub(crate) features: Arc<NativeFeatures>,
    /// Read at submission with `features`, for the same reason.
    pub(crate) filter: Arc<onetdns_filter::BlockEngine>,
}

#[cfg(unix)]
impl LaneState {
    /// None when the generation has no resolver the lane can drive.
    pub(crate) fn new(chain: Arc<dyn Resolver>, runtime: Arc<LaneRuntime>) -> Option<Self> {
        static NEXT_ID: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let engine = match runtime.resolver.as_ref()? {
            LaneResolver::Recurse(recursor) => Engine::Recurse {
                recursor: recursor.clone(),
                reactor: onetdns_recurse::reactor::Reactor::new(
                    onetdns_recurse::reactor::ReactorConfig::default(),
                ),
                ended: Vec::new(),
            },
            LaneResolver::Forward(forwarder) => Engine::Forward {
                forwarder: forwarder.clone(),
                reactor: onetdns_forward::reactor::ForwardReactor::default(),
                ended: Vec::new(),
            },
        };
        Some(Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            runtime,
            engine,
            clients: std::collections::HashMap::new(),
            next: 0,
            fallback: LaneFallback::new(chain),
            done: Vec::new(),
            writer: onetdns_proto::Writer::with_limit(onetdns_runtime::SERVER_UDP_MAX),
            _alive: Alive::new(),
        })
    }

    /// Resolutions in flight, counting merged queries once.
    pub(crate) fn live(&self) -> usize {
        match &self.engine {
            Engine::Recurse { reactor, .. } => reactor.live(),
            Engine::Forward { reactor, .. } => reactor.live(),
        }
    }

    /// Whether a client waits or a resolution runs.
    pub(crate) fn busy(&self) -> bool {
        !self.clients.is_empty() || self.live() > 0
    }

    /// Whether the lane can take another query. The lanes alive split the upstream socket limit,
    /// and each keeps within its part both the sockets its exchanges may hold and the clients it
    /// keeps waiting, each of which holds about the memory the kernel spends on a socket. A lane
    /// with no one waiting takes a query regardless, as a blocking worker would.
    pub(crate) fn has_capacity(&mut self) -> bool {
        let sockets = onetdns_core::upstream::limit() / LANES.load(Ordering::Relaxed).max(1);
        let room = match &mut self.engine {
            Engine::Recurse { reactor, .. } => {
                reactor.set_sockets(sockets);
                reactor.has_capacity()
            }
            Engine::Forward {
                forwarder, reactor, ..
            } => reactor.has_capacity(forwarder, sockets),
        };
        self.clients.is_empty() || (room && self.clients.len() < sockets)
    }

    pub(crate) fn next_deadline_in(&self, now: std::time::Instant) -> Option<std::time::Duration> {
        match &self.engine {
            Engine::Recurse { reactor, .. } => reactor.next_deadline_in(now),
            Engine::Forward { reactor, .. } => reactor.next_deadline_in(now),
        }
    }

    /// How the reactor took `request`; None when it did not.
    pub(crate) fn submit(
        &mut self,
        request: &Message,
        token: u64,
        now: std::time::Instant,
    ) -> Option<Taken> {
        use onetdns_forward::reactor::Submit;
        use onetdns_recurse::reactor::SubmitOutcome;
        match &mut self.engine {
            Engine::Recurse {
                recursor, reactor, ..
            } => {
                let question = &request.questions[0];
                match reactor.submit(
                    recursor,
                    question.name.clone(),
                    question.qtype,
                    token,
                    now,
                    request.header.checking_disabled,
                ) {
                    SubmitOutcome::Accepted => Some(Taken::Started),
                    SubmitOutcome::Merged => Some(Taken::Merged),
                    _ => None,
                }
            }
            Engine::Forward {
                forwarder, reactor, ..
            } => match reactor.submit(forwarder, request, token, now) {
                Submit::Accepted => Some(Taken::Started),
                Submit::Merged => Some(Taken::Merged),
                Submit::Rejected => None,
            },
        }
    }

    /// The fallback bell under this lane's id, then the reactor's sockets. Those of the upstream
    /// connections kept between queries are among them, so a server closing one is heard then and
    /// not at the next query.
    pub(crate) fn collect_pollfds(&self, fds: &mut Vec<libc::pollfd>, map: &mut Vec<usize>) {
        use std::os::fd::AsRawFd;
        fds.push(libc::pollfd {
            // Without a bell the entry still carries the id; poll skips a negative descriptor.
            fd: self
                .fallback
                .bell
                .as_ref()
                .map_or(-1, |bell| bell.socket().as_raw_fd()),
            events: libc::POLLIN,
            revents: 0,
        });
        map.push(self.id);
        match &self.engine {
            Engine::Recurse { reactor, .. } => reactor.collect_pollfds(fds, map),
            Engine::Forward { reactor, .. } => reactor.collect_pollfds(fds, map),
        }
    }

    /// Reads the replies the poll found for the entries `collect_pollfds` added from `base`, unless
    /// another lane added them.
    pub(crate) fn pump(
        &mut self,
        fds: &[libc::pollfd],
        base: usize,
        map: &[usize],
        now: std::time::Instant,
    ) {
        let Some((&id, entries)) = map.split_first() else {
            return;
        };
        if id != self.id {
            return;
        }
        if let Some(bell) = &self.fallback.bell {
            if fds[base].revents & libc::POLLIN != 0 {
                bell.drain();
            }
        }
        match &mut self.engine {
            Engine::Recurse {
                recursor,
                reactor,
                ended,
            } => {
                reactor.pump(recursor, fds, base + 1, entries, now, ended);
                self.done
                    .extend(ended.drain(..).map(LaneCompletion::Recurse));
            }
            Engine::Forward { reactor, ended, .. } => {
                reactor.pump(fds, base + 1, entries, now, ended);
                self.done
                    .extend(ended.drain(..).map(LaneCompletion::Forward));
            }
        }
    }

    /// Ends the exchanges whose time is up and moves the rest on.
    pub(crate) fn on_tick(&mut self, now: std::time::Instant) {
        match &mut self.engine {
            Engine::Recurse {
                recursor,
                reactor,
                ended,
            } => {
                reactor.on_tick(recursor, now, ended);
                self.done
                    .extend(ended.drain(..).map(LaneCompletion::Recurse));
            }
            Engine::Forward { reactor, ended, .. } => {
                reactor.on_tick(now, ended);
                self.done
                    .extend(ended.drain(..).map(LaneCompletion::Forward));
            }
        }
    }

    /// Takes the client `completion` is for, with what its query came to. A forwarded answer notes
    /// the upstream that gave it, which the query log reads when the answer goes out.
    fn settle(&mut self, completion: LaneCompletion) -> Option<(u64, LaneClient, Settled)> {
        use onetdns_forward::reactor::Completion as Forwarded;
        use onetdns_recurse::reactor::Completion as Recursed;
        let token = match &completion {
            LaneCompletion::Recurse(
                Recursed::Answer(token, _) | Recursed::Retry(token) | Recursed::Fail(token, _),
            )
            | LaneCompletion::Forward(
                Forwarded::Answer(token, ..) | Forwarded::Retry(token) | Forwarded::Fail(token, _),
            )
            | LaneCompletion::Chain(token, ..) => *token,
        };
        let client = self.clients.remove(&token)?;
        onetdns_forward::clear_response_source();
        let settled = match completion {
            LaneCompletion::Recurse(Recursed::Answer(_, answer)) => {
                // The lane skips the recursive backend, so it shapes the answer as the backend
                // does. DO is part of the cache key, so the two shapes never mix.
                Settled::Answer(recursed_answer(&client.request, answer))
            }
            LaneCompletion::Forward(Forwarded::Answer(_, answer, upstream)) => {
                if let Engine::Forward { forwarder, .. } = &self.engine {
                    onetdns_forward::note_response_source(forwarder.label(upstream));
                }
                Settled::Answer(forwarded_answer(answer))
            }
            LaneCompletion::Recurse(Recursed::Retry(_))
            | LaneCompletion::Forward(Forwarded::Retry(_)) => Settled::Retry,
            LaneCompletion::Recurse(Recursed::Fail(_, error)) => {
                let question = &client.request.questions[0];
                if let (
                    onetdns_recurse::RecurseError::NoResponse,
                    Engine::Recurse { recursor, .. },
                ) = (&error, &self.engine)
                {
                    // As on the synchronous path, a resolution that ran out of time keeps going in
                    // the background.
                    recursor.complete_in_background(
                        question.name.clone(),
                        question.qtype,
                        client.request.header.checking_disabled,
                    );
                }
                let failure = recurse_failure(error, &question.name);
                if failure.is_remembered() {
                    self.runtime
                        .cache
                        .lane_remember_failure(client.epoch, &client.request);
                }
                Settled::Fail(failure)
            }
            LaneCompletion::Forward(Forwarded::Fail(_, error)) => {
                let failure = forward_failure(&error);
                if failure.is_remembered() {
                    self.runtime
                        .cache
                        .lane_remember_failure(client.epoch, &client.request);
                }
                Settled::Fail(failure)
            }
            LaneCompletion::Chain(_, answer, source) => {
                onetdns_forward::restore_response_source(source);
                answer.map_or_else(Settled::Fail, Settled::Answer)
            }
        };
        Some((token, client, settled))
    }
}

#[cfg(unix)]
thread_local! {
    pub(crate) static LANE: std::cell::RefCell<Option<LaneState>> = const { std::cell::RefCell::new(None) };
}

impl NativeServer {
    #[cfg(unix)]
    /// `failure` decides the extended DNS error sent to the client. Runs in the completion's
    /// request timer.
    fn lane_fail(
        &self,
        cl: LaneClient,
        failure: &ResolveFailure,
        w: &mut onetdns_proto::Writer,
        send: &mut dyn FnMut(std::net::SocketAddr, &[u8]),
    ) {
        let f = &cl.features;
        let client = cl.filter.client(cl.client);
        let qname = cl.request.questions.first().map(|q| &q.name);
        let (reason, class, ede) = failure_diagnosis(failure);
        let detail = format!(
            "The DNS query was handled but no response was produced. backend={}, query class={class}",
            self.resolver_mode(&client)
        );
        let mut pending = onetdns_control::PendingResponse::open(self.events());
        self.rec_failure(
            &client,
            qname,
            cl.request.questions.first().map(|q| q.qtype),
            reason,
            "resolver",
            &detail,
        );
        let mut resp = error_resp(&cl.request, ResponseCode::ServFail);
        if let Some(code) = ede {
            let edns = with_ede(None, &cl.request, f.edns_buffer, code, ede_text(code));
            resp = finalize(resp, edns);
        }
        let ctx = RequestCtx::new(cl.src, onetdns_runtime::Transport::Do53Udp);
        reactor_response_edns(f, &mut resp, &cl.request);
        let _ = postprocess(f, &mut resp, &cl.request, &ctx);
        pending.sent(onetdns_runtime::encode_limited(&cl.request, &resp, w));
        if !w.buf.is_empty() {
            send(cl.src, &w.buf);
        }
    }

    #[cfg(unix)]
    #[expect(clippy::too_many_lines)]
    /// Answers the clients of every query that ended, the chain's answers included.
    pub(crate) fn lane_finish(
        &self,
        st: &mut LaneState,
        send: &mut dyn FnMut(std::net::SocketAddr, &[u8]),
    ) {
        st.done.extend(st.fallback.take_done());
        if st.done.is_empty() {
            return;
        }
        let runtime = st.runtime.clone();
        // Settling needs the lane, so the buffers are lent out and returned with their capacity.
        let fresh = onetdns_proto::Writer::with_limit(onetdns_runtime::SERVER_UDP_MAX);
        let mut w = std::mem::replace(&mut st.writer, fresh);
        let mut done = std::mem::take(&mut st.done);
        for completion in done.drain(..) {
            let Some((token, cl, settled)) = st.settle(completion) else {
                continue;
            };
            let req = &cl.request;
            let f = &cl.features;
            let filter = &cl.filter;

            let _timer = onetdns_control::RequestTimer::start_at(cl.submitted);
            // The lane took the query on a cache miss, which counts with the query's record.
            if let Some(recorder) = self.events() {
                recorder.record_cache(false);
            }
            let mut resp = match settled {
                Settled::Answer(resp) => resp,
                Settled::Fail(failure) => {
                    self.lane_fail(cl, &failure, &mut w, send);
                    continue;
                }
                Settled::Retry => {
                    match st.fallback.jobs.send((token, req.clone(), cl.client)) {
                        Ok(()) => {
                            st.clients.insert(token, cl);
                            continue;
                        }

                        Err(_) => {
                            reactor_fallback_unavailable();
                            match self.resolve_for(req, &cl.client) {
                                // As in `chain_resolve`, a name server rule is the newer filter's.
                                ResolveOutcome::Response(response)
                                | ResolveOutcome::NsRule(response, _) => response,
                                ResolveOutcome::Failure(failure) => {
                                    self.lane_fail(cl, &failure, &mut w, send);
                                    continue;
                                }
                            }
                        }
                    }
                }
            };
            resp.header.id = req.header.id;
            resp.header.response = true;
            resp.header.opcode = req.header.opcode;
            resp.header.recursion_desired = req.header.recursion_desired;
            resp.header.checking_disabled = req.header.checking_disabled;
            resp.questions = req.questions.clone();
            let ctx = RequestCtx::new(cl.src, onetdns_runtime::Transport::Do53Udp);
            finish_response(f, &mut resp, req, &ctx);
            runtime.cache.store(cl.epoch, req, &mut resp);

            let client = filter.client(cl.client);
            let uncloaked = (!filter.is_trivially_allow())
                .then(|| Self::cname_uncloak(&client, &resp.answers, true))
                .flatten();
            let blocked = uncloaked.is_some();
            let q = &req.questions[0];
            let mut pending = onetdns_control::PendingResponse::open(self.events());
            match uncloaked {
                Some(CloakedBlock::Respond(br)) => {
                    resp = block_resp(
                        req,
                        &q.name,
                        q.qtype,
                        br,
                        self.block_ttl.load(Ordering::Acquire),
                    );
                    finish_response(f, &mut resp, req, &ctx);
                    self.rec_rc(
                        &client,
                        Action::Blocked,
                        Some(&q.name),
                        Some(q.qtype),
                        ResponseCode(resp.header.rcode),
                    );
                }
                Some(CloakedBlock::Drop) => {
                    self.rec_dropped(&client, &q.name, q.qtype, "");
                    continue;
                }
                None => self.rec_final_answer(&client, req, &q.name, q.qtype, &resp),
            }
            pending.sent(onetdns_runtime::encode_limited(req, &resp, &mut w));
            if w.buf.is_empty() {
                continue;
            }

            if let (Some(epoch), Some(fast_path), Some(scanned)) = (
                cl.epoch,
                (!blocked && f.lanes.wire)
                    .then_some(runtime.as_ref())
                    .filter(|runtime| runtime.factory.is_some()),
                crate::cache::wire::scan_query(&cl.raw),
            ) {
                let storable = filter.is_trivially_allow()
                    || (!filter.has_client_specific_rules()
                        && !client.safe_search().unwrap_or(false)
                        && matches!(
                            client
                                .verdict_uncounted(&req.questions[0].name, req.questions[0].qtype),
                            FilterVerdict::Allow
                        ));
                if storable {
                    let mut log_answers = Vec::new();
                    if self.events().is_some() {
                        onetdns_control::querylog::encode_answers(&mut log_answers, &resp.answers);
                    }
                    fast_path.store_wire_response(
                        epoch,
                        scanned.key(),
                        &w.buf,
                        f.wire_tag(filter),
                        &log_answers,
                        onetdns_core::Uptime::now(),
                    );
                }
            }
            send(cl.src, &w.buf);
        }
        st.done = done;
        st.writer = w;
    }
}

#[cfg(unix)]
/// Without the fallback thread, the reactor resolves queries itself and the receive loop stalls
/// meanwhile. Called per query, so only powers of two are logged.
fn reactor_fallback_unavailable() {
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let count = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        onetdns_core::warn!(event = "reactor.fallback_unavailable", count = count, "Reactor fallback path is closed; resolved a query directly on the receive loop, delaying other queries meanwhile");
    }
}

/// What every response the lane sends goes through, as on the synchronous path: this server's OPT,
/// then RA and the rest `postprocess` adds.
#[cfg(unix)]
fn finish_response(f: &NativeFeatures, resp: &mut Message, req: &Message, ctx: &RequestCtx) {
    reactor_response_edns(f, resp, req);
    if let Err(error) = postprocess(f, resp, req, ctx) {
        onetdns_core::error!(event = "dns.response_postprocess_failed", %error,
            "EDNS post-processing of the response failed; replacing it with SERVFAIL");
        *resp = error_resp(req, ResponseCode::ServFail);
    }
}

/// Replaces the OPT in reactor-path responses with this server's. finalize does this on the
/// synchronous path; this path skips it, and recursion would otherwise pass on the upstream
/// authority's OPT, with a buffer size this server never advertised and someone else's DO bit. RFC
/// 6891 allows OPT in a response only when the request had one, and RFC 3225 copies DO from the
/// query; base_edns follows both.
#[cfg(unix)]
pub(crate) fn reactor_response_edns(f: &NativeFeatures, msg: &mut Message, request: &Message) {
    // Extended errors this server added stay. Recursion carries the reason for a bogus verdict in
    // this option, and the synchronous path sends the same reason; dropping it here would make the
    // two paths answer differently.
    let carried: Vec<(u16, Vec<u8>)> = msg
        .opt()
        .and_then(Edns::from_record)
        .map(|edns| {
            edns.options
                .into_iter()
                .filter(|(code, _)| *code == onetdns_proto::EDE_OPTION)
                .collect()
        })
        .unwrap_or_default();
    msg.additionals
        .retain(|r| r.rtype != onetdns_proto::RecordType::OPT);
    if request.opt().is_none() {
        return;
    }
    let mut edns = base_edns(request, f.edns_buffer);
    edns.options = carried;
    if let Ok(record) = edns.try_to_record() {
        msg.additionals.push(record);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_proto::{Edns, Message, Name as ApName, RecordType as ApRt};

    use crate::native::NativeFeatures;

    #[test]
    #[cfg(unix)]
    fn the_reactor_path_never_forwards_an_upstream_opt() {
        let features = NativeFeatures {
            edns_buffer: crate::native::EdnsBuffer(1232),
            ..NativeFeatures::default()
        };
        // The upstream's own values: not this server's 1232, and DO set.
        let upstream_opt = Edns {
            udp_payload: 4096,
            dnssec_ok: true,
            ..Edns::default()
        }
        .try_to_record()
        .expect("업스트림 OPT");

        let bare = Message::query(1, ApName::from_str("a.test").unwrap(), ApRt::A);
        let mut response = Message::default();
        response.additionals.push(upstream_opt.clone());
        reactor_response_edns(&features, &mut response, &bare);
        assert!(
            response.opt().is_none(),
            "OPT 없는 질의에 업스트림 OPT를 담아 보냈습니다"
        );

        for asked_do in [false, true] {
            let mut request = Message::query(2, ApName::from_str("b.test").unwrap(), ApRt::A);
            request.additionals.push(
                Edns {
                    udp_payload: 512,
                    dnssec_ok: asked_do,
                    ..Edns::default()
                }
                .try_to_record()
                .expect("질의 OPT"),
            );
            let mut response = Message::default();
            response.additionals.push(upstream_opt.clone());
            reactor_response_edns(&features, &mut response, &request);
            let answered = response
                .opt()
                .and_then(Edns::from_record)
                .expect("OPT 있는 질의에 OPT를 주지 않았습니다");
            assert_eq!(
                answered.udp_payload, 1232,
                "업스트림이 광고한 크기가 나갔습니다"
            );
            assert_eq!(
                answered.dnssec_ok, asked_do,
                "DO를 질의에서 복사하지 않았습니다"
            );
            assert_eq!(answered.version, 0);
        }
    }
}
