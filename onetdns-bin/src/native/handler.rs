//! Entry points the transports call, and the wire fast path that sends cached UDP answers without
//! parsing.

use std::cell::OnceCell;
use std::ops::ControlFlow;
use std::sync::atomic::Ordering;
#[cfg(unix)]
use std::sync::Arc;

use onetdns_control::{Action, Answers, EventDiag, PendingResponse, QueryName, Rcode};

use crate::cache::wire::{scan_query, ScannedQuery};
use crate::cache::WireHit;
use crate::native::observe::{scanned_query_flags, wire_rcode, wire_response_flags, wire_size};
use onetdns_core::{AclDecision, FilterVerdict, RateDecision, RateLimiter, Snapshot};
use onetdns_filter::BlockEngine;
#[cfg(unix)]
use onetdns_proto::Edns;
use onetdns_proto::{DnsClass, Message, Name as ApName, RecordType as ApRt, ResponseCode};
use onetdns_runtime::{
    Handler, RequestCtx, Transmit, Transport as RtTransport, WireDisposition as Wire,
};

#[cfg(unix)]
use crate::native::ddr_owner;
#[cfg(unix)]
use crate::native::lane::{reactor_response_edns, LaneClient, LaneState, Taken, LANE};
use crate::native::observe::note_dropped;
use crate::native::observe::FilterRuleLabel;
use crate::native::observe::Tap;
use crate::native::query::negotiate_edns;
use crate::native::response::{
    block_rcode, edns_error_resp, error_resp, finalize, postprocess, with_ede, write_block_wire,
};
use crate::native::{NativeFeatureSwap, NativeFeatures, NativeServer, MAX_LARGE_QUERY_BYTES};

impl Handler for NativeServer {
    fn begin_round(&self) {
        if let Some(recorder) = &self.recorder {
            recorder.hold_log();
        }
    }

    fn end_round(&self) {
        if let Some(recorder) = &self.recorder {
            recorder.release_log();
        }
    }

    fn handle(&self, request: &Message, ctx: &RequestCtx) -> Option<Message> {
        self.answer(&self.features.load(), request, ctx)
            .map(|(response, _)| response)
    }

    fn respond(&self, request: &Message, ctx: &RequestCtx, out: &mut dyn Transmit) -> bool {
        let mut pending = PendingResponse::open(self.events());
        let features = self.features.load();
        let tap = Tap::open(&features, ctx);
        let Some((response, _)) = self.answer(&features, request, ctx) else {
            return false;
        };
        let Some(sent) = out.send(&response) else {
            return false;
        };
        pending.sent(sent);
        if let Some(tap) = &tap {
            tap.sent(sent);
        }
        true
    }

    /// The timeout `postprocess` advertises in EDNS TCP Keepalive.
    fn stream_idle_timeout(&self) -> Option<std::time::Duration> {
        let timeout = self.features.load().tcp_keepalive_100ms?;
        Some(std::time::Duration::from_millis(u64::from(timeout) * 100))
    }

    /// Tries the fast path before parsing.
    fn handle_udp_wire(
        &self,
        packet: &[u8],
        ctx: &RequestCtx,
        out: &mut onetdns_proto::Writer,
        now: onetdns_runtime::Now,
    ) -> Wire {
        self.udp_wire(packet, ctx, out, now, Reach::Resolve)
    }

    fn handle_udp_wire_local(
        &self,
        packet: &[u8],
        ctx: &RequestCtx,
        out: &mut onetdns_proto::Writer,
        now: onetdns_runtime::Now,
    ) -> Wire {
        self.udp_wire(packet, ctx, out, now, Reach::Local)
    }

    /// Tries the authority fast path before parsing.
    fn handle_tcp_wire(
        &self,
        packet: &[u8],
        ctx: &RequestCtx,
        out: &mut onetdns_proto::Writer,
        now: onetdns_runtime::Now,
    ) -> Wire {
        let packet = WirePacket::new(packet, &self.features);
        self.authority_wire_dispatch(&packet, ctx, out, now.instant)
    }

    fn handle_preencoded_stream(
        &self,
        request: &Message,
        ctx: &RequestCtx,
        out: &mut onetdns_proto::Writer,
        emit: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Option<bool> {
        // Recorded as `handle_stream` records the transfer it would otherwise send.
        let mut pending = PendingResponse::open(self.events());
        self.handle_cached_axfr_wire(request, ctx, out, &mut |wire| {
            if !emit(wire) {
                pending.cut();
                return false;
            }
            pending.sent(wire);
            true
        })
    }

    #[cfg(unix)]
    fn handle_udp_wire_hit(
        &self,
        packet: &[u8],
        ctx: &RequestCtx,
        out: &mut onetdns_proto::Writer,
        now: onetdns_runtime::Now,
    ) -> Wire {
        let packet = WirePacket::new(packet, &self.features);
        self.wire_dispatch(&packet, ctx, out, now, Reach::Hit)
    }
    #[cfg(unix)]
    /// True while exchanges handed to this thread remain, even after the lane conditions close; if
    /// the worker left the loop, those exchanges would stall and their clients get no answer.
    fn reactor_active(&self) -> bool {
        self.reactor_lane.is_some()
            && (self.features.load().reactor_resolves()
                || LANE.with(|slot| {
                    slot.borrow()
                        .as_ref()
                        .is_some_and(|state| !state.clients.is_empty())
                }))
    }

    #[cfg(unix)]
    fn reactor_has_capacity(&self) -> bool {
        self.reactor_lane.is_some()
            && LANE.with(|slot| {
                slot.borrow_mut()
                    .as_mut()
                    .is_none_or(LaneState::has_capacity)
            })
    }

    #[cfg(unix)]
    fn reactor_deadline_ms(&self, now: std::time::Instant) -> i32 {
        LANE.with(|slot| {
            slot.borrow()
                .as_ref()
                .and_then(|st| st.next_deadline_in(now))
                .map_or(i32::MAX, onetdns_core::poll::poll_millis)
        })
    }

    #[cfg(unix)]
    fn reactor_collect(&self, fds: &mut Vec<libc::pollfd>, map: &mut Vec<usize>) {
        LANE.with(|slot| {
            if let Some(st) = slot.borrow().as_ref() {
                st.collect_pollfds(fds, map);
            }
        })
    }

    #[cfg(unix)]
    fn reactor_busy(&self) -> bool {
        LANE.with(|slot| slot.borrow().as_ref().is_some_and(LaneState::busy))
    }

    #[cfg(unix)]
    /// Not submitted while the lane conditions are closed: the lane skips response-changing
    /// features, so its answers would go out as if they were off.
    #[expect(clippy::too_many_lines)]
    fn reactor_submit(
        &self,
        packet: &[u8],
        ctx: &RequestCtx,
        out: &mut onetdns_proto::Writer,
        now: std::time::Instant,
    ) -> onetdns_runtime::ReactorDisposition {
        use onetdns_runtime::ReactorDisposition as R;
        let Some(lane) = &self.reactor_lane else {
            return R::Fallback;
        };
        let f = self.features.load();
        if !f.reactor_resolves() {
            return R::Fallback;
        }
        let Some(runtime) = f.lane_runtime.clone() else {
            return R::Fallback;
        };
        let epoch = runtime.cache.epoch();
        // Lane answers are stored under this cache generation without rechecking conditions. If the
        // feature set changed before the generation was taken, an answer chosen under the old
        // conditions would carry the post-flush generation.
        if !Arc::ptr_eq(f.as_arc(), self.features.load().as_arc()) {
            return R::Fallback;
        }
        if self.safe_search.load(Ordering::Relaxed) {
            return R::Fallback;
        }
        if f.harden_large_queries && packet.len() > MAX_LARGE_QUERY_BYTES {
            return R::Fallback;
        }
        let Ok(request) = Message::parse(packet) else {
            return R::Fallback;
        };
        if request.header.opcode != 0 || request.questions.len() != 1 {
            return R::Fallback;
        }
        // RA and RCODE mean nothing in a query. The structured path clears them so such queries
        // share the normal cache entry; this lane skips handle_inner and that normalization, and
        // would cache their answers under a different key.
        if request.header.recursion_available || request.header.rcode != 0 {
            return R::Fallback;
        }
        // Like the wire scanner, this lane takes no option but padding. The normal path reads the
        // others or strips them before keying the cache: a COOKIE to issue and verify, NSID to
        // answer, the MAC address a trusted relay names its device by. Answered here, they would go
        // unread and split the cache key.
        if request.opt().is_some_and(|opt| {
            Edns::options_in(opt).any(|(code, _)| code != onetdns_proto::EDNS_PADDING)
        }) {
            return R::Fallback;
        }
        // This lane skips handle_inner's EDNS version negotiation. RFC 6891 requires BADVERS for an
        // unknown version; answering here would claim support for it.
        if request
            .opt()
            .and_then(Edns::from_record)
            .is_some_and(|edns| edns.version != 0)
        {
            return R::Fallback;
        }
        if onetdns_dnssec::tsig::peek_key_name(&request).is_some() {
            return R::Fallback;
        }
        if f.ddr_enabled && ddr_owner(&request.questions[0].name) {
            return R::Fallback;
        }
        if f.chain_only(
            request.questions[0].name.as_uncompressed_wire(),
            request.questions[0].qtype.0,
        ) {
            return R::Fallback;
        }
        let qtype = request.questions[0].qtype;
        if qtype == ApRt(251) || qtype == ApRt(252) {
            return R::Fallback;
        }
        // The lane keeps the client until the answer arrives.
        let Some(client) = self.identify(ctx, Some(&request)).detached() else {
            return R::Fallback;
        };
        if self.acl.check(&client) != AclDecision::Allow {
            return R::Fallback;
        }
        let filter = self.filter.load();

        if filter.has_rpz_ns() || filter.has_rpz_ip() {
            return R::Fallback;
        }
        let client = filter.client(client);
        if !filter.is_trivially_allow() {
            if client.safe_search().unwrap_or(false) {
                return R::Fallback;
            }
            if !matches!(
                client.verdict_uncounted(&request.questions[0].name, qtype),
                FilterVerdict::Allow
            ) {
                return R::Fallback;
            }
        }

        if let Some(mut resp) = runtime
            .cache
            .lane_response(&request)
            .or_else(|| runtime.cache.lane_failure(&request))
        {
            if !filter.is_trivially_allow()
                && Self::cname_uncloak(&client, &resp.answers, false).is_some()
            {
                return R::Fallback;
            }
            reactor_response_edns(&f, &mut resp, &request);
            if postprocess(&f, &mut resp, &request, ctx).is_err() {
                return R::Fallback;
            }
            onetdns_runtime::encode_limited(&request, &resp, out);
            if out.buf.is_empty() {
                return R::Fallback;
            }

            if self.rate_limiters.check(&client) == RateDecision::Throttle {
                out.clear();
                return R::Fallback;
            }

            if let Some(recorder) = self.events() {
                let timer = onetdns_control::RequestTimer::start_at(now);
                recorder.record_cache(true);
                onetdns_forward::note_cache_hit();
                let qname = &request.questions[0].name;
                let mut pending = PendingResponse::open(Some(recorder));
                self.rec_final_answer(&client, &request, qname, qtype, &resp);
                pending.sent(&out.buf);
                self.rec_latency(&client, Some(qname), timer.elapsed_us());
            }
            let qname = &request.questions[0].name;
            Self::count_fast_answer(&client, qname, qtype, &resp.answers);
            return R::Respond;
        }

        LANE.with(|slot| {
            let mut st = slot.borrow_mut();
            if st.as_ref().is_some_and(|state| {
                !Arc::ptr_eq(&state.runtime, &runtime) && !state.clients.is_empty()
            }) {
                return R::Fallback;
            }
            if st
                .as_ref()
                .is_some_and(|state| !Arc::ptr_eq(&state.runtime, &runtime))
            {
                *st = None;
            }
            // Last before the lane takes the query: every path above hands it to the synchronous
            // path, which checks the limits itself. Before the lane is built, so a throttled
            // query starts no lane thread.
            if self.rate_limiters.check(&client) == RateDecision::Throttle {
                return R::Fallback;
            }
            if st.is_none() {
                *st = LaneState::new(lane.chain.clone(), runtime.clone());
            }
            let Some(st) = st.as_mut() else {
                self.rate_limiters.refund(&client);
                return R::Fallback;
            };
            let token = st.next;
            let Some(taken) = st.submit(&request, token, now) else {
                self.rate_limiters.refund(&client);
                return R::Fallback;
            };
            // The completion counts the CNAME chain.
            Self::count_fast_answer(&client, &request.questions[0].name, qtype, &[]);
            st.next = st.next.wrapping_add(1);
            if let Some(recorder) = self.events() {
                let (_, stat) = client.log_stat();
                recorder.record_cache_for(false, stat, &request.questions[0].name);
            }
            st.clients.insert(
                token,
                LaneClient {
                    src: ctx.src,
                    raw: packet.to_vec(),
                    request,
                    client: *client,
                    submitted: now,
                    epoch: (taken == Taken::Started).then_some(epoch),
                    features: f.as_arc().clone(),
                    filter: filter.as_arc().clone(),
                },
            );
            R::Submitted
        })
    }

    #[cfg(unix)]
    fn reactor_pump(
        &self,
        fds: &[libc::pollfd],
        base: usize,
        map: &[usize],
        now: std::time::Instant,
        out: &mut Vec<(std::net::SocketAddr, Vec<u8>)>,
    ) {
        let Some(_lane) = &self.reactor_lane else {
            return;
        };
        LANE.with(|slot| {
            let mut st = slot.borrow_mut();
            let Some(st) = st.as_mut() else { return };
            st.pump(fds, base, map, now);
            self.lane_finish(st, out);
        })
    }

    #[cfg(unix)]
    fn reactor_tick(
        &self,
        now: std::time::Instant,
        out: &mut Vec<(std::net::SocketAddr, Vec<u8>)>,
    ) {
        let Some(_lane) = &self.reactor_lane else {
            return;
        };
        LANE.with(|slot| {
            let mut st = slot.borrow_mut();
            let Some(st) = st.as_mut() else { return };
            st.on_tick(now);
            self.lane_finish(st, out);
        })
    }

    fn handle_multi(&self, request: &Message, ctx: &RequestCtx) -> Option<Vec<Message>> {
        let mut responses = Vec::new();
        self.emit_responses(&self.features.load(), request, ctx, &mut |message| {
            responses.push(message);
            true
        })?;
        Some(responses)
    }

    /// FORMERR, not silence: a dropped query makes the client wait out its deadline before
    /// retrying. The response is a bare header, never larger than the query, so it cannot amplify.
    /// This runs before the normal path, so access control and rate limits are checked here.
    fn handle_unparsable(&self, packet: &[u8], ctx: &RequestCtx) -> Option<Message> {
        if !self.client_allowed(ctx) {
            return None;
        }
        let flags = u16::from_be_bytes([packet[2], packet[3]]);
        let mut response = Message::default();
        response.header.id = u16::from_be_bytes([packet[0], packet[1]]);
        response.header.response = true;
        response.header.opcode = ((flags >> 11) & 0xF) as u8;
        response.header.recursion_desired = flags & 0x0100 != 0;
        response.header.recursion_available = self
            .features
            .load()
            .recursion_available(response.header.opcode);
        response.header.rcode = ResponseCode::FormErr.0;
        onetdns_core::debug!(
            event = "dns.unparsable_query",
            client = %ctx.src.ip(),
            bytes = packet.len(),
            "Could not parse the query; answered FORMERR"
        );
        Some(response)
    }

    fn handle_stream(&self, request: &Message, ctx: &RequestCtx, out: &mut dyn Transmit) -> bool {
        // A zone transfer is one response of many messages.
        let mut pending = PendingResponse::open(self.events());
        let features = self.features.load();
        let tap = Tap::open(&features, ctx);
        self.emit_responses(&features, request, ctx, &mut |message| {
            let Some(sent) = out.send(&message) else {
                pending.cut();
                return false;
            };
            pending.sent(sent);
            if let Some(tap) = &tap {
                tap.sent(sent);
            }
            true
        })
        .is_some()
    }
}

/// A datagram on its way through the fast paths, which share its scan and one feature set. Each is
/// made by the first path that needs it.
pub(crate) struct WirePacket<'a> {
    pub(crate) bytes: &'a [u8],
    swap: &'a NativeFeatureSwap,
    scanned: OnceCell<Option<ScannedQuery<'a>>>,
    features: OnceCell<Snapshot<NativeFeatures>>,
}

impl<'a> WirePacket<'a> {
    fn new(bytes: &'a [u8], swap: &'a NativeFeatureSwap) -> Self {
        Self {
            bytes,
            swap,
            scanned: OnceCell::new(),
            features: OnceCell::new(),
        }
    }

    /// None when no fast path can answer the query.
    pub(crate) fn scanned(&self) -> Option<&ScannedQuery<'a>> {
        self.scanned.get_or_init(|| scan_query(self.bytes)).as_ref()
    }

    pub(crate) fn features(&self) -> &NativeFeatures {
        self.features.get_or_init(|| self.swap.load())
    }
}

/// How far the UDP wire path goes before it leaves a query to the caller.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// Cache hits only; the reactor submits the rest.
    #[cfg(unix)]
    Hit,
    /// Everything that waits on no upstream.
    Local,
    Resolve,
}

impl NativeServer {
    /// Also tells whether the pipeline ran to its end. Only such a response may go to the wire
    /// cache: a hit checks the query name again but not the answer.
    fn answer(
        &self,
        features: &NativeFeatures,
        request: &Message,
        ctx: &RequestCtx,
    ) -> Option<(Message, bool)> {
        // Ahead of TSIG errors, which go out before admission, so a dropped client gets no response
        // at all. With client-ID rules the ID decides whether a client is listed, not just the
        // address.
        let (client, acl) = self.access(ctx, request)?;
        let filter = self.filter.load();
        let client = filter.client(client);
        let timer = onetdns_control::RequestTimer::start();
        let ordinary_query = request.header.opcode == 0
            && request
                .questions
                .first()
                .is_none_or(|question| question.qtype != ApRt(251) && question.qtype != ApRt(252));
        let query_tsig = if ordinary_query && onetdns_dnssec::tsig::contains_tsig(request) {
            match self.check_tsig(request, ctx.raw, false, false) {
                Ok(context) => context,
                Err(response) => return Some((response, false)),
            }
        } else {
            None
        };
        let (mut resp, mut completed) =
            match self.handle_inner(request, ctx, features, (client, acl)) {
                std::ops::ControlFlow::Continue(reply) => (reply?, true),
                std::ops::ControlFlow::Break(reply) => (reply?, false),
            };
        if let Err(error) = postprocess(features, &mut resp, request, ctx) {
            onetdns_core::error!(event = "dns.response_postprocess_failed", %error,
                "EDNS post-processing of the response failed; replacing it with SERVFAIL");
            resp = error_resp(request, ResponseCode::ServFail);
            completed = false;
        }
        if let Some((key, request_tsig)) = query_tsig {
            resp.additionals.retain(|record| record.rtype != ApRt(250));
            if onetdns_dnssec::tsig::sign_response_message(
                &mut resp,
                &key,
                onetdns_core::unix_now(),
                &request_tsig,
            )
            .is_err()
            {
                resp = error_resp(request, ResponseCode::ServFail);
                onetdns_dnssec::tsig::sign_response_message(
                    &mut resp,
                    &key,
                    onetdns_core::unix_now(),
                    &request_tsig,
                )
                .expect("A minimal SERVFAIL can always be encoded before TSIG signing");
            }
        }
        if self.events().is_some() {
            self.rec_latency(
                &client,
                request.questions.first().map(|q| &q.name),
                timer.elapsed_us(),
            );
        }
        Some((resp, completed))
    }

    /// For paths that answer before resolving. Responses outside the pipeline must also pass access
    /// control and rate limits, or that path becomes an open amplifier.
    pub fn client_allowed(&self, ctx: &RequestCtx) -> bool {
        let client = self.identify(ctx, None);
        match self.acl.check(&client) {
            AclDecision::Allow => {}
            AclDecision::Deny => return false,
            AclDecision::Drop(reason) => {
                note_dropped(client.source_ip, reason);
                return false;
            }
        }
        self.rate_limiters.check(&client) == RateDecision::Permit
    }

    fn udp_wire(
        &self,
        packet: &[u8],
        ctx: &RequestCtx,
        out: &mut onetdns_proto::Writer,
        now: onetdns_runtime::Now,
        reach: Reach,
    ) -> Wire {
        let packet = WirePacket::new(packet, &self.features);
        let authority = self.authority_wire_dispatch(&packet, ctx, out, now.instant);
        if authority != Wire::Fallback {
            return authority;
        }
        self.wire_dispatch(&packet, ctx, out, now, reach)
    }

    /// Sends a cached UDP answer without parsing. Access control, rate limits, and blocking are
    /// still checked against the current generation even on a hit; failing that, the query takes
    /// the normal path.
    fn wire_dispatch(
        &self,
        packet: &WirePacket,
        ctx: &RequestCtx,
        out: &mut onetdns_proto::Writer,
        now: onetdns_runtime::Now,
        reach: Reach,
    ) -> Wire {
        if !self.features.lanes_hint().wire {
            return Wire::Fallback;
        }
        let f = packet.features();
        if !f.lanes.wire {
            return Wire::Fallback;
        }
        let Some(runtime) = f
            .lane_runtime
            .as_ref()
            .filter(|runtime| runtime.factory.is_some())
        else {
            return Wire::Fallback;
        };

        if self.safe_search.load(Ordering::Relaxed) {
            return Wire::Fallback;
        }
        if f.harden_large_queries && packet.bytes.len() > MAX_LARGE_QUERY_BYTES {
            return Wire::Fallback;
        }
        let Some(scanned) = packet.scanned() else {
            return Wire::Fallback;
        };
        if f.chain_only(scanned.qname, scanned.qtype) {
            return Wire::Fallback;
        }

        let filter = self.filter.load();
        let filter_tag = f.wire_tag(filter.as_arc());
        if let Some(hit) = runtime
            .cache
            .wire_get(scanned.key(), filter_tag, now.uptime)
        {
            return self.answer_wire_hit(&filter, scanned, hit, ctx, out, now.instant);
        }
        #[cfg(unix)]
        if reach == Reach::Hit {
            return Wire::Fallback;
        }
        if !filter.is_trivially_allow() {
            if let ControlFlow::Break(sent) =
                self.answer_wire_block(f, &filter, scanned, ctx, out, now.instant)
            {
                return sent;
            }
        }
        if reach == Reach::Local {
            return Wire::Fallback;
        }

        let Ok(request) = Message::parse(packet.bytes) else {
            return Wire::Fallback;
        };
        let epoch = runtime.cache.epoch();
        let mut pending = PendingResponse::open(self.events());
        let Some((response, completed)) = self.answer(f, &request, ctx) else {
            return Wire::Drop;
        };
        let negotiated = onetdns_runtime::max_udp(&request);
        // DNSCrypt limits an answer by its query packet, which `out` is limited to, not by EDNS.
        let limit = match ctx.transport {
            RtTransport::DnsCryptUdp => out.limit(),
            _ => negotiated,
        };
        pending.sent(onetdns_runtime::encode_within(
            &request, &response, out, limit,
        ));
        if out.buf.is_empty() {
            return Wire::Fallback;
        }
        // Do53 clients hit what is stored, so it must fit the size they negotiate.
        if !completed || out.buf.len() > negotiated {
            return Wire::Respond;
        }

        let mut log_answers = Vec::new();
        if self.events().is_some() {
            onetdns_control::querylog::encode_answers(&mut log_answers, &response.answers);
        }
        runtime.store_wire_response(
            epoch,
            scanned.key(),
            &out.buf,
            filter_tag,
            &log_answers,
            now.uptime,
        );
        Wire::Respond
    }

    /// Sends the cached answer once access control, the filter, and rate limits let the client
    /// have it.
    fn answer_wire_hit(
        &self,
        filter: &BlockEngine,
        scanned: &ScannedQuery,
        hit: WireHit<'_>,
        ctx: &RequestCtx,
        out: &mut onetdns_proto::Writer,
        now: std::time::Instant,
    ) -> Wire {
        // The structured path truncates what does not fit; deciding it first charges no limiter.
        if hit.entry().wire_len() > out.limit() {
            return Wire::Fallback;
        }
        let client = self.identify(ctx, None);
        if self.acl.check(&client) != AclDecision::Allow {
            return Wire::Fallback;
        }
        let client = filter.client(client);
        let qtype = ApRt(scanned.qtype);
        let qname = if filter.is_trivially_allow() {
            None
        } else {
            let Some(name) = ApName::from_uncompressed_wire(scanned.qname) else {
                return Wire::Fallback;
            };
            if client.safe_search().unwrap_or(false)
                || !matches!(client.verdict_uncounted(&name, qtype), FilterVerdict::Allow)
            {
                return Wire::Fallback;
            }
            Some(name)
        };
        if self.rate_limiters.check(&client) == RateDecision::Throttle {
            return Wire::Fallback;
        }
        hit.entry().emit_at_age(scanned, hit.elapsed_secs(), out);
        // Stored answers passed the CNAME check when they were stored.
        if let Some(name) = &qname {
            Self::count_fast_answer(&client, name, qtype, &[]);
        }
        if let Some(recorder) = self.events() {
            let timer = onetdns_control::RequestTimer::start_at(now);
            recorder.record_cache(true);
            self.rec_rc_diag_with(
                recorder,
                &client,
                Action::Resolved,
                QueryName::Wire(scanned.qname),
                Some(qtype),
                wire_rcode(&out.buf),
                "",
                None,
                EventDiag {
                    answers: Answers::Encoded(hit.entry().log_answers()),
                    flags: scanned_query_flags(scanned)
                        | wire_response_flags(&out.buf)
                        | onetdns_control::flag::CACHE_HIT,
                    response_size: wire_size(&out.buf),
                    ..Default::default()
                },
            );
            let (_, stat) = client.log_stat();
            recorder.record_latency_for(timer.elapsed_us(), stat, QueryName::Wire(scanned.qname));
        }
        Wire::Respond
    }

    /// Sends the block answer for a query the filter blocks on the name alone. Continues when the
    /// filter allows the query.
    fn answer_wire_block(
        &self,
        f: &NativeFeatures,
        filter: &BlockEngine,
        scanned: &ScannedQuery,
        ctx: &RequestCtx,
        out: &mut onetdns_proto::Writer,
        now: std::time::Instant,
    ) -> ControlFlow<Wire> {
        // Also keeps the miss below from storing an answer that differs per client: every client
        // gets a wire hit.
        if filter.has_client_specific_rules() {
            return ControlFlow::Break(Wire::Fallback);
        }
        let client = filter.client(self.identify(ctx, None));
        if client.safe_search().unwrap_or(false) {
            return ControlFlow::Break(Wire::Fallback);
        }
        let Some(qname) = ApName::from_uncompressed_wire(scanned.qname) else {
            return ControlFlow::Break(Wire::Fallback);
        };
        let qtype = ApRt(scanned.qtype);
        let explained = client.verdict_with_rule_uncounted(&qname, qtype);
        let block = match explained.verdict {
            FilterVerdict::Allow => return ControlFlow::Continue(()),
            FilterVerdict::Block(block) => block,
            _ => return ControlFlow::Break(Wire::Fallback),
        };
        // Before the filter, the normal path changes nothing for the queries this lane scans except
        // by access control and rate limits.
        if self.acl.check(&client) != AclDecision::Allow {
            return ControlFlow::Break(Wire::Fallback);
        }
        write_block_wire(
            scanned,
            scanned.rd,
            f.recursion_available(0),
            &block,
            self.block_ttl.load(Ordering::Acquire),
            f.edns_buffer,
            out,
        );
        // As for a hit: the structured path truncates it, and no limiter is charged yet.
        if out.buf.len() > out.limit()
            || self.rate_limiters.check(&client) == RateDecision::Throttle
        {
            out.clear();
            return ControlFlow::Break(Wire::Fallback);
        }
        Self::count_fast_answer(&client, &qname, qtype, &[]);
        if let Some(recorder) = self.events() {
            let timer = onetdns_control::RequestTimer::start_at(now);
            let rule = FilterRuleLabel::new(explained.stage, explained.matched, explained.source);
            let mut pending = PendingResponse::open(Some(recorder));
            self.rec_rc_diag(
                &client,
                Action::Blocked,
                Some(&qname),
                Some(qtype),
                Rcode::Code(block_rcode(&block, qtype).0),
                rule.as_match(),
            );
            pending.sent(&out.buf);
            self.rec_latency(&client, Some(&qname), timer.elapsed_us());
        }
        ControlFlow::Break(Wire::Respond)
    }

    fn emit_responses(
        &self,
        features: &NativeFeatures,
        request: &Message,
        ctx: &RequestCtx,
        emit: &mut dyn FnMut(Message) -> bool,
    ) -> Option<()> {
        let is_xfr = request.header.opcode == 0
            && request.questions.len() == 1
            && request
                .questions
                .first()
                .is_some_and(|q| q.qtype == ApRt(252) || q.qtype == ApRt(251));
        if !is_xfr {
            return emit(self.answer(features, request, ctx)?.0).then_some(());
        }
        let client = self.identify(ctx, Some(request));
        let acl = self.acl.check(&client);
        if let AclDecision::Drop(reason) = acl {
            note_dropped(client.source_ip, reason);
            return None;
        }
        let filter = self.filter.load();
        let client = filter.client(client);
        // These responses skip `postprocess`, and the transfer is signed as it is built.
        let recursion_available = features.recursion_available(request.header.opcode);
        let mut reply = |mut response: Message| {
            response.header.recursion_available = recursion_available;
            emit(response).then_some(())
        };
        let edns = match negotiate_edns(request, features.edns_buffer) {
            Ok(edns) => edns,
            Err(badvers) => return reply(badvers),
        };
        if request.questions[0].qclass != DnsClass::IN {
            return reply(edns_error_resp(
                request,
                ResponseCode::FormErr,
                features.edns_buffer,
            ));
        }

        let _timer = onetdns_control::RequestTimer::start();
        if acl == AclDecision::Deny {
            self.rec(&client, Action::Denied, None, None);
            let edns = with_ede(
                None,
                request,
                features.edns_buffer,
                onetdns_proto::ede_code::PROHIBITED,
                "access denied by ACL",
            );
            return reply(finalize(error_resp(request, ResponseCode::Refused), edns));
        }
        if self.rate_limiters.check(&client) == RateDecision::Throttle {
            self.rec_rc(
                &client,
                Action::Throttled,
                request.questions.first().map(|question| &question.name),
                request.questions.first().map(|question| question.qtype),
                ResponseCode::ServFail,
            );
            let edns = with_ede(
                None,
                request,
                features.edns_buffer,
                onetdns_proto::ede_code::PROHIBITED,
                "query rate limit exceeded",
            );
            return reply(finalize(error_resp(request, ResponseCode::ServFail), edns));
        }
        let qname = request.questions.first()?.name.clone();
        self.handle_axfr(request, ctx, &qname, &client, edns, emit)
    }
}
