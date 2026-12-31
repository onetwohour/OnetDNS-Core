use std::cell::OnceCell;
use std::ops::ControlFlow;
use std::sync::atomic::Ordering;
use std::time::Instant;

use onetdns_control::{Action, Answers, EventDiag, PendingResponse, QueryName, Rcode};

use crate::cache::wire::{scan_query, ScannedQuery};
use crate::cache::WireHit;
use crate::native::observe::{scanned_query_flags, wire_rcode, wire_response_flags, wire_size};
use onetdns_core::{AclDecision, FilterVerdict, RateDecision, RateLimiter, Snapshot};
use onetdns_filter::{BlockEngine, NameKey};
use onetdns_proto::{DnsClass, Labels, Message, RecordType as ApRt, ResponseCode};
use onetdns_runtime::{
    encode_for, max_udp, Handler, RequestCtx, Transmit, WireDisposition as Wire,
};

use crate::native::observe::note_dropped;
use crate::native::observe::Tap;
use crate::native::query::{negotiate_edns, RuleMatch};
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
        self.answer(&self.features.load(), request, ctx, Instant::now())
            .map(|(response, _)| response)
    }

    fn respond(
        &self,
        request: &Message,
        ctx: &RequestCtx,
        received: Instant,
        out: &mut dyn Transmit,
    ) -> bool {
        let mut pending = PendingResponse::open(self.events());
        let features = self.features.load();
        let tap = Tap::open(&features, ctx);
        let Some((response, _)) = self.answer(&features, request, ctx, received) else {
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

    fn stream_idle_timeout(&self) -> Option<std::time::Duration> {
        let timeout = self.features.load().tcp_keepalive_100ms?;
        Some(std::time::Duration::from_millis(u64::from(timeout) * 100))
    }

    fn handle_wire(
        &self,
        packet: &[u8],
        ctx: &RequestCtx,
        out: &mut onetdns_proto::Writer,
        now: onetdns_runtime::Now,
    ) -> Wire {
        let packet = WirePacket::new(packet, &self.features);
        match self.wire_local(&packet, ctx, out, now) {
            Wire::Fallback => self.wire_resolve(&packet, ctx, out, now),
            answered => answered,
        }
    }

    fn handle_wire_local(
        &self,
        packet: &[u8],
        ctx: &RequestCtx,
        out: &mut onetdns_proto::Writer,
        now: onetdns_runtime::Now,
    ) -> Wire {
        self.wire_local(&WirePacket::new(packet, &self.features), ctx, out, now)
    }

    fn handle_preencoded_stream(
        &self,
        request: &Message,
        ctx: &RequestCtx,
        out: &mut onetdns_proto::Writer,
        emit: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Option<bool> {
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

    fn reactor_active(&self) -> bool {
        self.features.lanes_hint().reactor && self.features.load().reactor_resolves()
    }

    fn lane<'a>(
        &'a self,
        poller: &'a onetdns_core::poll::Poller,
    ) -> Box<dyn onetdns_runtime::Lane + 'a> {
        Box::new(crate::native::lane::ServerLane::new(self, poller))
    }

    fn handle_multi(&self, request: &Message, ctx: &RequestCtx) -> Option<Vec<Message>> {
        let mut responses = Vec::new();
        self.emit_responses(&self.features.load(), request, ctx, &mut |message| {
            responses.push(message);
            true
        })?;
        Some(responses)
    }

    /// A dropped query makes the client wait. A bare header cannot amplify.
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

pub(crate) struct WirePacket<'a> {
    pub(crate) bytes: &'a [u8],
    swap: &'a NativeFeatureSwap,
    scanned: OnceCell<Option<ScannedQuery<'a>>>,
    features: OnceCell<Snapshot<NativeFeatures>>,
    allowed: OnceCell<Snapshot<BlockEngine>>,
}

impl<'a> WirePacket<'a> {
    pub(crate) fn new(bytes: &'a [u8], swap: &'a NativeFeatureSwap) -> Self {
        Self {
            bytes,
            swap,
            scanned: OnceCell::new(),
            features: OnceCell::new(),
            allowed: OnceCell::new(),
        }
    }

    pub(crate) fn scanned(&self) -> Option<&ScannedQuery<'a>> {
        self.scanned.get_or_init(|| scan_query(self.bytes)).as_ref()
    }

    pub(crate) fn features(&self) -> &Snapshot<NativeFeatures> {
        self.features.get_or_init(|| self.swap.load())
    }

    pub(crate) fn shared(&self) -> Option<(&ScannedQuery<'a>, &Snapshot<BlockEngine>)> {
        let filter = self.allowed.get()?;
        Some((self.scanned()?, filter))
    }
}

impl NativeServer {
    /// The flag tells whether the pipeline ran to its end; only then may it be cached.
    fn answer(
        &self,
        features: &NativeFeatures,
        request: &Message,
        ctx: &RequestCtx,
        received: Instant,
    ) -> Option<(Message, bool)> {
        // Ahead of TSIG errors, so a dropped client gets no response at all.
        let (client, acl) = self.access(ctx, request)?;
        let filter = self.filter.load();
        let client = filter.client(client);
        let _timer = onetdns_control::RequestTimer::start_at(received);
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
        let (mut resp, completed) = match self.handle_inner(request, ctx, features, (client, acl)) {
            std::ops::ControlFlow::Continue(reply) => (reply?, true),
            std::ops::ControlFlow::Break(reply) => (reply?, false),
        };
        postprocess(features, &mut resp, request);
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
        Some((resp, completed))
    }

    /// Whatever answers outside the pipeline must ask this, or it is an open amplifier.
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

    pub(crate) fn wire_local(
        &self,
        packet: &WirePacket,
        ctx: &RequestCtx,
        out: &mut onetdns_proto::Writer,
        now: onetdns_runtime::Now,
    ) -> Wire {
        let authority = self.authority_wire_dispatch(packet, ctx, out, now.instant);
        if authority != Wire::Fallback {
            return authority;
        }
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
        if !filter.is_trivially_allow() {
            if let ControlFlow::Break(sent) =
                self.answer_wire_block(f, &filter, scanned, ctx, out, now.instant)
            {
                return sent;
            }
        }
        let _ = packet.allowed.set(filter);
        Wire::Fallback
    }

    fn wire_resolve(
        &self,
        packet: &WirePacket,
        ctx: &RequestCtx,
        out: &mut onetdns_proto::Writer,
        now: onetdns_runtime::Now,
    ) -> Wire {
        let Some((scanned, filter)) = packet.shared() else {
            return Wire::Fallback;
        };
        let f = packet.features();
        let Some(runtime) = &f.lane_runtime else {
            return Wire::Fallback;
        };
        let Ok(request) = Message::parse(packet.bytes) else {
            return Wire::Fallback;
        };
        let epoch = runtime.cache.epoch();
        let mut pending = PendingResponse::open(self.events());
        let Some((response, completed)) = self.answer(f, &request, ctx, now.instant) else {
            return Wire::Drop;
        };
        let wire = encode_for(ctx.transport, &request, &response, out);
        pending.sent(wire);
        // Datagrams hit what is stored, so it must fit the size they negotiate.
        if completed && wire.len() <= max_udp(&request) {
            runtime.store_wire_response(
                epoch,
                scanned.key(),
                wire,
                f.wire_tag(filter),
                self.events().map(|_| response.answers.as_slice()),
                now.uptime,
            );
        }
        Wire::Respond
    }

    fn answer_wire_hit(
        &self,
        filter: &BlockEngine,
        scanned: &ScannedQuery,
        hit: WireHit<'_>,
        ctx: &RequestCtx,
        out: &mut onetdns_proto::Writer,
        now: std::time::Instant,
    ) -> Wire {
        // The structured path truncates; decided first, no limiter is charged.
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
            let Some(name) = Labels::from_uncompressed_wire(scanned.qname) else {
                return Wire::Fallback;
            };
            if client.safe_search().unwrap_or(false)
                || !matches!(client.verdict_uncounted(name, qtype), FilterVerdict::Allow)
            {
                return Wire::Fallback;
            }
            Some(name)
        };
        if self.rate_limiters.check(&client) == RateDecision::Throttle {
            return Wire::Fallback;
        }
        hit.entry().emit_at_age(scanned, hit.elapsed_secs(), out);
        if let Some(name) = qname {
            Self::count_fast_answer(&client, name, qtype);
        }
        if let Some(recorder) = self.events() {
            let _timer = onetdns_control::RequestTimer::start_at(now);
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
        }
        Wire::Respond
    }

    fn answer_wire_block(
        &self,
        f: &NativeFeatures,
        filter: &BlockEngine,
        scanned: &ScannedQuery,
        ctx: &RequestCtx,
        out: &mut onetdns_proto::Writer,
        now: std::time::Instant,
    ) -> ControlFlow<Wire> {
        // Every client gets a wire hit, so no answer that differs by client may be stored.
        if filter.has_client_specific_rules() {
            return ControlFlow::Break(Wire::Fallback);
        }
        let client = filter.client(self.identify(ctx, None));
        if client.safe_search().unwrap_or(false) {
            return ControlFlow::Break(Wire::Fallback);
        }
        let Some(qname) = Labels::from_uncompressed_wire(scanned.qname) else {
            return ControlFlow::Break(Wire::Fallback);
        };
        let qtype = ApRt(scanned.qtype);
        let mut key = NameKey::default();
        let explained = client.verdict_with_rule_uncounted(qname, qtype, &mut key);
        let block = match explained.verdict {
            FilterVerdict::Allow => return ControlFlow::Continue(()),
            FilterVerdict::Block(block) => block,
            _ => return ControlFlow::Break(Wire::Fallback),
        };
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
        Self::count_fast_answer(&client, qname, qtype);
        if let Some(recorder) = self.events() {
            let _timer = onetdns_control::RequestTimer::start_at(now);
            let mut pending = PendingResponse::open(Some(recorder));
            let rule = explained.matched.as_deref();
            self.rec_rc_diag(
                &client,
                Action::Blocked,
                QueryName::Wire(scanned.qname),
                Some(qtype),
                Rcode::Code(block_rcode(&block, qtype).0),
                RuleMatch::filter(explained.stage, rule, explained.source),
            );
            pending.sent(&out.buf);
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
            let (response, _) = self.answer(features, request, ctx, Instant::now())?;
            return emit(response).then_some(());
        }
        let client = self.identify(ctx, Some(request));
        let acl = self.acl.check(&client);
        if let AclDecision::Drop(reason) = acl {
            note_dropped(client.source_ip, reason);
            return None;
        }
        let filter = self.filter.load();
        let client = filter.client(client);
        // These skip `postprocess`, and the transfer is signed as it is built.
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
