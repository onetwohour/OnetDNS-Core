use std::cell::OnceCell;
use std::ops::ControlFlow;
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use onetdns_control::{Action, Answers, EventDiag, QueryName, Rcode};
use onetdns_core::{AclDecision, FilterVerdict, RateDecision, RateLimiter, Snapshot};
use onetdns_filter::{BlockEngine, NameKey};
use onetdns_proto::{DnsClass, Labels, Message, RecordType as ApRt, ResponseCode, Writer};
use onetdns_runtime::{
    encode_for, max_udp, Handler, RequestCtx, Transmit, WireDisposition as Wire,
};

use crate::cache::wire::{scan_query, ScannedQuery};
use crate::cache::{NormalizedRequestKey, WireHit, WireStamp};
use crate::native::net::LaneNet;
use crate::native::observe::{
    note_dropped, scanned_query_flags, tap, wire_rcode, wire_response_flags, wire_size, QueryLog,
};
use crate::native::query::{negotiate_edns, RuleMatch};
use crate::native::response::{
    block_rcode, edns_error_resp, error_resp, finalize, postprocess, with_ede, write_block_wire,
};
use crate::native::{
    finish_now, Cx, NativeFeatureSwap, NativeFeatures, NativeServer, MAX_LARGE_QUERY_BYTES,
};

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
        let log = QueryLog::new(self.events(), Instant::now());
        self.answer_here(&log, &self.features.load(), request, ctx)
    }

    fn respond(
        &self,
        request: &Message,
        ctx: &RequestCtx,
        received: Instant,
        out: &mut dyn Transmit,
    ) -> bool {
        let log = QueryLog::until_sent(self.events(), received);
        let features = self.features.load();
        let Some(answer) = self.answer_here(&log, &features, request, ctx) else {
            return false;
        };
        let Some(sent) = out.send(&answer) else {
            return false;
        };
        log.sent(sent);
        tap(&features, ctx, received, sent);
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
        out: &mut Writer,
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
        out: &mut Writer,
        now: onetdns_runtime::Now,
    ) -> Wire {
        self.wire_local(&WirePacket::new(packet, &self.features), ctx, out, now)
    }

    fn handle_preencoded_stream(
        &self,
        request: &Message,
        ctx: &RequestCtx,
        out: &mut Writer,
        emit: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Option<bool> {
        let log = QueryLog::until_sent(self.events(), Instant::now());
        self.handle_cached_axfr_wire(&log, request, ctx, out, &mut |wire| {
            if !emit(wire) {
                log.cut();
                return false;
            }
            log.sent(wire);
            true
        })
    }

    fn lane<'a>(
        &'a self,
        poller: &'a onetdns_core::poll::Poller,
    ) -> Box<dyn onetdns_runtime::Lane + 'a> {
        let net = Rc::new(LaneNet::new(poller, &self.blocking));
        Box::new(super::lane::open(self, net))
    }

    fn handle_multi(&self, request: &Message, ctx: &RequestCtx) -> Option<Vec<Message>> {
        let mut responses = Vec::new();
        let log = QueryLog::new(self.events(), Instant::now());
        self.emit_responses(&log, &self.features.load(), request, ctx, &mut |message| {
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
        let received = Instant::now();
        let log = QueryLog::until_sent(self.events(), received);
        let features = self.features.load();
        self.emit_responses(&log, &features, request, ctx, &mut |message| {
            let Some(sent) = out.send(&message) else {
                log.cut();
                return false;
            };
            log.sent(sent);
            tap(&features, ctx, received, sent);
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

    pub(super) fn stamp(&self) -> Option<WireStamp> {
        let filter = self.allowed.get()?;
        let features = self.features();
        let (_, cache) = features.wire.as_ref()?;
        Some(cache.wire_stamp(features.wire_tag(filter)))
    }
}

pub(super) struct Reply {
    message: Message,
    /// Made by the whole pipeline; no other reply may be stored.
    whole: bool,
}

impl NativeServer {
    pub(super) async fn answer(
        &self,
        cx: &Cx<'_, '_>,
        features: &NativeFeatures,
        request: &Message,
        ctx: &RequestCtx<'_>,
    ) -> Option<Reply> {
        let (client, acl) = self.access(ctx, request)?;
        let filter = self.filter.load();
        let client = filter.client(client);
        let finish = |reply: Option<Message>, whole| {
            let mut message = reply?;
            postprocess(features, &mut message, request);
            Some(Reply { message, whole })
        };
        let mut scope = match self.admit(cx, request, ctx, features, client, acl) {
            ControlFlow::Continue(scope) => scope,
            ControlFlow::Break(reply) => return finish(reply, false),
        };
        match self.handle_inner(cx, &mut scope, ctx, features).await {
            ControlFlow::Continue(reply) => finish(reply, true),
            ControlFlow::Break(reply) => finish(reply, false),
        }
    }

    /// On the calling thread, the only place where a query may come with a TSIG.
    fn answer_here(
        &self,
        log: &QueryLog,
        features: &NativeFeatures,
        request: &Message,
        ctx: &RequestCtx,
    ) -> Option<Message> {
        let cx = Cx::caller(log);
        let answer = || Some(finish_now(self.answer(&cx, features, request, ctx))?.message);
        let mut questions = request.questions.iter();
        if request.header.opcode != 0
            || questions.any(|question| matches!(question.qtype, ApRt(251 | 252)))
            || !onetdns_dnssec::tsig::contains_tsig(request)
        {
            return answer();
        }
        // Ahead of TSIG errors, so a dropped client gets no response at all.
        self.access(ctx, request)?;
        let tsig = match self.check_tsig(request, ctx.raw, false, false) {
            Ok(tsig) => tsig,
            Err(refusal) => return Some(refusal),
        };
        let mut message = answer()?;
        if let Some((key, request_tsig)) = tsig {
            message
                .additionals
                .retain(|record| record.rtype != ApRt(250));
            let now = onetdns_core::unix_now();
            let sign = onetdns_dnssec::tsig::sign_response_message;
            if sign(&mut message, &key, now, &request_tsig).is_err() {
                message = error_resp(request, ResponseCode::ServFail);
                sign(&mut message, &key, now, &request_tsig)
                    .expect("A minimal SERVFAIL can always be encoded before TSIG signing");
            }
        }
        Some(message)
    }

    pub(super) fn write_reply<'o>(
        &self,
        features: &NativeFeatures,
        request: &Message,
        transport: onetdns_runtime::Transport,
        reply: &Reply,
        stamp: Option<WireStamp>,
        out: &'o mut Writer,
    ) -> &'o [u8] {
        let wire = encode_for(transport, request, &reply.message, out);
        // Datagrams hit what is stored, so it must fit the size they negotiate.
        let kept = stamp.filter(|_| reply.whole && wire.len() <= max_udp(request));
        if let (Some(stamp), Some((factory, cache))) = (kept, &features.wire) {
            if let Some(key) = NormalizedRequestKey::from_request(request) {
                let logged = self.events().map(|_| reply.message.answers.as_slice());
                cache.store_wire(factory, stamp, key.as_slice(), wire, logged);
            }
        }
        wire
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
        out: &mut Writer,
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
        let Some((_, cache)) = &f.wire else {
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
        if let Some(hit) = cache.wire_get(scanned.key(), filter_tag, now.uptime) {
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
        out: &mut Writer,
        now: onetdns_runtime::Now,
    ) -> Wire {
        let Some(stamp) = packet.stamp() else {
            return Wire::Fallback;
        };
        let Ok(request) = Message::parse(packet.bytes) else {
            return Wire::Fallback;
        };
        let features = packet.features();
        let log = QueryLog::until_sent(self.events(), now.instant);
        let cx = Cx::caller(&log);
        let Some(reply) = finish_now(self.answer(&cx, features, &request, ctx)) else {
            return Wire::Drop;
        };
        let transport = ctx.transport;
        log.sent(self.write_reply(features, &request, transport, &reply, Some(stamp), out));
        Wire::Respond
    }

    fn answer_wire_hit(
        &self,
        filter: &BlockEngine,
        scanned: &ScannedQuery,
        hit: WireHit<'_>,
        ctx: &RequestCtx,
        out: &mut Writer,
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
        let log = QueryLog::new(self.events(), now);
        if log.is_on() {
            log.cache_lookup(true);
            log.rec_diag(
                &client,
                Action::Resolved,
                QueryName::Wire(scanned.qname),
                Some(qtype),
                "",
                EventDiag {
                    rcode: wire_rcode(&out.buf),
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
        out: &mut Writer,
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
        let log = QueryLog::until_sent(self.events(), now);
        if log.is_on() {
            let rule = explained.matched.as_deref();
            log.rec_rule(
                &client,
                Action::Blocked,
                QueryName::Wire(scanned.qname),
                Some(qtype),
                Rcode::Code(block_rcode(&block, qtype).0),
                RuleMatch::filter(explained.stage, rule, explained.source),
            );
            log.sent(&out.buf);
        }
        ControlFlow::Break(Wire::Respond)
    }

    fn emit_responses(
        &self,
        log: &QueryLog,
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
            let answer = self.answer_here(log, features, request, ctx)?;
            return emit(answer).then_some(());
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

        if acl == AclDecision::Deny {
            log.rec(&client, Action::Denied, None, None);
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
            log.rec_rc(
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
        self.handle_axfr(log, request, ctx, &client, edns, emit)
    }
}
