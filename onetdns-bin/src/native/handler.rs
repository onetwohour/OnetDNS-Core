use std::cell::OnceCell;
use std::ops::ControlFlow;
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use onetdns_control::{Action, Answers, EventDiag, QueryName, Rcode};
use onetdns_core::{AclDecision, FilterVerdict, RateDecision, RateLimiter, Snapshot};
use onetdns_filter::{BlockEngine, NameKey};
use onetdns_proto::{
    DnsClass, Labels, Message, ProtoError, RecordType as ApRt, ResponseCode, Writer,
};
use onetdns_runtime::{encode_for, max_udp, observe, Handler, Now, RequestCtx, Transport};

use crate::cache::wire::{scan_query, ScannedQuery};
use crate::cache::{NormalizedRequestKey, WireHit, WireStamp};
use crate::native::authority::{write_signed, TsigContext};
use crate::native::net::{aside, LaneNet};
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

    fn stream_idle_timeout(&self) -> Option<std::time::Duration> {
        let timeout = self.features.load().tcp_keepalive_100ms?;
        Some(std::time::Duration::from_millis(u64::from(timeout) * 100))
    }

    fn transfer(
        &self,
        packet: &[u8],
        ctx: &RequestCtx,
        received: Instant,
        out: &mut Writer,
        emit: &mut dyn FnMut(&[u8]) -> bool,
    ) -> bool {
        let Ok(request) = Message::parse(packet) else {
            return false;
        };
        let log = QueryLog::until_sent(self.events(), received);
        let mut send = |wire: &[u8]| {
            let sent = emit(wire);
            if sent {
                log.sent(wire);
            } else {
                log.cut();
            }
            sent
        };
        if let Some(sent) = self.handle_cached_axfr_wire(&log, &request, ctx, out, &mut send) {
            return sent;
        }
        let features = self.features.load();
        self.emit_transfer(&log, &features, &request, ctx, &mut |message| {
            let wire = encode_for(ctx.transport, &request, &message, out);
            let sent = send(wire);
            if sent {
                tap(&features, ctx, received, wire);
            }
            sent
        })
        .is_some()
    }

    fn lane<'a>(
        &'a self,
        poller: &'a onetdns_core::poll::Poller,
    ) -> Box<dyn onetdns_runtime::Lane + 'a> {
        let net = Rc::new(LaneNet::new(poller, &self.blocking));
        Box::new(super::lane::open(self, net))
    }
}

pub(super) fn asks_transfer(request: &Message) -> bool {
    request.header.opcode == 0
        && matches!(request.questions.as_slice(), [question] if matches!(question.qtype, ApRt(251 | 252)))
}

pub(super) fn is_signed(request: &Message) -> bool {
    request.header.opcode == 0
        && !asks_transfer(request)
        && onetdns_dnssec::tsig::contains_tsig(request)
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
    signer: Option<Box<TsigContext>>,
}

impl NativeServer {
    pub(super) async fn answer(
        &self,
        cx: &Cx<'_, '_>,
        features: &NativeFeatures,
        request: &Message,
        ctx: &RequestCtx<'_>,
    ) -> Option<Reply> {
        if request.header.response {
            return None;
        }
        let (client, acl) = self.access(ctx, request)?;
        let filter = self.filter.load();
        let client = filter.client(client);
        let finish = |reply: Option<Message>, whole| {
            let mut message = reply?;
            postprocess(features, &mut message, request);
            Some(Reply {
                message,
                whole,
                signer: None,
            })
        };
        if request.header.opcode != 0 {
            let reply = aside(|| self.answer_opcode(cx, request, ctx, features, client, acl));
            return finish(reply.await, false);
        }
        let mut scope = match self.admit(cx, request, features, client, acl) {
            ControlFlow::Continue(scope) => scope,
            ControlFlow::Break(reply) => return finish(reply, false),
        };
        match self.handle_inner(cx, &mut scope, ctx, features).await {
            ControlFlow::Continue(reply) => finish(reply, true),
            ControlFlow::Break(reply) => finish(reply, false),
        }
    }

    pub fn handle(&self, request: &Message, ctx: &RequestCtx) -> Option<Message> {
        let log = QueryLog::new(self.events(), Instant::now());
        let wire = self.answer_here(&log, &self.features.load(), request, ctx)?;
        Message::parse(&wire).ok()
    }

    /// For a query that came inside another message.
    pub(crate) fn respond(
        &self,
        request: &Message,
        ctx: &RequestCtx,
        received: Instant,
    ) -> Option<Vec<u8>> {
        let log = QueryLog::until_sent(self.events(), received);
        let features = self.features.load();
        let wire = self.answer_here(&log, &features, request, ctx)?;
        log.sent(&wire);
        tap(&features, ctx, received, &wire);
        Some(wire)
    }

    fn answer_here(
        &self,
        log: &QueryLog,
        features: &NativeFeatures,
        request: &Message,
        ctx: &RequestCtx,
    ) -> Option<Vec<u8>> {
        let cx = Cx::caller(log);
        let reply = if is_signed(request) {
            finish_now(self.answer_signed(&cx, features, request, ctx))
        } else {
            finish_now(self.answer(&cx, features, request, ctx))
        }?;
        let mut out = Writer::new();
        self.write_reply(features, request, ctx.transport, &reply, None, &mut out);
        Some(out.buf)
    }

    pub(super) async fn answer_signed(
        &self,
        cx: &Cx<'_, '_>,
        features: &NativeFeatures,
        request: &Message,
        ctx: &RequestCtx<'_>,
    ) -> Option<Reply> {
        // Ahead of TSIG errors, so a dropped client gets no response at all.
        self.access(ctx, request)?;
        let signer = match self.check_tsig(request, ctx.raw, false) {
            Ok(tsig) => tsig.map(Box::new),
            Err(message) => {
                return Some(Reply {
                    message,
                    whole: false,
                    signer: None,
                })
            }
        };
        let mut reply = self.answer(cx, features, request, ctx).await?;
        if signer.is_some() {
            let records = &mut reply.message.additionals;
            records.retain(|record| record.rtype != ApRt(250));
        }
        reply.signer = signer;
        Some(reply)
    }

    /// A dropped query makes the client wait. A bare header cannot amplify.
    pub(super) fn refuse_unreadable(
        &self,
        packet: &[u8],
        ctx: &RequestCtx,
        error: &ProtoError,
        out: &mut Writer,
    ) {
        out.clear();
        if !matches!(ctx.transport, Transport::Do53Udp | Transport::DnsCryptUdp) {
            observe::record_error(ctx.transport.name(), "dns_parse", Some(ctx.src), error);
        }
        if packet.len() < 12 || !self.client_allowed(ctx) {
            return;
        }
        let flags = u16::from_be_bytes([packet[2], packet[3]]);
        let opcode = (flags >> 11) & 0xF;
        let recursion = self.features.load().recursion_available(opcode as u8);
        out.push_bytes(&packet[..2]);
        // QR, with the query's opcode and RD.
        out.push_u16(0x8000 | flags & 0x7900 | u16::from(recursion) << 7 | ResponseCode::FormErr.0);
        out.push_bytes(&[0; 8]);
        onetdns_core::debug!(
            event = "dns.unparsable_query",
            client = %ctx.src.ip(),
            bytes = packet.len(),
            "Could not parse the query; answered FORMERR"
        );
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
        if let Some(signer) = &reply.signer {
            return write_signed(transport, request, &reply.message, signer, out);
        }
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
        now: Now,
    ) -> bool {
        if self.authority_wire_dispatch(packet, ctx, out, now.instant) {
            return true;
        }
        if !self.features.lanes_hint().wire {
            return false;
        }
        let f = packet.features();
        if !f.lanes.wire {
            return false;
        }
        let Some((_, cache)) = &f.wire else {
            return false;
        };

        if self.safe_search.load(Ordering::Relaxed) {
            return false;
        }
        if f.harden_large_queries && packet.bytes.len() > MAX_LARGE_QUERY_BYTES {
            return false;
        }
        let Some(scanned) = packet.scanned() else {
            return false;
        };
        if f.chain_only(scanned.qname, scanned.qtype) {
            return false;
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
        false
    }

    fn answer_wire_hit(
        &self,
        filter: &BlockEngine,
        scanned: &ScannedQuery,
        hit: WireHit<'_>,
        ctx: &RequestCtx,
        out: &mut Writer,
        now: Instant,
    ) -> bool {
        // The structured path truncates; decided first, no limiter is charged.
        if hit.entry().wire_len() > out.limit() {
            return false;
        }
        let client = self.identify(ctx, None);
        if self.acl.check(&client) != AclDecision::Allow {
            return false;
        }
        let client = filter.client(client);
        let qtype = ApRt(scanned.qtype);
        let qname = if filter.is_trivially_allow() {
            None
        } else {
            let Some(name) = Labels::from_uncompressed_wire(scanned.qname) else {
                return false;
            };
            if client.safe_search().unwrap_or(false)
                || !matches!(client.verdict_uncounted(name, qtype), FilterVerdict::Allow)
            {
                return false;
            }
            Some(name)
        };
        if self.rate_limiters.check(&client) == RateDecision::Throttle {
            return false;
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
        true
    }

    fn answer_wire_block(
        &self,
        f: &NativeFeatures,
        filter: &BlockEngine,
        scanned: &ScannedQuery,
        ctx: &RequestCtx,
        out: &mut Writer,
        now: Instant,
    ) -> ControlFlow<bool> {
        // Every client gets a wire hit, so no answer that differs by client may be stored.
        if filter.has_client_specific_rules() {
            return ControlFlow::Break(false);
        }
        let client = filter.client(self.identify(ctx, None));
        if client.safe_search().unwrap_or(false) {
            return ControlFlow::Break(false);
        }
        let Some(qname) = Labels::from_uncompressed_wire(scanned.qname) else {
            return ControlFlow::Break(false);
        };
        let qtype = ApRt(scanned.qtype);
        let mut key = NameKey::default();
        let explained = client.verdict_with_rule_uncounted(qname, qtype, &mut key);
        let block = match explained.verdict {
            FilterVerdict::Allow => return ControlFlow::Continue(()),
            FilterVerdict::Block(block) => block,
            _ => return ControlFlow::Break(false),
        };
        if self.acl.check(&client) != AclDecision::Allow {
            return ControlFlow::Break(false);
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
            return ControlFlow::Break(false);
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
        ControlFlow::Break(true)
    }

    pub(super) fn emit_transfer(
        &self,
        log: &QueryLog,
        features: &NativeFeatures,
        request: &Message,
        ctx: &RequestCtx,
        emit: &mut dyn FnMut(Message) -> bool,
    ) -> Option<()> {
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
