use std::ops::ControlFlow;
use std::rc::Rc;
use std::time::Instant;

use onetdns_control::Action;
use onetdns_core::{AclDecision, RateDecision, RateLimiter};
use onetdns_proto::{DnsClass, Message, ProtoError, RecordType as ApRt, ResponseCode, Writer};
use onetdns_runtime::{answer_limit, encode_for, observe, Handler, RequestCtx, Transport};

use crate::native::authority::{write_signed, Transfer, TsigContext};
use crate::native::net::{aside, LaneNet};
use crate::native::observe::{note_dropped, tap, QueryLog};
use crate::native::query::{negotiate_edns, Kept};
use crate::native::response::{edns_error_resp, error_resp, finalize, postprocess, with_ede};
use crate::native::wire::Conditions;
use crate::native::{alone, Cx, NativeFeatures, NativeServer};

impl Handler for NativeServer {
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
        let under = self.conditions();
        let mut send = |wire: &[u8]| {
            let sent = emit(wire);
            if sent {
                log.sent(wire);
                tap(&under.features, ctx, received, wire);
            } else {
                log.cut();
            }
            sent
        };
        match self.admit_transfer(&log, &under, &request, ctx) {
            Some(Ok(transfer)) => transfer.send(&request, out, &mut send),
            Some(Err(reply)) => send(encode_for(ctx.transport, &request, &reply, out)),
            None => false,
        }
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

pub(super) struct Reply<'r> {
    message: Message,
    kept: Option<Kept<'r>>,
    signer: Option<Box<TsigContext>>,
}

impl NativeServer {
    pub(super) async fn answer<'r>(
        &'r self,
        cx: &Cx<'_, '_>,
        under: &'r Conditions,
        passed: bool,
        request: &'r Message,
        ctx: &RequestCtx<'_>,
    ) -> Option<Reply<'r>> {
        if request.header.response {
            return None;
        }
        let features = &*under.features;
        let (client, acl) = self.access(features, ctx, request)?;
        let client = under.filter.client(client);
        let finish = |reply: Option<Message>, kept: Option<Kept<'r>>| {
            let mut message = reply?;
            let whole = postprocess(features, &mut message, request);
            Some(Reply {
                message,
                kept: kept.filter(|_| whole),
                signer: None,
            })
        };
        if request.header.opcode != 0 {
            let reply = aside(|| self.answer_opcode(cx, request, ctx, features, client, acl));
            return finish(reply.await, None);
        }
        let mut scope = match self.admit(cx, request, features, client, acl) {
            ControlFlow::Continue(scope) => scope,
            ControlFlow::Break(reply) => return finish(reply, None),
        };
        match self
            .handle_inner(cx, &mut scope, ctx, features, passed)
            .await
        {
            ControlFlow::Continue((reply, kept)) => finish(Some(reply), kept),
            ControlFlow::Break(reply) => finish(reply, None),
        }
    }

    pub(crate) fn ask(
        &self,
        request: &Message,
        ctx: &RequestCtx,
    ) -> std::io::Result<Option<Message>> {
        let log = QueryLog::until_sent(self.events(), Instant::now());
        let under = self.conditions();
        let reply = alone(&self.blocking, async |net| {
            let cx = Cx { net, log: &log };
            if is_signed(request) {
                self.answer_signed(&cx, &under, request, ctx).await
            } else {
                self.answer(&cx, &under, false, request, ctx).await
            }
        })?;
        Ok(reply.and_then(|reply| {
            let mut out = Writer::new();
            self.write_reply(request, ctx.transport, &reply, under.tag(), &mut out);
            log.sent(&out.buf);
            Message::parse(&out.buf).ok()
        }))
    }

    pub(super) async fn answer_signed<'r>(
        &'r self,
        cx: &Cx<'_, '_>,
        under: &'r Conditions,
        request: &'r Message,
        ctx: &RequestCtx<'_>,
    ) -> Option<Reply<'r>> {
        // Ahead of TSIG errors, so a dropped client gets no response at all.
        self.access(&under.features, ctx, request)?;
        let signer = match self.check_tsig(request, ctx.raw, false) {
            Ok(tsig) => tsig.map(Box::new),
            Err(message) => {
                return Some(Reply {
                    message,
                    kept: None,
                    signer: None,
                })
            }
        };
        let mut reply = self.answer(cx, under, false, request, ctx).await?;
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
        let features = self.features.load();
        if packet.len() < 12 || !self.allowed(&features, ctx) {
            return;
        }
        let flags = u16::from_be_bytes([packet[2], packet[3]]);
        let opcode = (flags >> 11) & 0xF;
        let recursion = features.recursion_available(opcode as u8);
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
        request: &Message,
        transport: onetdns_runtime::Transport,
        reply: &Reply<'_>,
        tag: u64,
        out: &'o mut Writer,
    ) -> &'o [u8] {
        if let Some(signer) = &reply.signer {
            return write_signed(transport, request, &reply.message, signer, out);
        }
        if let Some((cache, ticket)) = reply.kept {
            let room = answer_limit(transport, request.udp_size(), out);
            if cache.write_kept(ticket, &reply.message, room, tag, out) {
                return &out.buf;
            }
        }
        encode_for(transport, request, &reply.message, out)
    }

    /// Whatever answers outside the pipeline must ask this, or it is an open amplifier.
    pub fn client_allowed(&self, ctx: &RequestCtx) -> bool {
        self.allowed(&self.features.load(), ctx)
    }

    fn allowed(&self, features: &NativeFeatures, ctx: &RequestCtx) -> bool {
        let client = self.identify(ctx, None);
        match features.admission.acl.check(&client) {
            AclDecision::Allow => {}
            AclDecision::Deny => return false,
            AclDecision::Drop(reason) => {
                note_dropped(client.source_ip, reason);
                return false;
            }
        }
        features.admission.limiters.check(&client) == RateDecision::Permit
    }

    fn admit_transfer(
        &self,
        log: &QueryLog,
        under: &Conditions,
        request: &Message,
        ctx: &RequestCtx,
    ) -> Option<Result<Transfer, Message>> {
        let features = &under.features;
        let client = self.identify(ctx, Some(request));
        let acl = features.admission.acl.check(&client);
        if let AclDecision::Drop(reason) = acl {
            note_dropped(client.source_ip, reason);
            return None;
        }
        let client = under.filter.client(client);
        let refuse = |mut response: Message| {
            response.header.recursion_available =
                features.recursion_available(request.header.opcode);
            Some(Err(response))
        };
        let edns = match negotiate_edns(request, features.edns_buffer) {
            Ok(edns) => edns,
            Err(badvers) => return refuse(badvers),
        };
        if request.questions[0].qclass != DnsClass::IN {
            return refuse(edns_error_resp(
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
            return refuse(finalize(error_resp(request, ResponseCode::Refused), edns));
        }
        if features.admission.limiters.check(&client) == RateDecision::Throttle {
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
            return refuse(finalize(error_resp(request, ResponseCode::ServFail), edns));
        }
        Some(self.open_transfer(log, request, ctx, &client, edns))
    }
}
