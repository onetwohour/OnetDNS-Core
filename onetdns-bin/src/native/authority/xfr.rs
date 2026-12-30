//! Zone transfers (AXFR and IXFR) and the messages they are sent in.

use std::sync::atomic::AtomicU64;

use onetdns_control::Action;
use onetdns_core::log::sampled;
use onetdns_core::{unix_now, AclDecision, MutexExt, RateLimiter};
use onetdns_filter::FilterClient;
use onetdns_proto::{
    DnsClass, Edns, Message, Name as ApName, RData as ApRData, Record as ApRecord,
    RecordType as ApRt, ResponseCode,
};
use onetdns_runtime::{RequestCtx, Transport as RtTransport};

use super::tsig::TsigContext;
use crate::native::query::negotiate_edns;
use crate::native::response::{base_response, error_resp, finalize};
use crate::native::NativeServer;

impl NativeServer {
    /// Sends the pre-encoded zone transfer as is, instead of encoding the zone each time.
    pub(crate) fn handle_cached_axfr_wire(
        &self,
        request: &Message,
        ctx: &RequestCtx,
        out: &mut onetdns_proto::Writer,
        emit: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Option<bool> {
        let authority = self.authority.load();
        if request.header.opcode != 0
            || request.questions.len() != 1
            || !request.authorities.is_empty()
            || request.questions[0].qtype != ApRt(252)
            || request.questions[0].qclass != DnsClass::IN
            || !ctx.transport.supports_xfr()
            || self.rate_limiters.is_active()
        {
            return None;
        }
        let features = self.features.load();
        // dnstap needs one entry per envelope, which pre-built bytes cannot provide.
        if features.dnstap.is_some() {
            return None;
        }
        let client = self.identify(ctx, Some(request));
        if self.acl.check(&client) != AclDecision::Allow
            || !authority.xfr_allow.contains(&ctx.src.ip())
        {
            return None;
        }
        // An EDNS version this server does not speak gets BADVERS on the Message path.
        let opt = negotiate_edns(request, features.edns_buffer)
            .ok()?
            .map(|edns| {
                edns.try_to_record()
                    .expect("Response EDNS limited internally can always be encoded")
            });

        let tsig_ctx = if onetdns_dnssec::tsig::contains_tsig(request) {
            match self.check_tsig(request, ctx.raw, authority.xfr_tsig_required, false) {
                Ok(Some(context)) => Some(context),
                Ok(None) | Err(_) => return None,
            }
        } else if authority.xfr_tsig_required {
            return None;
        } else {
            None
        };

        let store = self.xfr_store.as_ref()?.load();
        let question = &request.questions[0];
        let zone = store.zone_exact(&question.name)?;
        let templates = zone.axfr_wire_templates()?;
        let question_wire = question.name.as_uncompressed_wire();
        let recursion_available = features.recursion_available(request.header.opcode);
        let filter = self.filter.load();
        let mut previous_mac = None;
        for (index, template) in templates.iter().enumerate() {
            out.clear();
            out.push_bytes(template);
            out.buf[0..2].copy_from_slice(&request.header.id.to_be_bytes());
            if request.header.recursion_desired {
                out.buf[2] |= 0x01;
            } else {
                out.buf[2] &= !0x01;
            }
            out.buf[3] = (out.buf[3] & !0x80) | (u8::from(recursion_available) << 7);
            if index == 0 {
                let name_end = 12 + question_wire.len();
                let target = out.buf.get_mut(12..name_end)?;
                if target.len() != question_wire.len() {
                    return None;
                }
                target.copy_from_slice(question_wire);
                // RFC 5936: the first message answers the request's OPT, and TSIG then signs it.
                if let Some(opt) = &opt {
                    opt.encode(out);
                    let additionals = u16::from_be_bytes([out.buf[10], out.buf[11]]) + 1;
                    out.buf[10..12].copy_from_slice(&additionals.to_be_bytes());
                }
                self.rec(
                    &filter.client(client),
                    Action::Resolved,
                    Some(&question.name),
                    Some(question.qtype),
                );
            }
            // Each message is signed when it goes out: a long transfer would carry a start time
            // its last messages arrive too late for.
            if let Some((key, request_tsig)) = &tsig_ctx {
                let mac = if index == 0 {
                    onetdns_dnssec::tsig::sign_response_wire(out, key, unix_now(), request_tsig)
                } else {
                    onetdns_dnssec::tsig::sign_response_wire_subsequent(
                        out,
                        key,
                        unix_now(),
                        previous_mac.as_deref().unwrap_or(&[]),
                        request_tsig,
                    )
                }
                .expect("A 60 KiB AXFR wire template leaves room for TSIG");
                previous_mac = Some(mac);
            }
            if !emit(&out.buf) {
                return Some(false);
            }
        }
        Some(true)
    }

    /// The client must be in `xfr_allow` and pass TSIG: a full transfer hands out every name in
    /// the zone at once. `edns` is the OPT the answer carries.
    pub(crate) fn handle_axfr(
        &self,
        request: &Message,
        ctx: &RequestCtx,
        qname: &ApName,
        client: &FilterClient,
        edns: Option<Edns>,
        emit: &mut dyn FnMut(Message) -> bool,
    ) -> Option<()> {
        let authority = self.authority.load();
        let recursion_available = self
            .features
            .load()
            .recursion_available(request.header.opcode);
        let qtype = request
            .questions
            .first()
            .map(|q| q.qtype)
            .unwrap_or(ApRt(252));

        let store = self.xfr_store.as_ref()?.load();
        if !authority.xfr_allow.contains(&ctx.src.ip()) {
            static NOT_ALLOWED: AtomicU64 = AtomicU64::new(0);
            if let Some(count) = sampled(&NOT_ALLOWED) {
                onetdns_core::warn!(event = "xfr.refused", peer = %ctx.src.ip(), zone = %qname.to_ascii_lower(), reason = "not_in_xfr_allow", count = count, "Refused zone transfer from an address that is not allowed");
            }
            self.rec(client, Action::Refused, Some(qname), Some(qtype));
            let mut refused = finalize(error_resp(request, ResponseCode::Refused), edns);
            refused.header.recursion_available = recursion_available;
            return emit(refused).then_some(());
        }

        let tsig_ctx = match self.check_tsig(request, ctx.raw, authority.xfr_tsig_required, false) {
            Ok(t) => t,
            Err(response) => {
                static TSIG_FAILED: AtomicU64 = AtomicU64::new(0);
                if let Some(count) = sampled(&TSIG_FAILED) {
                    onetdns_core::warn!(event = "xfr.refused", peer = %ctx.src.ip(), zone = %qname.to_ascii_lower(), reason = "tsig", count = count, "Refused zone transfer because TSIG verification failed");
                }
                self.rec(client, Action::Refused, Some(qname), Some(qtype));
                return emit(response).then_some(());
            }
        };
        let reply = XfrReply {
            request,
            recursion_available,
            edns,
            tsig: tsig_ctx,
        };
        let Some(zone) = store.zone_exact(qname) else {
            static UNKNOWN_ZONE: AtomicU64 = AtomicU64::new(0);
            if let Some(count) = sampled(&UNKNOWN_ZONE) {
                onetdns_core::warn!(event = "xfr.unknown_zone", peer = %ctx.src.ip(), zone = %qname.to_ascii_lower(), count = count, "Refused transfer of a zone this server is not authoritative for");
            }
            return emit(reply.single(ResponseCode(9), None, false)).then_some(());
        };

        // AXFR carries no serial; an IXFR without one is malformed.
        let ixfr_serial = if qtype == ApRt(251) {
            let Some(serial) = ixfr_client_serial(request, qname) else {
                return emit(reply.single(ResponseCode::FormErr, None, false)).then_some(());
            };
            Some(serial)
        } else {
            None
        };

        // RFC 1995: an IXFR client at the zone's serial or past it gets the SOA alone. Only one
        // behind it has changes to fetch, and over UDP it is told to retry over TCP.
        let behind = |serial: u32| crate::zones::serial_gt(zone.soa().serial, serial);

        if !ctx.transport.supports_xfr() {
            if let Some(serial) = ixfr_serial.filter(|_| ctx.transport == RtTransport::Do53Udp) {
                let m = reply.single(
                    ResponseCode::NoError,
                    Some(zone.soa_record()),
                    behind(serial),
                );
                self.rec(client, Action::Resolved, Some(qname), Some(qtype));
                return emit(m).then_some(());
            }
            self.rec(client, Action::Refused, Some(qname), Some(qtype));
            return emit(reply.single(ResponseCode::Refused, None, false)).then_some(());
        }

        if let Some(serial) = ixfr_serial {
            let soa = zone.soa_record();
            if !behind(serial) {
                self.rec(client, Action::Resolved, Some(qname), Some(qtype));
                return reply.stream([soa], emit).then_some(());
            }
            let changes = self
                .ledger
                .lock_recover()
                .journals
                .get(&qname.canonical_key())
                .and_then(|journal| journal.ixfr_records(serial, soa));
            if let Some(records) = changes {
                self.rec(client, Action::Resolved, Some(qname), Some(qtype));
                return reply.stream(records, emit).then_some(());
            }
        }

        self.rec(client, Action::Resolved, Some(qname), Some(qtype));
        reply.stream(zone.axfr_records_iter(), emit).then_some(())
    }
}

/// The serial an IXFR client has: the SOA it puts in the authority section (RFC 1995).
fn ixfr_client_serial(request: &Message, qname: &ApName) -> Option<u32> {
    match request.authorities.as_slice() {
        [record]
            if record.name.eq_ignore_case(qname)
                && record.rtype == ApRt::SOA
                && record.class == DnsClass::IN =>
        {
            match &record.rdata {
                ApRData::Soa(soa) => Some(soa.serial),
                _ => None,
            }
        }
        _ => None,
    }
}

const XFR_CHUNK_BUDGET: usize = onetdns_authority::XFR_CHUNK_BUDGET;

/// What every message of one transfer answer shares: the request it answers, the OPT its first
/// message carries (RFC 5936) and the TSIG that signs each message in turn.
struct XfrReply<'a> {
    request: &'a Message,
    recursion_available: bool,
    edns: Option<Edns>,
    tsig: Option<TsigContext>,
}

impl XfrReply<'_> {
    /// A message of the answer, unsigned. Only the first repeats the question and carries the OPT.
    fn message(&self, answers: Vec<ApRecord>, first: bool) -> Message {
        let mut message = base_response(self.request);
        message.header.authoritative = true;
        message.header.recursion_available = self.recursion_available;
        message.answers = answers;
        if !first {
            message.questions.clear();
            return message;
        }
        finalize(message, self.edns.clone())
    }

    /// The whole answer in one message.
    fn single(&self, rcode: ResponseCode, answer: Option<ApRecord>, truncated: bool) -> Message {
        let mut response = self.message(answer.into_iter().collect(), true);
        response.header.rcode = rcode.0;
        response.header.truncated = truncated;
        if let Some((key, request_tsig)) = &self.tsig {
            onetdns_dnssec::tsig::sign_response_message(
                &mut response,
                key,
                unix_now(),
                request_tsig,
            )
            .expect("A size-limited single XFR response can be encoded before TSIG signing");
        }
        response
    }

    /// The answer in messages of up to `XFR_CHUNK_BUDGET` bytes, each built once the one before was
    /// taken. False when `emit` stops taking them.
    fn stream<I>(&self, records: I, emit: &mut dyn FnMut(Message) -> bool) -> bool
    where
        I: IntoIterator<Item = ApRecord>,
    {
        let mut chunk = Vec::new();
        let mut size = 0usize;
        let mut index = 0usize;
        let mut prev_mac = None;

        let mut estimate_writer = onetdns_proto::Writer::new();
        for r in records {
            estimate_writer.clear();
            r.encode(&mut estimate_writer);
            let est = estimate_writer.buf.len();
            if size + est > XFR_CHUNK_BUDGET && !chunk.is_empty() {
                let message = self.envelope(std::mem::take(&mut chunk), index, &mut prev_mac);
                if !emit(message) {
                    return false;
                }
                index += 1;
                size = 0;
            }
            size += est;
            chunk.push(r);
        }
        emit(self.envelope(chunk, index, &mut prev_mac))
    }

    fn envelope(
        &self,
        answers: Vec<ApRecord>,
        index: usize,
        prev_mac: &mut Option<Vec<u8>>,
    ) -> Message {
        let mut message = self.message(answers, index == 0);
        if let Some((key, request_tsig)) = &self.tsig {
            let mac = if index == 0 {
                onetdns_dnssec::tsig::sign_response_message(
                    &mut message,
                    key,
                    unix_now(),
                    request_tsig,
                )
            } else {
                onetdns_dnssec::tsig::sign_response_subsequent(
                    &mut message,
                    key,
                    unix_now(),
                    prev_mac.as_deref().unwrap_or(&[]),
                    request_tsig,
                )
            }
            .expect("An XFR message capped at 16 KiB always encodes before TSIG signing");
            *prev_mac = Some(mac);
        }
        message
    }
}
