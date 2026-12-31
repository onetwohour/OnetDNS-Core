mod journal;
mod notify;
mod tsig;
mod update;
mod xfr;

pub use journal::ZoneJournal;
pub use notify::{NotifyKick, NotifySources};
pub(crate) use tsig::{write_signed, SeenSignatures, TsigContext};
pub use update::UpdateRule;
pub(crate) use xfr::Transfer;

use std::sync::atomic::Ordering;

use onetdns_authority::{WireEdns, WireRequest};
use onetdns_control::{Action, Answers, EventDiag, QueryName};
use onetdns_core::{AclDecision, ClientInfo, RateDecision, RateLimiter};
use onetdns_filter::FilterClient;
use onetdns_proto::{
    DnsClass, Message, Name as ApName, Record as ApRecord, RecordType as ApRt, ResponseCode,
};
use onetdns_runtime::{answer_limit, RequestCtx};

use crate::native::handler::WirePacket;
use crate::native::observe::{
    scanned_query_flags, wire_rcode, wire_response_flags, wire_size, QueryLog,
};
use crate::native::response::{edns_error_resp, error_resp, finalize, with_ede};
use crate::native::{records_resp, Cx, NativeFeatures, NativeServer};
use crate::resolver::layers::authority_message;

const NOTIFY: u8 = 4;

const UPDATE: u8 = 5;

impl NativeServer {
    pub(crate) fn serves_zone_for(&self, qname: &ApName) -> bool {
        self.authority_wire_path
            .as_ref()
            .is_some_and(|store| store.load().zone_for(qname).is_some())
    }

    pub(crate) fn minimal_any_answer(&self, request: &Message) -> Message {
        let qname = &request.questions[0].name;
        self.authority_wire_path
            .as_ref()
            .and_then(|store| store.load().query_minimal_any(qname))
            .map(|response| authority_message(request, response))
            .unwrap_or_else(|| records_resp(request, vec![ApRecord::rfc8482_hinfo(qname.clone())]))
    }

    /// Anything that could change the response goes the normal way.
    pub(crate) fn authority_wire_dispatch(
        &self,
        packet: &WirePacket,
        ctx: &RequestCtx,
        out: &mut onetdns_proto::Writer,
        now: std::time::Instant,
    ) -> bool {
        let Some(store) = &self.authority_wire_path else {
            return false;
        };
        if !self.features.lanes_hint().authority || self.filter.wire_blocked() {
            return false;
        }
        let Some(scanned) = packet.scanned() else {
            return false;
        };
        if scanned.edns.is_some_and(|edns| edns.has_options) {
            return false;
        }
        let features = packet.features();
        let (key, qtype) = (scanned.canonical_qname(), ApRt(scanned.qtype));
        if !features.lanes.authority
            || self.safe_search.load(Ordering::Acquire)
            || features.chain.precedes_zones(key, qtype)
        {
            return false;
        }
        let request = WireRequest {
            id: u16::from_be_bytes(scanned.id),
            flags: (u16::from(scanned.rd) << 8)
                | (u16::from(features.recursion_available(0)) << 7)
                | (u16::from(scanned.cd) << 4),
            name: scanned.qname,
            key,
            qtype,
            edns: scanned.edns.map(|edns| WireEdns {
                udp_payload: features.edns_buffer.0,
                dnssec_ok: edns.dnssec_ok,
            }),
            minimal: features.chain.minimal_responses,
        };
        let longest = out.limit();
        let udp_size = scanned.edns.map(|edns| edns.udp_payload);
        out.limit_to(answer_limit(ctx.transport, udp_size, out));
        let written = store.load().write_answer(&request, out);
        out.limit_to(longest);
        if !written {
            return false;
        }
        let guarded = !self.acl.is_trivially_allow() || self.rate_limiters.is_active();
        let client = guarded.then(|| self.identify(ctx, None));
        let refused = client.as_ref().is_some_and(|client| {
            self.acl.check(client) != AclDecision::Allow
                || self.rate_limiters.check(client) == RateDecision::Throttle
        });
        if refused {
            out.clear();
            return false;
        }
        self.record_authority_wire(ctx, scanned, client, out, now);
        true
    }

    pub(super) async fn answer_opcode(
        &self,
        cx: &Cx<'_, '_>,
        request: &Message,
        ctx: &RequestCtx<'_>,
        f: &NativeFeatures,
        client: FilterClient<'_, '_>,
        acl: AclDecision,
    ) -> Option<Message> {
        let opcode = request.header.opcode;
        let fail = |rcode| Some(edns_error_resp(request, rcode, f.edns_buffer));
        // A wrong ZCLASS on UPDATE is NOTAUTH, not a format error (RFC 2136).
        let names_zone = matches!(
            request.questions.as_slice(),
            [zone] if zone.qtype == ApRt::SOA && (opcode == UPDATE || zone.qclass == DnsClass::IN)
        );
        if matches!(opcode, NOTIFY | UPDATE) && !names_zone {
            return fail(ResponseCode::FormErr);
        }
        let zone = request.questions.first();
        let (name, rtype) = (zone.map(|zone| &zone.name), zone.map(|zone| zone.qtype));
        let prohibited = |rcode, why| {
            let code = onetdns_proto::ede_code::PROHIBITED;
            let edns = with_ede(None, request, f.edns_buffer, code, why);
            Some(finalize(error_resp(request, rcode), edns))
        };
        if acl == AclDecision::Deny {
            cx.log.rec(&client, Action::Denied, name, rtype);
            return prohibited(ResponseCode::Refused, "access denied by ACL");
        }
        if self.rate_limiters.check(&client) == RateDecision::Throttle {
            let rcode = ResponseCode::ServFail;
            cx.log
                .rec_rc(&client, Action::Throttled, name, rtype, rcode);
            return prohibited(rcode, "query rate limit exceeded");
        }
        match opcode {
            UPDATE => self.handle_update(cx, request, ctx, &client).await,
            NOTIFY => self.handle_notify(request, ctx, name?),
            _ => fail(ResponseCode::NotImp),
        }
    }

    fn record_authority_wire(
        &self,
        ctx: &RequestCtx,
        scanned: &crate::cache::wire::ScannedQuery<'_>,
        client: Option<ClientInfo>,
        out: &onetdns_proto::Writer,
        now: std::time::Instant,
    ) {
        let log = QueryLog::new(self.events(), now);
        if !log.is_on() || out.buf.len() < 4 {
            return;
        }
        let client = match client {
            Some(client) => client,
            None => self.identify(ctx, None),
        };
        let filter = self.filter.load();
        let client = filter.client(client);
        log.rec_diag(
            &client,
            Action::Resolved,
            QueryName::Wire(scanned.qname),
            Some(ApRt(scanned.qtype)),
            "",
            EventDiag {
                rcode: wire_rcode(&out.buf),
                answers: Answers::Wire(&out.buf),
                flags: scanned_query_flags(scanned) | wire_response_flags(&out.buf),
                response_size: wire_size(&out.buf),
                ..Default::default()
            },
        );
    }
}

#[cfg(test)]
#[path = "../../tests/unit/native/authority.rs"]
mod tests;
