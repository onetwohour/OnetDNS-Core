mod journal;
mod notify;
mod tsig;
mod update;
mod xfr;

pub use journal::ZoneJournal;
pub use notify::{NotifyKick, NotifySources};
pub(crate) use tsig::{write_signed, SeenSignatures, TsigContext};
pub use update::UpdateRule;

use std::sync::atomic::Ordering;

use onetdns_control::{Action, EventDiag, QueryName};
use onetdns_core::{AclDecision, ClientInfo, RateDecision, RateLimiter};
use onetdns_filter::FilterClient;
use onetdns_proto::{
    DnsClass, Message, Name as ApName, Record as ApRecord, RecordType as ApRt, ResponseCode,
};
use onetdns_runtime::{RequestCtx, Transport as RtTransport};

use crate::cache::wire::EMPTY_OPT_LEN;
use crate::native::handler::WirePacket;
use crate::native::observe::{
    scanned_query_flags, wire_rcode, wire_response_flags, wire_size, QueryLog,
};
use crate::native::response::{edns_error_resp, error_resp, finalize, with_ede};
use crate::native::{records_resp, Cx, NativeFeatures, NativeServer, DDR_OWNER_WIRE};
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
        if !self.features.lanes_hint().authority {
            return false;
        }
        let Some(scanned) = packet.scanned() else {
            return false;
        };
        if !matches!(scanned.qtype, 1 | 28) {
            return false;
        }
        // An advertised size below this server's limit needs the truncation ladder.
        let bare_len = 12 + scanned.qname.len() + 4;
        let has_opt = match &scanned.edns {
            None => {
                if packet.bytes.len() != bare_len {
                    return false;
                }
                false
            }
            Some(edns) => {
                if edns.dnssec_ok
                    || edns.has_options
                    || usize::from(edns.udp_payload) < onetdns_runtime::SERVER_UDP_MAX
                    || packet.bytes.len() != bare_len + EMPTY_OPT_LEN
                {
                    return false;
                }
                true
            }
        };
        if self.filter.wire_blocked() {
            return false;
        }
        // After every filter on content, so declined queries pay no load.
        let features = packet.features();
        if !features.lanes.authority
            || self.safe_search.load(Ordering::Acquire)
            || (features.ddr_enabled && scanned.canonical_qname() == DDR_OWNER_WIRE)
        {
            return false;
        }
        let edns = has_opt.then_some(features.edns_buffer.0);
        let acl_trivially_allows = self.acl.is_trivially_allow();
        let rate_limiters_active = self.rate_limiters.is_active();
        let client =
            (!acl_trivially_allows || rate_limiters_active).then(|| self.identify(ctx, None));
        if !acl_trivially_allows
            && self
                .acl
                .check(client.as_ref().expect("non-trivial ACL needs client"))
                != AclDecision::Allow
        {
            return false;
        }
        let id = u16::from_be_bytes(scanned.id);
        let request_flags = (u16::from(scanned.rd) << 8)
            | (u16::from(features.recursion_available(0)) << 7)
            | (u16::from(scanned.cd) << 4);
        out.clear();
        let simple = onetdns_authority::SimpleRequest {
            original_qname: scanned.qname,
            qtype: ApRt(scanned.qtype),
            id,
            request_flags,
            edns,
        };
        if !store
            .load()
            .write_simple_response(scanned.canonical_qname(), &simple, out)
        {
            return false;
        }
        // RFC 1035 caps UDP at 512 bytes without EDNS, and this path cannot truncate.
        if edns.is_none()
            && ctx.transport == RtTransport::Do53Udp
            && out.buf.len() > onetdns_runtime::NON_EDNS_UDP_MAX
        {
            out.clear();
            return false;
        }
        if self.rate_limiters.is_active() {
            // The limiter came on after the check above.
            let Some(client) = client.as_ref() else {
                out.clear();
                return false;
            };
            if self.rate_limiters.check(client) == RateDecision::Throttle {
                out.clear();
                return false;
            }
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
