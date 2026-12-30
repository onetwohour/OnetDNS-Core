//! Authoritative requests: the fast path for plain queries, zone transfers, NOTIFY and UPDATE,
//! with TSIG checks and the zone change journal.

mod journal;
mod notify;
mod tsig;
mod update;
mod xfr;

pub use journal::ZoneJournal;
pub use notify::{NotifyKick, NotifySources};
pub(crate) use tsig::SeenSignatures;
pub use update::UpdateRule;

use std::sync::atomic::Ordering;

use onetdns_control::Action;
use onetdns_core::{AclDecision, ClientInfo, RateDecision, RateLimiter};
use onetdns_proto::{Message, Name as ApName, Record as ApRecord, RecordType as ApRt};
use onetdns_runtime::{RequestCtx, Transport as RtTransport};

use crate::native::handler::WirePacket;
use crate::native::{records_resp, NativeServer, DDR_OWNER_WIRE, EMPTY_OPT_WIRE_LEN};
use crate::resolver::layers::authority_message;

impl NativeServer {
    /// Whether a loaded zone covers `qname`, so the standard lookup can tell whether it exists.
    pub(crate) fn serves_zone_for(&self, qname: &ApName) -> bool {
        self.authority_wire_path
            .as_ref()
            .is_some_and(|store| store.load().zone_for(qname).is_some())
    }

    /// The answer to a minimal ANY, without the chain: the covering zone's, which keeps its rcode and
    /// negative SOA, or the synthesized HINFO when no zone covers the name.
    pub(crate) fn minimal_any_answer(&self, request: &Message) -> Message {
        let qname = &request.questions[0].name;
        self.authority_wire_path
            .as_ref()
            .and_then(|store| store.load().query_minimal_any(qname))
            .map(|response| authority_message(request, response))
            .unwrap_or_else(|| records_resp(request, vec![ApRecord::rfc8482_hinfo(qname.clone())]))
    }

    /// Answers plain authoritative queries without building a message. Anything that could change
    /// the response goes the normal way: delegations, signing requests, extra options, and features
    /// that must record the query.
    pub(crate) fn authority_wire_dispatch(
        &self,
        packet: &WirePacket,
        ctx: &RequestCtx,
        out: &mut onetdns_proto::Writer,
        now: std::time::Instant,
    ) -> onetdns_runtime::WireDisposition {
        use onetdns_runtime::WireDisposition as Wire;

        let Some(store) = &self.authority_wire_path else {
            return Wire::Fallback;
        };
        if !self.features.lanes_hint().authority {
            return Wire::Fallback;
        }
        let Some(scanned) = packet.scanned() else {
            return Wire::Fallback;
        };
        if !matches!(scanned.qtype, 1 | 28) {
            return Wire::Fallback;
        }
        // Takes only a bare query or one with an empty OPT. Options or DO need content in the
        // response, and an advertised size below this server's limit needs the truncation ladder,
        // so those go the structured way. Queries taken here are always below the large-query
        // limit, so that check is skipped.
        let bare_len = 12 + scanned.qname.len() + 4;
        let has_opt = match &scanned.edns {
            None => {
                if packet.bytes.len() != bare_len {
                    return Wire::Fallback;
                }
                false
            }
            Some(edns) => {
                if edns.dnssec_ok
                    || edns.has_options
                    || usize::from(edns.udp_payload) < onetdns_runtime::SERVER_UDP_MAX
                    || packet.bytes.len() != bare_len + EMPTY_OPT_WIRE_LEN
                {
                    return Wire::Fallback;
                }
                true
            }
        };
        if self.filter.wire_blocked() {
            return Wire::Fallback;
        }
        // After every content-based filter, so declined queries pay no load. The path conditions,
        // DDR check and EDNS size all see this set, and the cache path reuses it.
        let features = packet.features();
        if !features.lanes.authority
            || self.safe_search.load(Ordering::Acquire)
            || (features.ddr_enabled && scanned.canonical_qname() == DDR_OWNER_WIRE)
        {
            return Wire::Fallback;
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
            return Wire::Fallback;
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
            return Wire::Fallback;
        }
        // Without EDNS, UDP is capped at 512 bytes (RFC 1035). This path has no truncation ladder,
        // so a larger answer goes the structured way. TCP has no such cap.
        if edns.is_none()
            && ctx.transport == RtTransport::Do53Udp
            && out.buf.len() > onetdns_runtime::NON_EDNS_UDP_MAX
        {
            out.clear();
            return Wire::Fallback;
        }
        if self.rate_limiters.is_active() {
            // The limiter came on after the check above, so no client was built. Go the normal way
            // rather than skip the limit; handing a fast-path query to the general path is always
            // correct.
            let Some(client) = client.as_ref() else {
                out.clear();
                return Wire::Fallback;
            };
            if self.rate_limiters.check(client) == RateDecision::Throttle {
                out.clear();
                return Wire::Fallback;
            }
        }
        self.record_authority_wire(ctx, scanned, client, out, now);
        Wire::Respond
    }

    /// Records a fast-path answer in the metrics, reading the rcode from the wire just written so
    /// it matches the structured path. `client` is reused when access control or a limiter already
    /// built it.
    fn record_authority_wire(
        &self,
        ctx: &RequestCtx,
        scanned: &crate::cache::wire::ScannedQuery<'_>,
        client: Option<ClientInfo>,
        out: &onetdns_proto::Writer,
        now: std::time::Instant,
    ) {
        let Some(recorder) = self.events() else {
            return;
        };
        let _timer = onetdns_control::RequestTimer::start_at(now);
        if out.buf.len() < 4 {
            return;
        }
        let client = match client {
            Some(client) => client,
            None => self.identify(ctx, None),
        };
        let filter = self.filter.load();
        let client = filter.client(client);
        let qname = onetdns_control::QueryName::Wire(scanned.qname);
        self.rec_rc_diag_with(
            recorder,
            &client,
            Action::Resolved,
            qname,
            Some(ApRt(scanned.qtype)),
            crate::native::observe::wire_rcode(&out.buf),
            "",
            None,
            onetdns_control::EventDiag {
                flags: crate::native::observe::scanned_query_flags(scanned)
                    | crate::native::observe::wire_response_flags(&out.buf),
                response_size: crate::native::observe::wire_size(&out.buf),
                ..Default::default()
            },
        );
    }
}

#[cfg(test)]
#[path = "../../tests/unit/native/authority.rs"]
mod tests;
