//! Authoritative requests: the fast path for plain queries, zone transfers, NOTIFY and UPDATE,
//! with TSIG checks and the zone change journal.

mod journal;
mod notify;
mod tsig;
mod update;
mod xfr;

pub use journal::ZoneJournal;
pub use notify::{NotifyKick, NotifySources};
pub use update::UpdateRule;

use std::sync::atomic::Ordering;
use std::sync::Arc;

use onetdns_control::Action;
use onetdns_core::{AclDecision, ClientInfo, RateDecision, SnapshotCell};
use onetdns_proto::{Message, Name as ApName, Record as ApRecord, RecordType as ApRt};
use onetdns_runtime::{RequestCtx, Transport as RtTransport};

use crate::native::query::advertised_udp_payload;
use crate::native::{
    records_resp, NativeFeatures, NativeServer, DDR_OWNER_WIRE, EMPTY_OPT_WIRE_LEN, SERVER_UDP_MAX,
};
use crate::resolver::layers::authority_message;

/// What the fast path for plain authoritative queries needs.
pub(crate) struct AuthorityWirePath {
    pub(crate) store: Arc<SnapshotCell<onetdns_authority::ZoneStore>>,
    pub(crate) recursion_available: bool,
}

impl NativeServer {
    /// Whether a loaded zone covers `qname`, so the standard lookup can tell whether it exists.
    pub(crate) fn serves_zone_for(&self, qname: &ApName) -> bool {
        self.authority_wire_path
            .as_ref()
            .is_some_and(|path| path.store.load().zone_for(qname).is_some())
    }

    /// The answer to a minimal ANY, without the chain: the covering zone's, which keeps its rcode and
    /// negative SOA, or the synthesized HINFO when no zone covers the name.
    pub(crate) fn minimal_any_answer(&self, request: &Message) -> Message {
        let qname = &request.questions[0].name;
        self.authority_wire_path
            .as_ref()
            .and_then(|path| {
                let response = path.store.load().query_minimal_any(qname)?;
                Some(authority_message(
                    request,
                    response,
                    path.recursion_available,
                ))
            })
            .unwrap_or_else(|| records_resp(request, vec![ApRecord::rfc8482_hinfo(qname.clone())]))
    }

    /// Answers plain authoritative queries without building a message. Anything that could change
    /// the response goes the normal way: delegations, signing requests, extra options, and features
    /// that must record the query.
    pub(crate) fn authority_wire_dispatch(
        &self,
        packet: &[u8],
        ctx: &RequestCtx,
        out: &mut onetdns_proto::Writer,
        now: std::time::Instant,
        loaded: &mut Option<onetdns_core::Snapshot<NativeFeatures>>,
    ) -> onetdns_runtime::WireDisposition {
        use onetdns_runtime::WireDisposition as Wire;

        let Some(path) = &self.authority_wire_path else {
            return Wire::Fallback;
        };
        if !self.features.lanes_hint().authority {
            return Wire::Fallback;
        }
        let Some(scanned) = crate::cache::wire::scan_query(packet) else {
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
                if packet.len() != bare_len {
                    return Wire::Fallback;
                }
                false
            }
            Some(edns) => {
                if edns.dnssec_ok
                    || edns.has_options
                    || edns.udp_payload < SERVER_UDP_MAX
                    || packet.len() != bare_len + EMPTY_OPT_WIRE_LEN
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
        let features = self.features_once(loaded);
        if !features.lanes.authority
            || self.safe_search.load(Ordering::Acquire)
            || (features.ddr_enabled && scanned.canonical_qname() == DDR_OWNER_WIRE)
        {
            return Wire::Fallback;
        }
        let edns = has_opt.then(|| advertised_udp_payload(features.edns_buffer));
        let acl_trivially_allows = self.acl.is_trivially_allow();
        let rate_limiters_active = self.rate_limiters.iter().any(|limiter| limiter.is_active());
        let client = (!acl_trivially_allows || rate_limiters_active).then(|| self.identify(ctx));
        if !acl_trivially_allows
            && self
                .acl
                .check(client.as_ref().expect("non-trivial ACL needs client"))
                != AclDecision::Allow
        {
            return Wire::Fallback;
        }
        let id = u16::from_be_bytes(scanned.id);
        let recursion_desired = packet[2] & 0x01 != 0;
        let request_flags = (u16::from(recursion_desired) << 8)
            | (u16::from(path.recursion_available) << 7)
            | u16::from(packet[3] & 0x10);
        out.clear();
        let simple = onetdns_authority::SimpleRequest {
            original_qname: scanned.qname,
            qtype: ApRt(scanned.qtype),
            id,
            request_flags,
            edns,
        };
        if !path
            .store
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
        for limiter in self
            .rate_limiters
            .iter()
            .filter(|limiter| limiter.is_active())
        {
            // The limiter came on after the check above, so no client was built. Go the normal way
            // rather than skip the limit; handing a fast-path query to the general path is always
            // correct.
            let Some(client) = client.as_ref() else {
                out.clear();
                return Wire::Fallback;
            };
            if limiter.check(client) == RateDecision::Throttle {
                out.clear();
                return Wire::Fallback;
            }
        }
        self.record_authority_wire(ctx, &scanned, client, out, now);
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
        let timer = onetdns_control::RequestTimer::start_at(now);
        if out.buf.len() < 4 {
            return;
        }
        let client = match client {
            Some(client) => client,
            None => self.identify(ctx),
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
        let (_, stat) = client.log_stat();
        recorder.record_latency_for(timer.elapsed_us(), stat, qname);
    }
}

#[cfg(test)]
mod tests {
    use super::tsig::unsigned_tsig_error_response;
    use super::*;
    use crate::native::tests::{ctx, q, shaped_server};

    use onetdns_proto::{Edns, Message, ResponseCode};
    use onetdns_runtime::Handler;

    #[test]
    /// RFC 6891: with an OPT in the request the response carries one too. Dropping it makes the
    /// peer assume no EDNS and fall back to 512 bytes for every later query.
    fn protocol_error_responses_echo_the_request_opt() {
        let server = shaped_server(true);

        let with_edns = |mut request: Message| {
            let mut edns = Edns::default();
            edns.udp_payload = 1232;
            request.additionals.push(edns.try_to_record().unwrap());
            request
        };

        let mut not_implemented = with_edns(q("opcode.example"));
        not_implemented.header.opcode = 2;
        let mut zero_questions = with_edns(q("qdcount.example"));
        zero_questions.questions.clear();
        let mut bad_update = with_edns(q("update.example"));
        bad_update.header.opcode = 5;
        let mut bad_notify = with_edns(q("notify.example"));
        bad_notify.header.opcode = 4;

        for (label, request, rcode) in [
            ("opcode 2", not_implemented, ResponseCode::NotImp.0),
            ("QDCOUNT 0", zero_questions, ResponseCode::FormErr.0),
            ("UPDATE zone question", bad_update, ResponseCode::FormErr.0),
            ("NOTIFY zone question", bad_notify, ResponseCode::FormErr.0),
        ] {
            let response = server.handle(&request, &ctx()).expect("오류 응답");
            assert_eq!(response.header.rcode, rcode, "{label}");
            assert!(
                response.opt().is_some(),
                "{label}: 요청 OPT를 그대로 돌려줘야 합니다"
            );
        }

        let mut plain = q("opcode.example");
        plain.header.opcode = 2;
        let response = server.handle(&plain, &ctx()).expect("EDNS 없는 오류 응답");
        assert!(
            response.opt().is_none(),
            "요청에 OPT가 없으면 응답에도 넣지 않습니다"
        );

        // TSIG errors follow the same rule, and the OPT must precede the TSIG for the signature to
        // cover it.
        let key = onetdns_dnssec::tsig::TsigKey::new(
            ApName::from_str("probe-key").unwrap(),
            vec![7u8; 32],
        )
        .expect("테스트용 TSIG 키");
        let mut signed = with_edns(q("tsig.example"));
        onetdns_dnssec::tsig::sign_message(&mut signed, &key, 1_700_000_000, None)
            .expect("요청 서명");
        let request_tsig = onetdns_dnssec::tsig::request_data(&signed).expect("요청 TSIG");
        let unsigned_error = unsigned_tsig_error_response(
            &signed,
            &request_tsig,
            onetdns_dnssec::tsig::UnsignedTsigError::BadKey,
            1232,
        );
        assert!(
            unsigned_error.opt().is_some(),
            "TSIG BADKEY 응답도 요청 OPT를 그대로 돌려줘야 합니다"
        );
        let types: Vec<u16> = unsigned_error
            .additionals
            .iter()
            .map(|record| record.rtype.0)
            .collect();
        assert_eq!(types, vec![41, 250], "OPT가 TSIG보다 앞이어야 합니다");
    }
}
