mod journal;
mod notify;
mod tsig;
mod update;
mod xfr;

pub use journal::ZoneJournal;
pub use notify::{NotifyKick, NotifySources};
pub(crate) use tsig::{write_signed, SeenSignatures, TsigContext};
pub use update::UpdateRule;
pub(crate) use update::WaitingUpdates;
pub(crate) use xfr::Transfer;

use onetdns_control::Action;
use onetdns_core::{AclDecision, RateDecision, RateLimiter};
use onetdns_filter::FilterClient;
use onetdns_proto::{DnsClass, Message, RecordType as ApRt, ResponseCode};
use onetdns_runtime::RequestCtx;

use crate::native::response::{edns_error_resp, edns_refusal, NOT_ALLOWED, OVER_RATE};
use crate::native::{Cx, NativeFeatures, NativeServer};

const NOTIFY: u8 = 4;

const UPDATE: u8 = 5;

impl NativeServer {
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
        let refuse = |rcode, why| Some(edns_refusal(request, rcode, f.edns_buffer, why));
        if acl == AclDecision::Deny {
            cx.log.rec(&client, Action::Denied, name, rtype);
            return refuse(ResponseCode::Refused, NOT_ALLOWED);
        }
        if f.admission.limiters.check(&client) == RateDecision::Throttle {
            cx.log.rec(&client, Action::Throttled, name, rtype);
            return refuse(ResponseCode::ServFail, OVER_RATE);
        }
        match opcode {
            UPDATE => self.handle_update(cx, request, ctx, f, &client).await,
            NOTIFY => self.handle_notify(request, ctx, name?),
            _ => fail(ResponseCode::NotImp),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/native/authority.rs"]
mod tests;
