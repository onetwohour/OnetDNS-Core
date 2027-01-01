use std::sync::atomic::AtomicU64;

use onetdns_core::log::sampled;
use onetdns_core::unix_now;
use onetdns_proto::{Message, Name, ResponseCode};
use onetdns_resolver::answer::base_response;
use onetdns_runtime::RequestCtx;

use super::tsig::signed_tsig_error_response;
use crate::edns::{base_edns, edns_error_resp, finalize};
use crate::NativeServer;

impl NativeServer {
    pub(super) fn handle_notify(
        &self,
        request: &Message,
        ctx: &RequestCtx,
        origin: &Name,
    ) -> Option<Message> {
        let authority = self.zones.settings.load();
        let mut m = base_response(request);
        m.header.opcode = 4;
        m.header.authoritative = true;
        m.additionals.clear();
        // RFC 6891 applies here too; before the TSIG, so the signature covers it.
        if request.opt().is_some() {
            m = finalize(
                m,
                Some(base_edns(request, self.features.load().edns_buffer)),
            );
        }
        match authority.notify.keys(origin, ctx.src.ip()) {
            Some(keys) => {
                let tsig_ctx = match self.check_tsig(request, ctx.raw, !keys.is_empty()) {
                    Ok(context) => context,
                    Err(response) => return Some(response),
                };
                if let Some((actual, verified)) = tsig_ctx.as_ref() {
                    if !keys.is_empty() && !keys.iter().any(|key| actual.name.eq_ignore_case(key)) {
                        let error = edns_error_resp(
                            request,
                            ResponseCode(9),
                            self.features.load().edns_buffer,
                        );
                        return Some(signed_tsig_error_response(error, actual, verified));
                    }
                }
                self.zones.kick.push(origin);
                static RECEIVED: AtomicU64 = AtomicU64::new(0);
                if let Some(count) = sampled(&RECEIVED) {
                    onetdns_core::info!(event = "authority.notify_received", zone = %origin.to_ascii_lower(), src = %ctx.src, count = count, "Received DNS NOTIFY; scheduled a secondary zone refresh");
                }
                if let Some((key, verified)) = tsig_ctx.as_ref() {
                    if onetdns_dnssec::tsig::sign_response_message(
                        &mut m,
                        key,
                        unix_now(),
                        verified,
                    )
                    .is_err()
                    {
                        return Some(edns_error_resp(
                            request,
                            ResponseCode::ServFail,
                            self.features.load().edns_buffer,
                        ));
                    }
                }
            }
            None => {
                static UNKNOWN_PRIMARY: AtomicU64 = AtomicU64::new(0);
                if let Some(count) = sampled(&UNKNOWN_PRIMARY) {
                    onetdns_core::warn!(event = "authority.notify_unknown_master", zone = %origin.to_ascii_lower(), src = %ctx.src, count = count, "Ignored DNS NOTIFY from an unknown primary");
                }
                return None;
            }
        }
        Some(m)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/authority/notify.rs"]
mod tests;
