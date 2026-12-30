//! NOTIFY from a primary, which schedules a refresh of the zone.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use onetdns_core::log::sampled;
use onetdns_core::poll::Waker;
use onetdns_core::{unix_now, MutexExt};
use onetdns_proto::{DnsClass, Message, Name, RecordType as ApRt, ResponseCode};
use onetdns_runtime::RequestCtx;

use super::tsig::signed_tsig_error_response;
use crate::native::query::base_edns;
use crate::native::response::{base_response, edns_error_resp, finalize};
use crate::native::NativeServer;

/// Zones a primary reported changed, waiting for a refresh.
#[derive(Default)]
pub struct NotifyKick(std::sync::Mutex<Kicks>);

#[derive(Default)]
struct Kicks {
    /// Lowercase, as the refresh schedule keys zones.
    pending: HashSet<Name>,
    /// The refresh task's, set each time it takes the zones; whoever pushes one next takes and
    /// wakes it.
    waker: Option<Arc<Waker>>,
}

impl NotifyKick {
    pub fn push(&self, origin: &Name) {
        let waker = {
            let mut kicks = self.0.lock_recover();
            if !kicks
                .pending
                .insert(origin.to_ascii_lower_name().into_owned())
            {
                return;
            }
            kicks.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Takes every pending zone; the next push wakes `waker`.
    pub fn take(&self, waker: &Arc<Waker>) -> HashSet<Name> {
        let mut kicks = self.0.lock_recover();
        kicks.waker = Some(waker.clone());
        std::mem::take(&mut kicks.pending)
    }
}

/// Who may send NOTIFY, and the TSIG keys each may sign with. Anyone can send NOTIFY from a forged
/// address, so checking one costs a lookup, not a pass over the configured zones.
#[derive(Clone, Default)]
pub struct NotifySources {
    /// Secondary and catalog zones by canonical name, with their primary and key.
    zones: HashMap<Vec<u8>, (IpAddr, Option<Name>)>,
    /// Catalog members come and go at run time, so a catalog primary may report any zone, and the
    /// refresh task drops zones it does not know. Only that task knows a member's catalog, so a
    /// primary of several catalogs may sign with the key of any of them, and with none if one of
    /// them has no key.
    catalog_primaries: HashMap<IpAddr, Box<[Name]>>,
}

impl NotifySources {
    pub fn new(
        zones: impl IntoIterator<Item = (Name, IpAddr, Option<Name>)>,
        catalog_primaries: impl IntoIterator<Item = (IpAddr, Option<Name>)>,
    ) -> Self {
        // None once a catalog of that primary takes NOTIFY unsigned.
        let mut primaries: HashMap<IpAddr, Option<Vec<Name>>> = HashMap::new();
        for (primary, key) in catalog_primaries {
            let keys = primaries.entry(primary).or_insert_with(|| Some(Vec::new()));
            match key {
                Some(key) => {
                    if let Some(keys) = keys {
                        keys.push(key);
                    }
                }
                None => *keys = None,
            }
        }
        Self {
            zones: zones
                .into_iter()
                .map(|(zone, primary, key)| (zone.canonical_key(), (primary, key)))
                .collect(),
            catalog_primaries: primaries
                .into_iter()
                .map(|(primary, keys)| (primary, keys.unwrap_or_default().into()))
                .collect(),
        }
    }

    /// The TSIG keys a NOTIFY for `zone` from `source` must be signed with one of, empty when it
    /// needs no key, or None when `source` may not send it.
    pub fn keys(&self, zone: &Name, source: IpAddr) -> Option<&[Name]> {
        let mut key = [0u8; 255];
        zone.canonical_key_into(&mut key)
            .and_then(|key| self.zones.get(key))
            .filter(|(primary, _)| *primary == source)
            .map(|(_, key)| key.as_slice())
            .or_else(|| self.catalog_primaries.get(&source).map(|keys| &keys[..]))
    }
}

impl NativeServer {
    /// Accepts NOTIFY only from a configured primary.
    pub(crate) fn handle_notify(&self, request: &Message, ctx: &RequestCtx) -> Option<Message> {
        let authority = self.authority.load();
        if request.header.response {
            return None;
        }
        let mut m = base_response(request);
        m.header.opcode = 4;
        m.header.authoritative = true;
        m.additionals.clear();
        // RFC 6891 applies here too; the OPT goes before the TSIG so the signature covers it.
        if request.opt().is_some() {
            m = finalize(
                m,
                Some(base_edns(request, self.features.load().edns_buffer)),
            );
        }
        let Some(q) = request.questions.first().filter(|q| {
            request.questions.len() == 1 && q.qtype == ApRt::SOA && q.qclass == DnsClass::IN
        }) else {
            m.header.rcode = ResponseCode::FormErr.0;
            return Some(m);
        };
        let origin = &q.name;
        match authority.notify.keys(origin, ctx.src.ip()) {
            Some(keys) => {
                let tsig_ctx = match self.check_tsig(request, ctx.raw, !keys.is_empty(), false) {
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
                self.notify_kick.push(origin);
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
#[path = "../../../tests/unit/native/authority/notify.rs"]
mod tests;
