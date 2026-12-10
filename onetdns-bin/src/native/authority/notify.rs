//! NOTIFY from a primary, which schedules a refresh of the zone.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::AtomicU64;

use onetdns_core::log::sampled;
use onetdns_core::{unix_now, MutexExt};
use onetdns_proto::{DnsClass, Message, Name, RecordType as ApRt, ResponseCode};
use onetdns_runtime::RequestCtx;

use super::tsig::signed_tsig_error_response;
use crate::native::query::base_edns;
use crate::native::response::{base_response, edns_error_resp, finalize};
use crate::native::NativeServer;

#[derive(Default)]
/// Zones a primary reported changed, waiting for a refresh.
pub struct NotifyKick {
    /// Lowercase, as the refresh schedule keys zones.
    pending: std::sync::Mutex<HashSet<Name>>,
    wake: std::sync::Condvar,
}

impl NotifyKick {
    pub fn push(&self, origin: &Name) {
        let inserted = self
            .pending
            .lock_recover()
            .insert(origin.to_ascii_lower_name().into_owned());
        if inserted {
            self.wake.notify_one();
        }
    }

    /// Waits up to `timeout` for a push, then takes every pending zone.
    pub fn wait_take(&self, timeout: std::time::Duration) -> HashSet<Name> {
        let mut pending = self.pending.lock_recover();
        if pending.is_empty() {
            pending = match self.wake.wait_timeout(pending, timeout) {
                Ok((pending, _)) => pending,
                Err(error) => error.into_inner().0,
            };
        }
        std::mem::take(&mut *pending)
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
        m.header.recursion_available = false;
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
                        return Some(signed_tsig_error_response(
                            request,
                            actual,
                            verified,
                            ResponseCode(9),
                            self.features.load().edns_buffer,
                        ));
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
mod tests {
    use super::*;
    use crate::native::tests::server;
    use std::sync::Arc;
    use std::time::Duration;

    use onetdns_proto::Name as ApName;
    use onetdns_runtime::{Handler, Transport as RtTransport};

    #[test]
    /// Member zones are learned from the catalog, so the configuration does not name them, and the
    /// name comes from the request in whatever case it has. NOTIFY from other addresses is still
    /// ignored.
    fn notify_from_catalog_primary_wakes_member_refresh() {
        let kick = Arc::new(NotifyKick::default());
        let srv = server("").with_notify_secondaries(Vec::new(), kick.clone());
        srv.edit_authority(|authority| {
            authority.notify = NotifySources::new([], [("192.0.2.53".parse().unwrap(), None)]);
        });
        let mut request = Message::default();
        request.header.opcode = 4;
        request.header.authoritative = true;
        request.questions.push(onetdns_proto::Question {
            name: ApName::from_str("Member.TEST").unwrap(),
            qtype: ApRt::SOA,
            qclass: DnsClass::IN,
        });
        let context = |src: &str| RequestCtx {
            src: src.parse().unwrap(),
            transport: RtTransport::Do53Udp,
            raw: None,
            client_id: None,
            authenticated: false,
            auth_identity: None,
        };

        assert!(srv
            .handle(&request, &context("198.51.100.9:53000"))
            .is_none());
        assert!(kick.wait_take(Duration::ZERO).is_empty());

        let response = srv
            .handle(&request, &context("192.0.2.53:53000"))
            .expect("NOTIFY ACK");
        assert_eq!(response.header.rcode, ResponseCode::NoError.0);
        assert!(kick
            .wait_take(Duration::ZERO)
            .contains(&ApName::from_str("member.test").unwrap()));
    }

    #[test]
    fn notify_finds_the_zone_without_case_and_only_from_its_primary() {
        let kick = Arc::new(NotifyKick::default());
        let srv = server("").with_notify_secondaries(
            vec![
                (
                    ApName::from_str("one.test").unwrap(),
                    "192.0.2.1".parse().unwrap(),
                    None,
                ),
                (
                    ApName::from_str("two.test").unwrap(),
                    "192.0.2.2".parse().unwrap(),
                    None,
                ),
            ],
            kick.clone(),
        );
        let notify = |zone: &str| {
            let mut request = Message::default();
            request.header.opcode = 4;
            request.header.authoritative = true;
            request.questions.push(onetdns_proto::Question {
                name: ApName::from_str(zone).unwrap(),
                qtype: ApRt::SOA,
                qclass: DnsClass::IN,
            });
            let context = RequestCtx {
                src: "192.0.2.1:53000".parse().unwrap(),
                transport: RtTransport::Do53Udp,
                raw: None,
                client_id: None,
                authenticated: false,
                auth_identity: None,
            };
            srv.handle(&request, &context)
        };

        assert!(
            notify("ONE.Test").is_some(),
            "영역 이름은 대소문자를 가리지 않고 찾아야 합니다"
        );
        assert!(kick
            .wait_take(Duration::ZERO)
            .contains(&ApName::from_str("one.test").unwrap()));
        assert!(
            notify("two.test").is_none(),
            "다른 영역의 프라이머리가 보낸 NOTIFY 는 무시해야 합니다"
        );
        assert!(kick.wait_take(Duration::ZERO).is_empty());
    }

    #[test]
    fn notify_only_acknowledges_known_master_requests_and_wakes_refresh() {
        let origin = ApName::from_str("secondary.test").unwrap();
        let kick = Arc::new(NotifyKick::default());
        let srv = server("").with_notify_secondaries(
            vec![(origin.clone(), "127.0.0.1".parse().unwrap(), None)],
            kick.clone(),
        );
        let mut request = Message::default();
        request.header.id = 0x4e4f;
        request.header.opcode = 4;
        request.header.authoritative = true;
        request.questions.push(onetdns_proto::Question {
            name: origin,
            qtype: ApRt::SOA,
            qclass: DnsClass::IN,
        });
        let context = RequestCtx {
            src: "127.0.0.1:53000".parse().unwrap(),
            transport: RtTransport::Do53Udp,
            raw: None,
            client_id: None,
            authenticated: false,
            auth_identity: None,
        };

        let response = srv.handle(&request, &context).expect("NOTIFY ACK");
        assert!(response.header.response);
        assert!(
            response.header.authoritative,
            "RFC 1996 NOTIFY ACK에는 AA가 필요"
        );
        assert!(!response.header.recursion_available);
        assert_eq!(response.header.id, request.header.id);
        assert_eq!(response.header.opcode, 4);
        assert_eq!(response.header.rcode, ResponseCode::NoError.0);
        assert!(
            kick.wait_take(Duration::ZERO)
                .contains(&ApName::from_str("secondary.test").unwrap()),
            "수신 즉시 갱신 작업을 깨워야 함"
        );

        request.header.response = true;
        assert!(
            srv.handle(&request, &context).is_none(),
            "NOTIFY 응답에 다시 응답하면 패킷 루프가 생김"
        );

        request.header.response = false;
        let unknown = RequestCtx {
            src: "127.0.0.2:53000".parse().unwrap(),
            ..context
        };
        assert!(
            srv.handle(&request, &unknown).is_none(),
            "RFC 1996은 알 수 없는 master의 NOTIFY를 무시하도록 요구"
        );
    }
}
