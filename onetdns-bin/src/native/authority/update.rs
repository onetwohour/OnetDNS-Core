//! Dynamic updates (RFC 2136): access rules, prerequisite checks and applying the change.

use onetdns_control::Action;
use onetdns_core::{unix_now, ClientInfo, MutexExt};
use onetdns_proto::{
    DnsClass, Message, Name as ApName, RData as ApRData, Record as ApRecord, RecordType as ApRt,
    ResponseCode,
};
use onetdns_runtime::RequestCtx;

use super::name_ends_with;
use crate::native::response::base_response;
use crate::native::NativeServer;

#[derive(Clone)]
/// One rule on who may change what.
pub struct UpdateRule {
    grant: bool,
    /// Only requests signed with this key; `None` matches all.
    identity: Option<ApName>,
    name: UpdateRuleName,
    /// Empty matches every type.
    types: Vec<u16>,
}

#[derive(Clone)]
enum UpdateRuleName {
    Any,
    Exact(ApName),
    /// The name and everything below it.
    Subtree(ApName),
}

impl UpdateRule {
    /// `None` when the name is malformed.
    pub fn new(grant: bool, identity: &str, name: &str, types: Vec<u16>) -> Option<Self> {
        let raw_identity = identity.trim();
        if raw_identity != "*" && raw_identity.contains('*') {
            return None;
        }
        let identity = raw_identity.trim_end_matches('.');
        let identity = if identity == "*" {
            None
        } else {
            Some(ApName::from_str(identity).ok()?)
        };
        let raw_name = name.trim();
        let rule_name = raw_name.trim_end_matches('.');
        let name = if rule_name == "*" {
            if raw_name != "*" {
                return None;
            }
            UpdateRuleName::Any
        } else if let Some(suffix) = rule_name.strip_prefix("*.") {
            if suffix.is_empty() || suffix.starts_with('.') || suffix.contains('*') {
                return None;
            }
            UpdateRuleName::Subtree(ApName::from_str(suffix).ok()?)
        } else {
            if rule_name.starts_with('.') || rule_name.contains('*') {
                return None;
            }
            UpdateRuleName::Exact(ApName::from_str(rule_name).ok()?)
        };
        Some(Self {
            grant,
            identity,
            name,
            types,
        })
    }
}

fn update_name_matches(rule_name: &UpdateRuleName, qname: &ApName) -> bool {
    match rule_name {
        UpdateRuleName::Any => true,
        UpdateRuleName::Exact(name) => name.eq_ignore_case(qname),
        UpdateRuleName::Subtree(suffix) => {
            qname.num_labels() > suffix.num_labels() && name_ends_with(qname, suffix)
        }
    }
}

/// The first matching rule decides. With none the update is denied: a default grant would open
/// every zone that has no rules.
fn update_granted(
    rules: &[UpdateRule],
    identity: Option<&ApName>,
    qname: &ApName,
    rtype: u16,
) -> bool {
    for r in rules {
        let id_ok = match (&r.identity, identity) {
            (None, _) => true,
            (Some(rule), Some(actual)) => rule.eq_ignore_case(actual),
            (Some(_), None) => false,
        };
        let ty_ok = r.types.is_empty() || r.types.contains(&rtype);
        if id_ok && ty_ok && update_name_matches(&r.name, qname) {
            return r.grant;
        }
    }
    false
}

/// An empty RDATA means delete.
fn update_rdata_is_empty(record: &ApRecord) -> bool {
    matches!(&record.rdata, ApRData::Unknown(rtype, bytes) if *rtype == record.rtype.0 && bytes.is_empty())
}

fn update_rdata_key(record: &ApRecord) -> Vec<u8> {
    onetdns_dnssec::canonical_rdata(&record.rdata)
}

/// Signatures and denial proofs: letting an update insert them would break validation.
fn prohibited_update_type(rtype: ApRt) -> bool {
    matches!(rtype.0, 0 | 41 | 249..=254)
}

/// The 4-byte address and 1-byte protocol at the start of WKS RDATA, or what there is of them.
fn wks_endpoint(record: &ApRecord) -> &[u8] {
    match &record.rdata {
        ApRData::Unknown(11, bytes) => &bytes[..bytes.len().min(5)],
        _ => &[],
    }
}

/// RFC 2136 allows one CNAME and one SOA per name, and treats WKS with the same address and
/// protocol as the same record. Other types replace only an identical record; a different one
/// joins the RRset.
fn update_replaces(incoming: &ApRecord, existing: &ApRecord) -> bool {
    if incoming.rtype == ApRt::CNAME || incoming.rtype == ApRt::SOA {
        return true;
    }
    if incoming.rtype == ApRt(11) {
        return wks_endpoint(incoming) == wks_endpoint(existing);
    }
    incoming.rdata == existing.rdata
}

/// RFC 2136 ignores an SOA replacement that moves the serial back, compared with RFC 1982
/// arithmetic. An equal serial passes; nothing changed, so the server bumps it later. False
/// without a current SOA or when `incoming` is not an SOA.
fn soa_update_moves_forward(current: &[ApRecord], incoming: &ApRecord) -> bool {
    let Some(now) = current.iter().find_map(|r| match &r.rdata {
        ApRData::Soa(soa) if r.rtype == ApRt::SOA => Some(soa.serial),
        _ => None,
    }) else {
        return false;
    };
    match &incoming.rdata {
        ApRData::Soa(soa) => !crate::zones::serial_gt(now, soa.serial),
        _ => false,
    }
}

fn soa_serial_of(records: &[ApRecord]) -> Option<u32> {
    records.iter().find_map(|r| match &r.rdata {
        ApRData::Soa(soa) if r.rtype == ApRt::SOA => Some(soa.serial),
        _ => None,
    })
}

impl NativeServer {
    /// The client must pass the address range, the key and the rules. Prerequisites are checked
    /// first, and if any fails nothing changes.
    pub(crate) fn handle_update(
        &self,
        request: &Message,
        ctx: &RequestCtx,
        client: &ClientInfo,
    ) -> Option<Message> {
        let authority = self.authority.load();
        let reply = |rcode: u16| {
            let mut m = base_response(request);
            m.header.opcode = 5;
            m.header.rcode = rcode;
            m.additionals.clear();
            Some(m)
        };

        // RFC 2136 treats only the zone count and ZTYPE as format errors. A wrong ZCLASS names a
        // zone this server does not hold, which gets NOTAUTH below.
        if request.questions.len() != 1 || request.questions[0].qtype != ApRt::SOA {
            return reply(ResponseCode::FormErr.0);
        }

        if !authority
            .update_allow
            .iter()
            .any(|net| net.contains(&ctx.src.ip()))
        {
            self.rec(client, Action::Refused, None, None);
            return reply(ResponseCode::Refused.0);
        }

        let tsig_ctx = match self.check_tsig(request, ctx.raw, authority.update_tsig_required, true)
        {
            Ok(t) => t,
            Err(response) => {
                self.rec(client, Action::Refused, None, None);
                return Some(response);
            }
        };
        let reply = |rcode: u16| {
            let mut m = base_response(request);
            m.header.opcode = 5;
            m.header.rcode = rcode;
            m.additionals.clear();
            if let Some((key, request_tsig)) = &tsig_ctx {
                onetdns_dnssec::tsig::sign_response_message(&mut m, key, unix_now(), request_tsig)
                    .expect("A minimal UPDATE response can always be encoded before TSIG signing");
            }
            Some(m)
        };

        let zq = request.questions.first();
        let Some(zq) = zq.filter(|q| q.qtype == ApRt::SOA) else {
            return reply(ResponseCode::FormErr.0);
        };
        let Some(store_swap) = self.xfr_store.as_ref() else {
            return reply(9);
        };
        if zq.qclass != DnsClass::IN {
            return reply(9);
        }
        let Some(target) = authority
            .update_targets
            .iter()
            .find(|target| target.origin.eq_ignore_case(&zq.name))
        else {
            return reply(9);
        };

        let mut journals = self.journal.lock_recover();
        let store = store_swap.load();
        let Some(zone) = store
            .zones()
            .iter()
            .find(|z| z.origin().eq_ignore_case(&zq.name))
        else {
            return reply(9);
        };

        let mut recs = zone.axfr_records();
        recs.pop();
        let old_recs = recs.clone();
        let old_serial = zone.soa().serial;

        let mut present_names = std::collections::HashSet::new();
        let mut present_sets: std::collections::HashMap<(Vec<u8>, u16), Vec<Vec<u8>>> =
            std::collections::HashMap::new();
        for record in &recs {
            let name = record.name.canonical_key();
            present_names.insert(name.clone());
            present_sets
                .entry((name, record.rtype.0))
                .or_default()
                .push(update_rdata_key(record));
        }
        for values in present_sets.values_mut() {
            values.sort_unstable();
            values.dedup();
        }
        let mut prerequisite_classes = std::collections::HashMap::new();
        let mut required_sets: std::collections::HashMap<(Vec<u8>, u16), Vec<Vec<u8>>> =
            std::collections::HashMap::new();

        for p in &request.answers {
            // RFC 2136's pseudocode checks TTL before the zone range, which decides the error for a
            // request wrong on both.
            if p.ttl != 0 {
                return reply(ResponseCode::FormErr.0);
            }
            if !zone.contains(&p.name) {
                return reply(10);
            }
            if prohibited_update_type(p.rtype) {
                return reply(ResponseCode::FormErr.0);
            }
            if matches!(p.class.0, 254 | 255) && !update_rdata_is_empty(p) {
                return reply(ResponseCode::FormErr.0);
            }
            if p.class == DnsClass::IN && (p.rtype == ApRt(255) || p.rdata.record_type() != p.rtype)
            {
                return reply(ResponseCode::FormErr.0);
            }
            let name = p.name.canonical_key();
            let key = (name.clone(), p.rtype.0);
            if prerequisite_classes
                .insert(key.clone(), p.class.0)
                .is_some_and(|class| class != p.class.0)
            {
                return reply(ResponseCode::FormErr.0);
            }
            let exists_name = present_names.contains(&name);
            let exists_type = present_sets.contains_key(&key);
            match p.class.0 {
                255 if p.rtype == ApRt(255) => {
                    if !exists_name {
                        return reply(ResponseCode::NXDomain.0);
                    }
                }
                255 => {
                    if !exists_type {
                        return reply(8);
                    }
                }
                254 if p.rtype == ApRt(255) => {
                    if exists_name {
                        return reply(6);
                    }
                }
                254 => {
                    if exists_type {
                        return reply(7);
                    }
                }
                1 => {
                    required_sets
                        .entry(key)
                        .or_default()
                        .push(update_rdata_key(p));
                }
                _ => return reply(ResponseCode::FormErr.0),
            }
        }
        for (key, required) in &mut required_sets {
            required.sort_unstable();
            required.dedup();
            if present_sets.get(key) != Some(required) {
                return reply(8);
            }
        }

        let apex = zone.origin().clone();

        for u in &request.authorities {
            if !zone.contains(&u.name) {
                return reply(10);
            }
            if prohibited_update_type(u.rtype) {
                return reply(ResponseCode::FormErr.0);
            }
            match u.class.0 {
                1 if u.rtype != ApRt(255)
                    && !update_rdata_is_empty(u)
                    && u.rdata.record_type() == u.rtype => {}
                255 if u.ttl == 0 && update_rdata_is_empty(u) => {}
                254 if u.ttl == 0
                    && u.rtype != ApRt(255)
                    && !update_rdata_is_empty(u)
                    && u.rdata.record_type() == u.rtype => {}
                _ => return reply(ResponseCode::FormErr.0),
            }
        }

        if !authority.update_policy.is_empty() {
            let identity = tsig_ctx.as_ref().map(|(k, _)| &k.name);
            for u in &request.authorities {
                if u.rtype == ApRt::SOA {
                    continue;
                }
                if !update_granted(&authority.update_policy, identity, &u.name, u.rtype.0) {
                    self.rec(client, Action::Refused, Some(&u.name), Some(u.rtype));
                    return reply(ResponseCode::Refused.0);
                }
            }
        }

        for u in &request.authorities {
            match u.class.0 {
                1 => {
                    // CNAME cannot coexist with other data, either way round: skip only this RR.
                    // Failing the whole message would lose the valid updates with it; RFC 2136
                    // processes the rest and answers NOERROR.
                    let conflicting_cname = if u.rtype == ApRt::CNAME {
                        recs.iter()
                            .any(|r| r.name.eq_ignore_case(&u.name) && r.rtype != ApRt::CNAME)
                    } else {
                        recs.iter()
                            .any(|r| r.name.eq_ignore_case(&u.name) && r.rtype == ApRt::CNAME)
                    };
                    if conflicting_cname {
                        continue;
                    }
                    if u.rtype == ApRt::SOA && !soa_update_moves_forward(&recs, u) {
                        continue;
                    }
                    if let Some(ex) = recs.iter_mut().find(|r| {
                        r.name.eq_ignore_case(&u.name)
                            && r.rtype == u.rtype
                            && update_replaces(u, r)
                    }) {
                        *ex = u.clone();
                    } else {
                        recs.push(u.clone());
                    }
                }
                255 if u.rtype == ApRt(255) => {
                    recs.retain(|r| {
                        !r.name.eq_ignore_case(&u.name)
                            || (r.name.eq_ignore_case(&apex)
                                && (r.rtype == ApRt::SOA || r.rtype == ApRt::NS))
                    });
                }
                255 => {
                    if u.name.eq_ignore_case(&apex) && (u.rtype == ApRt::SOA || u.rtype == ApRt::NS)
                    {
                        continue;
                    }
                    recs.retain(|r| !(r.name.eq_ignore_case(&u.name) && r.rtype == u.rtype));
                }
                254 => {
                    if u.rtype == ApRt::SOA {
                        continue;
                    }
                    // Deleting the apex's last NS would leave the zone without an authoritative
                    // server, so RFC 2136 skips this RR. Below the apex an NS is a delegation, and
                    // removing the last one is normal.
                    if u.rtype == ApRt::NS
                        && u.name.eq_ignore_case(&apex)
                        && !recs.iter().any(|r| {
                            r.name.eq_ignore_case(&apex)
                                && r.rtype == ApRt::NS
                                && r.rdata != u.rdata
                        })
                    {
                        continue;
                    }
                    recs.retain(|r| {
                        !(r.name.eq_ignore_case(&u.name)
                            && r.rtype == u.rtype
                            && r.rdata == u.rdata)
                    });
                }
                _ => return reply(ResponseCode::FormErr.0),
            }
        }

        if recs == old_recs {
            self.rec(client, Action::Resolved, Some(&zq.name), Some(ApRt::SOA));
            return reply(ResponseCode::NoError.0);
        }

        // RFC 2136 has the server bump the serial only when the update did not set it; bumping on
        // top would lose the value the requester wrote.
        if soa_serial_of(&recs) == Some(old_serial) {
            if let Some(soa_rec) = recs.iter_mut().find(|r| r.rtype == ApRt::SOA) {
                if let ApRData::Soa(s) = &mut soa_rec.rdata {
                    s.serial = s.serial.wrapping_add(1);
                }
            }
        }

        if let Some((_, ctx)) = authority
            .zone_signers
            .iter()
            .find(|(o, _)| o.eq_ignore_case(&apex))
        {
            recs = ctx.sign(&recs);
        }
        let new_zone = match onetdns_authority::Zone::from_records(recs) {
            Ok(z) => z,
            Err(error) => {
                onetdns_core::error!(event = "authority.ddns_zone_invalid", zone = %apex.to_ascii_lower(), %error, "Discarded a dynamic DNS update that would leave the zone inconsistent");
                return reply(ResponseCode::ServFail.0);
            }
        };

        let path = &target.file;
        let new_zone = match crate::zones::persist_zone(path, Some(zone), new_zone) {
            Ok(saved) => saved,
            Err(error) => {
                onetdns_core::error!(event = "authority.ddns_save_failed", zone = %apex.to_ascii_lower(), path = %path.display(), %error,
                    "Could not save a dynamic DNS update; reverted the change");
                return reply(ResponseCode::ServFail.0);
            }
        };

        let mut new_recs = new_zone.axfr_records();
        new_recs.pop();
        let new_serial = new_zone.soa().serial;
        crate::zones::swap_zone(store_swap, &mut journals, new_zone);
        journals
            .entry(apex.canonical_key())
            .or_default()
            .record(old_serial, new_serial, &old_recs, &new_recs);
        drop(journals);
        if let Some(notify) = &self.update_notify {
            notify(&apex, new_serial);
        }
        onetdns_core::info!(event = "authority.ddns_applied", zone = %apex.to_ascii_lower(), src = %ctx.src, "Applied a dynamic DNS update and bumped the serial");

        self.rec(client, Action::Resolved, Some(&zq.name), Some(ApRt::SOA));
        reply(ResponseCode::NoError.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_policy_grant_deny_matching() {
        let rules = vec![
            UpdateRule::new(false, "*", "locked.example", vec![]).unwrap(),
            UpdateRule::new(true, "dhcp-key", "*.dyn.example", vec![1, 28]).unwrap(),
        ];

        let identity = ApName::from_str("dhcp-key").unwrap();
        let upper_identity = ApName::from_str("DHCP-KEY").unwrap();
        let other_identity = ApName::from_str("other").unwrap();
        let locked = ApName::from_str("locked.example").unwrap();
        let dynamic = ApName::from_str("host.dyn.example").unwrap();
        let dynamic_apex = ApName::from_str("dyn.example").unwrap();
        let elsewhere = ApName::from_str("elsewhere.example").unwrap();

        assert!(!update_granted(&rules, Some(&identity), &locked, 1));

        assert!(update_granted(&rules, Some(&identity), &dynamic, 1));
        assert!(update_granted(&rules, Some(&upper_identity), &dynamic, 28));
        assert!(
            !update_granted(&rules, Some(&identity), &dynamic_apex, 1),
            "*.dyn.example은 영역 정점 자체에 권한을 주면 안 됨"
        );

        assert!(!update_granted(&rules, Some(&identity), &dynamic, 16));

        assert!(!update_granted(&rules, Some(&other_identity), &dynamic, 1));

        assert!(!update_granted(&rules, Some(&identity), &elsewhere, 1));
    }

    #[test]
    /// A removed alias left accepted would pass a rule with a different meaning.
    fn update_policy_rejects_removed_subtree_alias() {
        assert!(UpdateRule::new(true, "*", ".dyn.example", vec![1]).is_none());
    }

    #[test]
    fn update_policy_preserves_raw_name_octets() {
        let rules = vec![UpdateRule::new(true, "*", "�", vec![1]).unwrap()];
        let configured = ApName::from_str("�").unwrap();
        let raw = ApName::from_labels(vec![vec![0xff]]).unwrap();

        assert!(update_granted(&rules, None, &configured, 1));
        assert!(!update_granted(&rules, None, &raw, 1));
    }
}
