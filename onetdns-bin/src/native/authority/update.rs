mod named;

use std::collections::HashMap;

use onetdns_control::{Action, ChangeError};
use onetdns_core::{unix_now, MutexExt, SnapshotCell};
use onetdns_filter::FilterClient;
use onetdns_proto::{
    DnsClass, Message, Name as ApName, RData as ApRData, Record as ApRecord, RecordType as ApRt,
    ResponseCode,
};
use onetdns_runtime::RequestCtx;

use super::tsig::TsigContext;
use crate::native::observe::QueryLog;
use crate::native::response::base_response;
use crate::native::NativeServer;
use crate::zones::signing::ZoneSigningCtx;
use crate::zones::{
    change_zone, has_apex_dnskey, zone_records_without_closing_soa, Keeper, Replaced,
    ZoneJournalMap,
};
use named::NamedRecords;

#[derive(Clone)]
pub struct UpdateRule {
    grant: bool,
    identity: Option<ApName>,
    name: UpdateRuleName,
    types: Vec<u16>,
}

#[derive(Clone)]
enum UpdateRuleName {
    Any,
    Exact(ApName),
    Subtree(ApName),
}

impl UpdateRule {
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
            qname.num_labels() > suffix.num_labels() && qname.ends_with_ignore_case(suffix)
        }
    }
}

/// The first matching rule decides. None denies, or a zone without rules is open.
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

fn update_rdata_is_empty(record: &ApRecord) -> bool {
    matches!(&record.rdata, ApRData::Unknown(rtype, bytes) if *rtype == record.rtype.0 && bytes.is_empty())
}

/// RFC 2136 refuses query and meta types.
fn prohibited_update_type(rtype: ApRt) -> bool {
    !rtype.is_data() && rtype != ApRt::ANY
}

/// The 4-byte address and 1-byte protocol that start WKS RDATA.
fn wks_endpoint(record: &ApRecord) -> &[u8] {
    match &record.rdata {
        ApRData::Unknown(11, bytes) => &bytes[..bytes.len().min(5)],
        _ => &[],
    }
}

/// RFC 2136 ignores one that moves the serial back.
fn soa_update_moves_forward(current: Option<u32>, incoming: &ApRecord) -> bool {
    let Some(now) = current else {
        return false;
    };
    match &incoming.rdata {
        ApRData::Soa(soa) => !crate::zones::serial_gt(now, soa.serial),
        _ => false,
    }
}

impl NativeServer {
    pub(crate) fn handle_update(
        &self,
        log: &QueryLog,
        request: &Message,
        ctx: &RequestCtx,
        client: &FilterClient,
    ) -> Option<Message> {
        let reply = |rcode: u16| Some(update_response(request, rcode, None));
        let refused = || {
            log.rec(client, Action::Refused, None, None);
            reply(ResponseCode::Refused.0)
        };

        // Only these are format errors; a wrong ZCLASS gets NOTAUTH below (RFC 2136).
        if request.questions.len() != 1 || request.questions[0].qtype != ApRt::SOA {
            return reply(ResponseCode::FormErr.0);
        }
        // Before the lock too, so refused senders cannot hold it.
        if !self.authority.load().update_allow.contains(&ctx.src.ip()) {
            return refused();
        }
        // Under this lock the zone and its signer come from the same config.
        let mut ledger = self.ledger.lock_recover();
        let authority = self.authority.load();
        if !authority.update_allow.contains(&ctx.src.ip()) {
            return refused();
        }

        let tsig_ctx = match self.check_tsig(request, ctx.raw, authority.update_tsig_required, true)
        {
            Ok(t) => t,
            Err(response) => {
                log.rec(client, Action::Refused, None, None);
                return Some(response);
            }
        };
        let reply = |rcode: u16| Some(update_response(request, rcode, tsig_ctx.as_ref()));

        let zq = &request.questions[0];
        let Some(store_swap) = self.xfr_store.as_ref() else {
            return reply(9);
        };
        if zq.qclass != DnsClass::IN {
            return reply(9);
        }
        // A zone with no file of its own would lose the update when it is next loaded.
        let store = store_swap.load();
        let Some(zone) = store
            .zone_exact(&zq.name)
            .filter(|zone| Keeper::of(zone) == Keeper::Config)
        else {
            return reply(9);
        };

        let names = std::iter::once(zone.origin())
            .chain(request.answers.iter().map(|record| &record.name))
            .chain(request.authorities.iter().map(|record| &record.name));
        let mut records = NamedRecords::split(zone_records_without_closing_soa(zone), names);
        if let Err(rcode) = check_prerequisites(zone, &records, &request.answers) {
            return reply(rcode);
        }
        let changes = match read_changes(zone, &request.authorities) {
            Ok(changes) => changes,
            Err(rcode) => return reply(rcode),
        };
        let apex = zone.origin().clone();
        let signer = authority
            .zone_signers
            .iter()
            .find(|(origin, _)| origin.eq_ignore_case(&apex))
            .map(|(_, ctx)| ctx);
        let identity = tsig_ctx.as_ref().map(|(key, _)| &key.name);
        if let Some(refused) =
            refused_by_policy(&authority.update_policy, identity, &request.authorities)
                .or_else(|| signer.and_then(|_| made_by_signing(&request.authorities)))
        {
            log.rec(
                client,
                Action::Refused,
                Some(&refused.name),
                Some(refused.rtype),
            );
            return reply(ResponseCode::Refused.0);
        }

        if !apply_changes(&mut records, changes, &apex, signer.is_some()) {
            log.rec(client, Action::Resolved, Some(&zq.name), Some(ApRt::SOA));
            return reply(ResponseCode::NoError.0);
        }
        let old_recs = zone_records_without_closing_soa(zone);
        let recs = records.into_records();
        // Only the zone's signer can make the signatures and proofs the change needs.
        if signer.is_none() && (has_apex_dnskey(&old_recs) || has_apex_dnskey(&recs)) {
            onetdns_core::warn!(event = "authority.ddns_signed_elsewhere", zone = %apex.to_ascii_lower(), src = %ctx.src, "Refused a dynamic DNS update to a zone this server does not sign but which publishes, or would publish, DNSKEY at its apex");
            log.rec(client, Action::Refused, Some(&zq.name), Some(ApRt::SOA));
            return reply(ResponseCode::Refused.0);
        }
        if authority.zonemd.misses_digest(&recs, &apex) {
            onetdns_core::warn!(event = "authority.ddns_zonemd_required", zone = %apex.to_ascii_lower(), src = %ctx.src, "Refused a dynamic DNS update that would leave the zone without the ZONEMD record the configuration requires");
            log.rec(client, Action::Refused, Some(&zq.name), Some(ApRt::SOA));
            return reply(ResponseCode::Refused.0);
        }

        let replaced = Replaced {
            zone,
            records: &old_recs,
        };
        let journals = &mut ledger.journals;
        let Some(new_serial) = commit(store_swap, journals, replaced, recs, signer) else {
            return reply(ResponseCode::ServFail.0);
        };
        drop(ledger);
        if let Some(notify) = &self.update_notify {
            notify(&apex, new_serial);
        }
        onetdns_core::info!(event = "authority.ddns_applied", zone = %apex.to_ascii_lower(), src = %ctx.src, "Applied a dynamic DNS update and bumped the serial");

        log.rec(client, Action::Resolved, Some(&zq.name), Some(ApRt::SOA));
        reply(ResponseCode::NoError.0)
    }
}

/// `None` when nothing changed, with the reason logged.
fn commit(
    store: &SnapshotCell<onetdns_authority::ZoneStore>,
    journals: &mut ZoneJournalMap,
    replaced: Replaced<'_>,
    recs: Vec<ApRecord>,
    signer: Option<&ZoneSigningCtx>,
) -> Option<u32> {
    let home = replaced.zone.home().clone();
    let error = match change_zone(store, journals, recs, home, Some(replaced), signer) {
        Ok(applied) => return Some(applied.serial),
        Err(error) => error,
    };
    let apex = replaced.zone.origin().to_ascii_lower();
    if matches!(error, ChangeError::Invalid(_)) {
        onetdns_core::error!(event = "authority.ddns_zone_invalid", zone = %apex, %error, "Discarded a dynamic DNS update that would leave the zone inconsistent");
    } else {
        onetdns_core::error!(event = "authority.ddns_save_failed", zone = %apex, %error, "Could not save a dynamic DNS update, so it was not applied");
    }
    None
}

fn update_response(request: &Message, rcode: u16, tsig: Option<&TsigContext>) -> Message {
    let mut m = base_response(request);
    m.header.opcode = 5;
    m.header.rcode = rcode;
    m.additionals.clear();
    if let Some((key, request_tsig)) = tsig {
        onetdns_dnssec::tsig::sign_response_message(&mut m, key, unix_now(), request_tsig)
            .expect("A minimal UPDATE response can always be encoded before TSIG signing");
    }
    m
}

fn check_prerequisites(
    zone: &onetdns_authority::Zone,
    records: &NamedRecords,
    prerequisites: &[ApRecord],
) -> Result<(), u16> {
    let mut prerequisite_classes = HashMap::new();
    let mut required_sets: HashMap<(Vec<u8>, u16), Vec<Vec<u8>>> = HashMap::new();

    for p in prerequisites {
        // RFC 2136 checks TTL first, which decides the error when both are wrong.
        if p.ttl != 0 {
            return Err(ResponseCode::FormErr.0);
        }
        if !zone.contains(&p.name) {
            return Err(10);
        }
        if prohibited_update_type(p.rtype) {
            return Err(ResponseCode::FormErr.0);
        }
        if matches!(p.class.0, 254 | 255) && !update_rdata_is_empty(p) {
            return Err(ResponseCode::FormErr.0);
        }
        if p.class == DnsClass::IN && (p.rtype == ApRt(255) || p.rdata.record_type() != p.rtype) {
            return Err(ResponseCode::FormErr.0);
        }
        let name = p.name.canonical_key();
        let owner = records.get(&name);
        let key = (name, p.rtype.0);
        if prerequisite_classes
            .insert(key.clone(), p.class.0)
            .is_some_and(|class| class != p.class.0)
        {
            return Err(ResponseCode::FormErr.0);
        }
        let exists_name = owner.is_some_and(|owner| !owner.is_empty());
        let exists_type = owner.is_some_and(|owner| owner.has(p.rtype));
        match p.class.0 {
            255 if p.rtype == ApRt(255) => {
                if !exists_name {
                    return Err(ResponseCode::NXDomain.0);
                }
            }
            255 => {
                if !exists_type {
                    return Err(8);
                }
            }
            254 if p.rtype == ApRt(255) => {
                if exists_name {
                    return Err(6);
                }
            }
            254 => {
                if exists_type {
                    return Err(7);
                }
            }
            1 => {
                required_sets
                    .entry(key)
                    .or_default()
                    .push(p.rdata.canonical());
            }
            _ => return Err(ResponseCode::FormErr.0),
        }
    }
    for ((name, rtype), required) in &mut required_sets {
        required.sort_unstable();
        required.dedup();
        let present = records.get(name).map(|owner| owner.rdata(ApRt(*rtype)));
        if !present.is_some_and(|present| present.eq(required.iter().map(Vec::as_slice))) {
            return Err(8);
        }
    }
    Ok(())
}

/// RFC 2136 tells these apart by class.
enum Change<'a> {
    Add(&'a ApRecord),
    DeleteName(&'a ApName),
    DeleteRrset(&'a ApName, ApRt),
    DeleteRr(&'a ApRecord),
}

/// All of it before any is applied, so a bad RR changes nothing.
fn read_changes<'a>(
    zone: &onetdns_authority::Zone,
    updates: &'a [ApRecord],
) -> Result<Vec<Change<'a>>, u16> {
    updates
        .iter()
        .map(|u| {
            if !zone.contains(&u.name) {
                return Err(10);
            }
            if prohibited_update_type(u.rtype) {
                return Err(ResponseCode::FormErr.0);
            }
            match u.class.0 {
                1 if u.rtype != ApRt(255)
                    && !update_rdata_is_empty(u)
                    && u.rdata.record_type() == u.rtype =>
                {
                    Ok(Change::Add(u))
                }
                255 if u.ttl == 0 && update_rdata_is_empty(u) => Ok(if u.rtype == ApRt(255) {
                    Change::DeleteName(&u.name)
                } else {
                    Change::DeleteRrset(&u.name, u.rtype)
                }),
                254 if u.ttl == 0
                    && u.rtype != ApRt(255)
                    && !update_rdata_is_empty(u)
                    && u.rdata.record_type() == u.rtype =>
                {
                    Ok(Change::DeleteRr(u))
                }
                _ => Err(ResponseCode::FormErr.0),
            }
        })
        .collect()
}

/// Without signatures and denial proofs, which the signer makes again.
fn apply_changes(
    records: &mut NamedRecords,
    changes: Vec<Change<'_>>,
    apex: &ApName,
    signed_here: bool,
) -> bool {
    if signed_here {
        records.drop_types(onetdns_dnssec::sign::made_by_signing);
    }
    records.changed_by(|records| {
        for change in changes {
            change.apply(records, apex);
        }
    })
}

impl Change<'_> {
    /// RFC 2136 skips some changes instead of failing the message.
    fn apply(self, records: &mut NamedRecords, apex: &ApName) {
        match self {
            Change::Add(u) => {
                if u.rtype == ApRt::SOA
                    && !soa_update_moves_forward(records.owner(apex).soa_serial(), u)
                {
                    return;
                }
                let owner = records.owner(&u.name);
                // RFC 2136 skips only this RR: a CNAME cannot coexist with other data.
                let conflicting_cname = if u.rtype == ApRt::CNAME {
                    owner.has_other_than(ApRt::CNAME)
                } else {
                    owner.has(ApRt::CNAME)
                };
                if conflicting_cname {
                    return;
                }
                // RFC 2136: one CNAME and one SOA a name, one WKS an address and protocol.
                if u.rtype == ApRt::CNAME || u.rtype == ApRt::SOA {
                    owner.remove_type(u.rtype);
                } else if u.rtype == ApRt(11) {
                    owner.remove_matching(u.rtype, |r| wks_endpoint(r) == wks_endpoint(u));
                }
                owner.add(u);
            }
            Change::DeleteName(name) => {
                let at_apex = name.eq_ignore_case(apex);
                records
                    .owner(name)
                    .retain_types(|rtype| at_apex && (rtype == ApRt::SOA || rtype == ApRt::NS));
            }
            Change::DeleteRrset(name, rtype) => {
                if name.eq_ignore_case(apex) && (rtype == ApRt::SOA || rtype == ApRt::NS) {
                    return;
                }
                records.owner(name).remove_type(rtype);
            }
            Change::DeleteRr(u) => {
                if u.rtype == ApRt::SOA {
                    return;
                }
                let owner = records.owner(&u.name);
                // RFC 2136 keeps the apex's last NS.
                if u.rtype == ApRt::NS && u.name.eq_ignore_case(apex) && !owner.has_other_record(u)
                {
                    return;
                }
                owner.remove(u);
            }
        }
    }
}

fn refused_by_policy<'a>(
    policy: &[UpdateRule],
    identity: Option<&ApName>,
    updates: &'a [ApRecord],
) -> Option<&'a ApRecord> {
    if policy.is_empty() {
        return None;
    }
    updates
        .iter()
        .find(|u| !update_granted(policy, identity, &u.name, u.rtype.0))
}

/// Signing would replace it, so the update would be acknowledged and then lost.
fn made_by_signing(updates: &[ApRecord]) -> Option<&ApRecord> {
    updates
        .iter()
        .find(|u| onetdns_dnssec::sign::made_by_signing(u.rtype))
}

#[cfg(test)]
#[path = "../../../tests/unit/native/authority/update.rs"]
mod tests;
