//! Dynamic updates (RFC 2136): access rules, prerequisite checks and applying the change.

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
use crate::native::response::base_response;
use crate::native::NativeServer;
use crate::zones::signing::ZoneSigningCtx;
use crate::zones::{
    change_zone, has_apex_dnskey, zone_records_without_closing_soa, Keeper, Replaced,
    ZoneJournalMap,
};
use named::NamedRecords;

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
            qname.num_labels() > suffix.num_labels() && qname.ends_with_ignore_case(suffix)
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

/// RFC 2136 refuses query and meta types; ANY stays for the prerequisites and deletes that use it.
fn prohibited_update_type(rtype: ApRt) -> bool {
    !rtype.is_data() && rtype != ApRt::ANY
}

/// The 4-byte address and 1-byte protocol at the start of WKS RDATA, or what there is of them.
fn wks_endpoint(record: &ApRecord) -> &[u8] {
    match &record.rdata {
        ApRData::Unknown(11, bytes) => &bytes[..bytes.len().min(5)],
        _ => &[],
    }
}

/// RFC 2136 ignores an SOA replacement that moves the serial back, compared with RFC 1982
/// arithmetic. An equal serial passes; nothing changed, so the server bumps it later. False
/// without a current SOA or when `incoming` is not an SOA.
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
    /// The client must pass the address range, the key and the rules. Prerequisites are checked
    /// first, and if any fails nothing changes.
    pub(crate) fn handle_update(
        &self,
        request: &Message,
        ctx: &RequestCtx,
        client: &FilterClient,
    ) -> Option<Message> {
        let reply = |rcode: u16| Some(update_response(request, rcode, None));
        let refused = || {
            self.rec(client, Action::Refused, None, None);
            reply(ResponseCode::Refused.0)
        };

        // RFC 2136 treats only the zone count and ZTYPE as format errors. A wrong ZCLASS names a
        // zone this server does not hold, which gets NOTAUTH below.
        if request.questions.len() != 1 || request.questions[0].qtype != ApRt::SOA {
            return reply(ResponseCode::FormErr.0);
        }
        // Senders outside the list are refused before the zone change lock too, so they cannot hold
        // it.
        if !self.authority.load().update_allow.contains(&ctx.src.ip()) {
            return refused();
        }
        // A config apply swaps these settings and the zones together under this lock, so the zone
        // and its signer below come from the same config.
        let mut ledger = self.ledger.lock_recover();
        let authority = self.authority.load();
        if !authority.update_allow.contains(&ctx.src.ip()) {
            return refused();
        }

        let tsig_ctx = match self.check_tsig(request, ctx.raw, authority.update_tsig_required, true)
        {
            Ok(t) => t,
            Err(response) => {
                self.rec(client, Action::Refused, None, None);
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
            self.rec(
                client,
                Action::Refused,
                Some(&refused.name),
                Some(refused.rtype),
            );
            return reply(ResponseCode::Refused.0);
        }

        if !apply_changes(&mut records, changes, &apex, signer.is_some()) {
            self.rec(client, Action::Resolved, Some(&zq.name), Some(ApRt::SOA));
            return reply(ResponseCode::NoError.0);
        }
        let old_recs = zone_records_without_closing_soa(zone);
        let recs = records.into_records();
        // Only the zone's signer can make the signatures and denial proofs the change needs.
        if signer.is_none() && (has_apex_dnskey(&old_recs) || has_apex_dnskey(&recs)) {
            onetdns_core::warn!(event = "authority.ddns_signed_elsewhere", zone = %apex.to_ascii_lower(), src = %ctx.src, "Refused a dynamic DNS update to a zone this server does not sign but which publishes, or would publish, DNSKEY at its apex");
            self.rec(client, Action::Refused, Some(&zq.name), Some(ApRt::SOA));
            return reply(ResponseCode::Refused.0);
        }
        if authority.zonemd.misses_digest(&recs, &apex) {
            onetdns_core::warn!(event = "authority.ddns_zonemd_required", zone = %apex.to_ascii_lower(), src = %ctx.src, "Refused a dynamic DNS update that would leave the zone without the ZONEMD record the configuration requires");
            self.rec(client, Action::Refused, Some(&zq.name), Some(ApRt::SOA));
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

        self.rec(client, Action::Resolved, Some(&zq.name), Some(ApRt::SOA));
        reply(ResponseCode::NoError.0)
    }
}

/// Signs and saves the changed zone, then serves it, returning its serial. `None` when it could not,
/// with the reason logged; nothing changes then.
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

/// The UPDATE response with `rcode`, signed with the request's key when it had one.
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

/// Checks the prerequisite section against the zone's records (RFC 2136). The error is the rcode
/// of the first prerequisite that fails.
fn check_prerequisites(
    zone: &onetdns_authority::Zone,
    records: &NamedRecords,
    prerequisites: &[ApRecord],
) -> Result<(), u16> {
    let mut prerequisite_classes = HashMap::new();
    let mut required_sets: HashMap<(Vec<u8>, u16), Vec<Vec<u8>>> = HashMap::new();

    for p in prerequisites {
        // RFC 2136's pseudocode checks TTL before the zone range, which decides the error for a
        // request wrong on both.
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

/// What one RR of the update section does (RFC 2136).
enum Change<'a> {
    /// Class IN: adds the RR, or replaces the one it supersedes.
    Add(&'a ApRecord),
    /// Class ANY, type ANY: deletes every RRset at the name.
    DeleteName(&'a ApName),
    /// Class ANY: deletes the RRset.
    DeleteRrset(&'a ApName, ApRt),
    /// Class NONE: deletes the RR.
    DeleteRr(&'a ApRecord),
}

/// Reads the whole update section before any of it is applied, so a bad RR changes nothing.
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

/// Applies the update section to `records`, and tells whether a record changed. The signer of a
/// zone this server signs makes the signatures and denial proofs again, so there the changes see
/// the data alone: an RRSIG beside a CNAME is not other data, and deleting a name whose data stays
/// changes nothing. The prerequisites saw the zone as served.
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
    /// RFC 2136 skips some changes instead of failing the message; those leave `records` as they
    /// were.
    fn apply(self, records: &mut NamedRecords, apex: &ApName) {
        match self {
            Change::Add(u) => {
                if u.rtype == ApRt::SOA
                    && !soa_update_moves_forward(records.owner(apex).soa_serial(), u)
                {
                    return;
                }
                let owner = records.owner(&u.name);
                // CNAME cannot coexist with other data, either way round: skip only this RR.
                // Failing the whole message would lose the valid updates with it; RFC 2136
                // processes the rest and answers NOERROR.
                let conflicting_cname = if u.rtype == ApRt::CNAME {
                    owner.has_other_than(ApRt::CNAME)
                } else {
                    owner.has(ApRt::CNAME)
                };
                if conflicting_cname {
                    return;
                }
                // RFC 2136 allows one CNAME and one SOA per name, and treats WKS with the same
                // address and protocol as the same record. Other types replace only the record
                // they equal.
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
                // Deleting the apex's last NS would leave the zone without an authoritative
                // server, so RFC 2136 skips this RR. Below the apex an NS is a delegation, and
                // removing the last one is normal.
                if u.rtype == ApRt::NS && u.name.eq_ignore_case(apex) && !owner.has_other_record(u)
                {
                    return;
                }
                owner.remove(u);
            }
        }
    }
}

/// The first update RR the policy refuses. An empty policy refuses none.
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

/// The first update RR of a type that signing makes. In a zone this server signs, signing drops
/// those and makes its own, so the update would be acknowledged and then lost.
fn made_by_signing(updates: &[ApRecord]) -> Option<&ApRecord> {
    updates
        .iter()
        .find(|u| onetdns_dnssec::sign::made_by_signing(u.rtype))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// A meta type the update stored would fail the zone's next load instead of the request.
    fn updates_refuse_query_and_meta_types() {
        for meta in [0, 41, 128, 250, 252, 0xFFFF] {
            assert!(prohibited_update_type(ApRt(meta)), "{meta}");
        }
        for data in [1, 52, 255, 0xFF00] {
            assert!(!prohibited_update_type(ApRt(data)), "{data}");
        }
    }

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
