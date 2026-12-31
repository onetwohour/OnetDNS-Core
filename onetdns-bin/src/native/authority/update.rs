mod named;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use onetdns_authority::ZoneStore;
use onetdns_control::{Action, ChangeError};
use onetdns_core::{unix_now, MutexExt, RateLimiter, SnapshotCell};
use onetdns_filter::FilterClient;
use onetdns_proto::{
    DnsClass, Message, Name as ApName, RData as ApRData, Record as ApRecord, RecordType as ApRt,
    ResponseCode,
};
use onetdns_runtime::RequestCtx;

use super::tsig::{self, SeenSignatures, TsigContext};
use crate::native::response::base_response;
use crate::native::{AuthoritySettings, Cx, NativeFeatureSwap, NativeServer};
use crate::zones::signing::ZoneSigningCtx;
use crate::zones::{
    change_zone, has_apex_dnskey, zone_records_without_closing_soa, Keeper, Replaced, SharedLedger,
    ZoneJournalMap, ZoneLedger,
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
    pub(super) async fn handle_update(
        &self,
        cx: &Cx<'_, '_>,
        request: &Message,
        ctx: &RequestCtx<'_>,
        client: &FilterClient<'_, '_>,
    ) -> Option<Message> {
        // Before a worker thread takes it, so refused senders cannot hold one.
        if !self.authority.load().update_allow.contains(&ctx.src.ip()) {
            cx.log.rec(client, Action::Refused, None, None);
            return Some(update_response(request, ResponseCode::Refused.0, None));
        }
        if !cx.net.admit(None) {
            self.rate_limiters.refund(client);
            return None;
        }
        let updater = Updater {
            authority: self.authority.clone(),
            features: self.features.clone(),
            store: self.xfr_store.clone(),
            ledger: self.ledger.clone(),
            seen: self.seen_signatures.clone(),
            notify: self.update_notify.clone(),
        };
        let (update, raw, src) = (request.clone(), ctx.raw.map(Box::from), ctx.src);
        let work = move || updater.answer(&update, raw.as_deref(), src);
        let Some((response, logged)) = cx.net.offload(work).await else {
            let zone = request
                .questions
                .first()
                .map(|zone| (&zone.name, zone.qtype));
            cx.log.failure(client, zone, "internal", "update", || {
                "The thread that applies updates did not finish this one".into()
            });
            return Some(update_response(request, ResponseCode::ServFail.0, None));
        };
        if let Some((action, about)) = logged {
            let (name, rtype) = about.unzip();
            cx.log.rec(client, action, name.as_ref(), rtype);
        }
        Some(response)
    }
}

type Logged = Option<(Action, Option<(ApName, ApRt)>)>;

struct Updater {
    authority: Arc<SnapshotCell<AuthoritySettings>>,
    features: Arc<NativeFeatureSwap>,
    store: Option<Arc<SnapshotCell<ZoneStore>>>,
    ledger: SharedLedger,
    seen: Arc<Mutex<SeenSignatures>>,
    notify: Option<Arc<dyn Fn(&ApName, u32) + Send + Sync>>,
}

struct Refusal {
    rcode: u16,
    logged: Logged,
}

impl From<u16> for Refusal {
    fn from(rcode: u16) -> Self {
        let logged = None;
        Self { rcode, logged }
    }
}

impl Refusal {
    fn policy(about: (ApName, ApRt)) -> Self {
        Self {
            rcode: ResponseCode::Refused.0,
            logged: Some((Action::Refused, Some(about))),
        }
    }
}

impl Updater {
    fn answer(&self, request: &Message, raw: Option<&[u8]>, src: SocketAddr) -> (Message, Logged) {
        // Under this lock the zone and its signer come from the same config.
        let mut ledger = self.ledger.lock_recover();
        let authority = self.authority.load();
        let refused = Some((Action::Refused, None));
        if !authority.update_allow.contains(&src.ip()) {
            let response = update_response(request, ResponseCode::Refused.0, None);
            return (response, refused);
        }
        let tsig = match self.check(request, raw, &authority) {
            Ok(tsig) => tsig,
            Err(response) => return (response, refused),
        };
        let identity = tsig.as_ref().map(|(key, _)| &key.name);
        let changed = self.change(&mut ledger, &authority, request, identity, src);
        drop(ledger);
        let zone = &request.questions[0];
        let (rcode, logged) = match changed {
            Ok(serial) => {
                if let Some(serial) = serial {
                    if let Some(notify) = &self.notify {
                        notify(&zone.name, serial);
                    }
                    onetdns_core::info!(event = "authority.ddns_applied", zone = %zone.name.to_ascii_lower(), src = %src, "Applied a dynamic DNS update and bumped the serial");
                }
                let about = (zone.name.clone(), ApRt::SOA);
                let logged = Some((Action::Resolved, Some(about)));
                (ResponseCode::NoError.0, logged)
            }
            Err(Refusal { rcode, logged }) => (rcode, logged),
        };
        (update_response(request, rcode, tsig.as_ref()), logged)
    }

    fn check(
        &self,
        request: &Message,
        raw: Option<&[u8]>,
        authority: &AuthoritySettings,
    ) -> Result<Option<TsigContext>, Message> {
        let (features, required) = (self.features.load(), authority.update_tsig_required);
        let tsig = tsig::verify(request, raw, required, &features, &authority.tsig_keys)?;
        let reused = tsig
            .as_ref()
            .and_then(|tsig| tsig::refuse_reuse(request, tsig, &features, &self.seen));
        reused.map_or(Ok(tsig), Err)
    }

    /// None when the zone already says all of it.
    fn change(
        &self,
        ledger: &mut ZoneLedger,
        authority: &AuthoritySettings,
        request: &Message,
        identity: Option<&ApName>,
        src: SocketAddr,
    ) -> Result<Option<u32>, Refusal> {
        let zq = &request.questions[0];
        let not_auth = || Refusal::from(9);
        if zq.qclass != DnsClass::IN {
            return Err(not_auth());
        }
        // A zone with no file of its own would lose the update when it is next loaded.
        let store_swap = self.store.as_ref().ok_or_else(not_auth)?;
        let store = store_swap.load();
        let zone = store
            .zone_exact(&zq.name)
            .filter(|zone| Keeper::of(zone) == Keeper::Config)
            .ok_or_else(not_auth)?;

        let names = std::iter::once(zone.origin())
            .chain(request.answers.iter().map(|record| &record.name))
            .chain(request.authorities.iter().map(|record| &record.name));
        let mut records = NamedRecords::split(zone_records_without_closing_soa(zone), names);
        check_prerequisites(zone, &records, &request.answers)?;
        let changes = read_changes(zone, &request.authorities)?;
        let apex = zone.origin();
        let mut signers = authority.zone_signers.iter();
        let signer = signers
            .find(|(origin, _)| origin.eq_ignore_case(apex))
            .map(|(_, ctx)| ctx);
        let policy = &authority.update_policy;
        if let Some(refused) = refused_by_policy(policy, identity, &request.authorities)
            .or_else(|| signer.and_then(|_| made_by_signing(&request.authorities)))
        {
            return Err(Refusal::policy((refused.name.clone(), refused.rtype)));
        }

        if !apply_changes(&mut records, changes, apex, signer.is_some()) {
            return Ok(None);
        }
        let old_recs = zone_records_without_closing_soa(zone);
        let recs = records.into_records();
        let refused = || Refusal::policy((zq.name.clone(), ApRt::SOA));
        // Only the zone's signer can make the signatures and proofs the change needs.
        if signer.is_none() && (has_apex_dnskey(&old_recs) || has_apex_dnskey(&recs)) {
            onetdns_core::warn!(event = "authority.ddns_signed_elsewhere", zone = %apex.to_ascii_lower(), src = %src, "Refused a dynamic DNS update to a zone this server does not sign but which publishes, or would publish, DNSKEY at its apex");
            return Err(refused());
        }
        if authority.zonemd.misses_digest(&recs, apex) {
            onetdns_core::warn!(event = "authority.ddns_zonemd_required", zone = %apex.to_ascii_lower(), src = %src, "Refused a dynamic DNS update that would leave the zone without the ZONEMD record the configuration requires");
            return Err(refused());
        }
        let replaced = Replaced {
            zone,
            records: &old_recs,
        };
        let serial = commit(store_swap, &mut ledger.journals, replaced, recs, signer);
        let serial = serial.ok_or(Refusal::from(ResponseCode::ServFail.0))?;
        Ok(Some(serial))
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
