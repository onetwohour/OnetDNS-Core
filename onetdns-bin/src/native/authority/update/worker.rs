use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use onetdns_authority::{Zone, ZoneStore};
use onetdns_control::{Action, ChangeError};
use onetdns_core::isolation::catch_request;
use onetdns_core::{MutexExt, SnapshotCell};
use onetdns_dnssec::sign::made_by_signing;
use onetdns_proto::{DnsClass, Message, Name, RecordType, ResponseCode};

use super::named::NamedRecords;
use super::{check_prerequisites, read_changes, refused_by_policy, update_response, NOT_AUTH};
use crate::native::authority::tsig::{self, SeenSignatures, TsigContext};
use crate::native::net::Reply;
use crate::native::{AuthoritySettings, NativeFeatures};
use crate::zones::signing::ZoneSigningCtx;
use crate::zones::{change_zone, Keeper, SharedLedger, ZoneLedger};

pub(super) type Logged = Option<(Action, Option<(Name, RecordType)>)>;

pub(super) struct Update {
    pub(super) request: Message,
    pub(super) raw: Option<Box<[u8]>>,
    pub(super) src: SocketAddr,
    pub(super) reply: Reply<(Message, Logged)>,
}

#[derive(Default)]
pub(crate) struct WaitingUpdates(Mutex<Option<Vec<Update>>>);

impl WaitingUpdates {
    pub(super) fn push(&self, update: Update) -> bool {
        let mut waiting = self.0.lock_recover();
        let idle = waiting.is_none();
        waiting.get_or_insert_default().push(update);
        idle
    }

    fn take(&self) -> Option<Vec<Update>> {
        let mut waiting = self.0.lock_recover();
        let taken = waiting.take().filter(|updates| !updates.is_empty())?;
        *waiting = Some(Vec::new());
        Some(taken)
    }

    pub(super) fn give_up(&self) {
        *self.0.lock_recover() = None;
    }
}

pub(super) struct Refusal {
    pub(super) rcode: u16,
    logged: Logged,
}

impl From<u16> for Refusal {
    fn from(rcode: u16) -> Self {
        let logged = None;
        Self { rcode, logged }
    }
}

impl Refusal {
    fn policy(name: &Name, rtype: RecordType) -> Self {
        Self {
            rcode: ResponseCode::Refused.0,
            logged: Some((Action::Refused, Some((name.clone(), rtype)))),
        }
    }
}

type Verdict = Result<bool, Refusal>;

struct Accepted {
    request: Message,
    src: SocketAddr,
    tsig: Option<TsigContext>,
    reply: Reply<(Message, Logged)>,
}

impl Accepted {
    fn answer(self, verdict: Verdict) {
        let zone = &self.request.questions[0].name;
        let (rcode, logged) = match verdict {
            Ok(changed) => {
                if changed {
                    onetdns_core::info!(event = "authority.ddns_applied", zone = %zone.to_ascii_lower(), src = %self.src, "Applied a dynamic DNS update and bumped the serial");
                }
                let about = (zone.clone(), RecordType::SOA);
                (
                    ResponseCode::NoError.0,
                    Some((Action::Resolved, Some(about))),
                )
            }
            Err(Refusal { rcode, logged }) => (rcode, logged),
        };
        let response = update_response(&self.request, rcode, self.tsig.as_ref());
        self.reply.send((response, logged));
    }
}

pub(super) struct Updater {
    pub(super) waiting: Arc<WaitingUpdates>,
    pub(super) authority: Arc<SnapshotCell<AuthoritySettings>>,
    pub(super) features: Arc<SnapshotCell<NativeFeatures>>,
    pub(super) store: Option<Arc<SnapshotCell<ZoneStore>>>,
    pub(super) ledger: SharedLedger,
    pub(super) seen: Arc<Mutex<SeenSignatures>>,
    pub(super) notify: Option<Arc<dyn Fn(&Name, u32) + Send + Sync>>,
}

impl Updater {
    pub(super) fn run(&self) {
        while let Some(updates) = self.waiting.take() {
            let mut zones: HashMap<Vec<u8>, Vec<Update>> = HashMap::new();
            for update in updates {
                let zone = update.request.questions[0].name.canonical_key();
                zones.entry(zone).or_default().push(update);
            }
            for updates in zones.into_values() {
                // A panic drops their replies, which answers them.
                let _ = catch_request(|| self.update_zone(updates));
            }
        }
    }

    fn update_zone(&self, updates: Vec<Update>) {
        // Under this lock the zone and its signer come from the same config.
        let mut ledger = self.ledger.lock_recover();
        let authority = self.authority.load();
        let accept = |update| self.accept(update, &authority);
        let mut updates: Vec<Accepted> = updates.into_iter().filter_map(accept).collect();
        let mut together = updates.len();
        while !updates.is_empty() {
            let batch = &updates[..together.min(updates.len())];
            let (mut verdicts, saved) = self.apply(&mut ledger, &authority, batch);
            if let Err(error) = saved {
                if verdicts.len() > 1 && matches!(error, ChangeError::Invalid(_)) {
                    together = verdicts.len() / 2;
                    continue;
                }
                for (update, verdict) in updates.iter().zip(&mut verdicts) {
                    log_unsaved(update, &error);
                    *verdict = Err(ResponseCode::ServFail.0.into());
                }
            }
            together = together.saturating_mul(2);
            let answered = updates.drain(..verdicts.len());
            for (update, verdict) in answered.zip(verdicts) {
                update.answer(verdict);
            }
        }
    }

    fn accept(&self, update: Update, authority: &AuthoritySettings) -> Option<Accepted> {
        let Update {
            request,
            raw,
            src,
            reply,
        } = update;
        let checked = if authority.update_allow.contains(&src.ip()) {
            self.check_signature(&request, raw.as_deref(), authority)
        } else {
            Err(update_response(&request, ResponseCode::Refused.0, None))
        };
        match checked {
            Ok(tsig) => Some(Accepted {
                request,
                src,
                tsig,
                reply,
            }),
            Err(response) => {
                reply.send((response, Some((Action::Refused, None))));
                None
            }
        }
    }

    fn check_signature(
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

    /// Stops before an update that has to see what saving the others makes of the zone.
    fn apply(
        &self,
        ledger: &mut ZoneLedger,
        authority: &AuthoritySettings,
        updates: &[Accepted],
    ) -> (Vec<Verdict>, Result<(), ChangeError>) {
        let origin = &updates[0].request.questions[0].name;
        let held = self.store.as_ref().map(|store| (store, store.load()));
        // A zone with no file of its own would lose the update when it is next loaded.
        let found = held.as_ref().and_then(|(store, held)| {
            let zone = held.zone_exact(origin)?;
            (Keeper::of(zone) == Keeper::Config).then_some((*store, zone))
        });
        let Some((store, zone)) = found else {
            let refused = updates.iter().map(|_| Err(NOT_AUTH.into()));
            return (refused.collect(), Ok(()));
        };
        let mut edit = Edit::of(zone, authority);
        let mut verdicts = Vec::with_capacity(updates.len());
        for update in updates {
            if edit.has_to_be_saved_before(update) {
                break;
            }
            verdicts.push(edit.take(update));
        }
        if !edit.changed {
            return (verdicts, Ok(()));
        }
        let Edit { signer, named, .. } = edit;
        let (records, home) = (named.into_records(), zone.home().clone());
        let journals = &mut ledger.journals;
        let saved = records
            .map_err(ChangeError::from)
            .and_then(|records| change_zone(store, journals, records, home, Some(zone), signer));
        let told = saved.map(|saved| {
            if let Some(notify) = &self.notify {
                notify(origin, saved.serial);
            }
        });
        (verdicts, told)
    }
}

struct Edit<'z> {
    zone: &'z Zone,
    authority: &'z AuthoritySettings,
    signer: Option<&'z ZoneSigningCtx>,
    named: NamedRecords<'z>,
    changed: bool,
}

impl<'z> Edit<'z> {
    fn of(zone: &'z Zone, authority: &'z AuthoritySettings) -> Self {
        let signer = authority.zone_signers.of(zone.origin());
        let left_out = match signer {
            Some(_) => made_by_signing,
            None => |_| false,
        };
        Self {
            zone,
            authority,
            signer,
            named: NamedRecords::of(zone, left_out),
            changed: false,
        }
    }

    fn has_to_be_saved_before(&self, update: &Accepted) -> bool {
        let written_by_saving = |rtype| {
            matches!(rtype, RecordType::SOA | RecordType::ZONEMD) || self.is_made_here(rtype)
        };
        let Message {
            answers,
            authorities,
            ..
        } = &update.request;
        let mut named = answers.iter().chain(authorities);
        self.changed && named.any(|record| written_by_saving(record.rtype))
    }

    fn is_made_here(&self, rtype: RecordType) -> bool {
        self.signer.is_some() && made_by_signing(rtype)
    }

    fn take(&mut self, update: &Accepted) -> Verdict {
        let Accepted {
            request, tsig, src, ..
        } = update;
        let (zone, apex) = (self.zone, self.zone.origin());
        if request.questions[0].qclass != DnsClass::IN {
            return Err(NOT_AUTH.into());
        }
        let prerequisites = &request.answers;
        if prerequisites.iter().any(|set| self.is_made_here(set.rtype)) {
            check_prerequisites(zone, &mut NamedRecords::of(zone, |_| false), prerequisites)?;
        } else {
            check_prerequisites(zone, &mut self.named, prerequisites)?;
        }
        let changes = read_changes(zone, &request.authorities)?;
        let identity = tsig.as_ref().map(|(key, _)| &key.name);
        let refused = refused_by_policy(
            &self.authority.update_policy,
            identity,
            &request.authorities,
        )
        .or_else(|| {
            // Signing would replace it, so the update would be acknowledged and then lost.
            let mut updates = request.authorities.iter();
            updates.find(|record| self.is_made_here(record.rtype))
        });
        if let Some(refused) = refused {
            return Err(Refusal::policy(&refused.name, refused.rtype));
        }

        let mut draft = self.named.draft();
        for change in changes {
            change.apply(&mut draft, apex);
        }
        if !draft.changes_something() {
            return Ok(false);
        }
        let refused = || Refusal::policy(apex, RecordType::SOA);
        let at_apex = draft.owner(apex);
        // Only the zone's signer can make the signatures and proofs the change needs.
        let held_key = || zone.rrset_ttl(apex, RecordType::DNSKEY).is_some();
        if self.signer.is_none() && (held_key() || at_apex.has(RecordType::DNSKEY)) {
            onetdns_core::warn!(event = "authority.ddns_signed_elsewhere", zone = %apex.to_ascii_lower(), src = %src, "Refused a dynamic DNS update to a zone this server does not sign but which publishes, or would publish, DNSKEY at its apex");
            return Err(refused());
        }
        let zonemd = self.authority.zonemd;
        if zonemd.misses_digest(at_apex.records(), apex) {
            onetdns_core::warn!(event = "authority.ddns_zonemd_required", zone = %apex.to_ascii_lower(), src = %src, "Refused a dynamic DNS update that would leave the zone without the ZONEMD record the configuration requires");
            return Err(refused());
        }
        draft.accept();
        self.changed = true;
        Ok(true)
    }
}

fn log_unsaved(update: &Accepted, error: &ChangeError) {
    let (zone, src) = (&update.request.questions[0].name, update.src);
    let zone = zone.to_ascii_lower();
    if matches!(error, ChangeError::Invalid(_)) {
        onetdns_core::error!(event = "authority.ddns_zone_invalid", %zone, %src, %error, "Discarded a dynamic DNS update that would leave the zone inconsistent");
    } else {
        onetdns_core::error!(event = "authority.ddns_save_failed", %zone, %src, %error, "Could not save a dynamic DNS update, so it was not applied");
    }
}

#[cfg(test)]
#[path = "../../../../tests/unit/native/authority/update/worker.rs"]
mod tests;
