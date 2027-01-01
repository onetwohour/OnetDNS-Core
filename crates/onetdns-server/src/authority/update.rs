mod named;
mod worker;

use std::collections::HashMap;

use onetdns_control::Action;
use onetdns_core::{unix_now, RateLimiter};
use onetdns_filter::FilterClient;
use onetdns_proto::{DnsClass, Message, Name, RData, Record, RecordType, ResponseCode};
use onetdns_resolver::answer::base_response;
use onetdns_runtime::RequestCtx;

use super::tsig::TsigContext;
use crate::{Cx, NativeFeatures, NativeServer};
use named::{Draft, NamedRecords};
use worker::{Update, Updater};

pub(crate) use worker::WaitingUpdates;

const NOT_AUTH: u16 = 9;

fn update_rdata_is_empty(record: &Record) -> bool {
    matches!(&record.rdata, RData::Unknown(rtype, bytes) if *rtype == record.rtype.0 && bytes.is_empty())
}

/// RFC 2136 refuses query and meta types.
fn prohibited_update_type(rtype: RecordType) -> bool {
    !rtype.is_data() && rtype != RecordType::ANY
}

/// The 4-byte address and 1-byte protocol that start WKS RDATA.
fn wks_endpoint(record: &Record) -> &[u8] {
    match &record.rdata {
        RData::Unknown(11, bytes) => &bytes[..bytes.len().min(5)],
        _ => &[],
    }
}

/// RFC 2136 ignores one that moves the serial back.
fn soa_update_moves_forward(current: Option<u32>, incoming: &Record) -> bool {
    let Some(now) = current else {
        return false;
    };
    match &incoming.rdata {
        RData::Soa(soa) => !onetdns_zones::serial_gt(now, soa.serial),
        _ => false,
    }
}

impl NativeServer {
    pub(super) async fn handle_update(
        &self,
        cx: &Cx<'_, '_>,
        request: &Message,
        ctx: &RequestCtx<'_>,
        f: &NativeFeatures,
        client: &FilterClient<'_, '_>,
    ) -> Option<Message> {
        // Before a worker thread takes it, so refused senders cannot hold one.
        if !self
            .zones
            .settings
            .load()
            .update_allow
            .contains(&ctx.src.ip())
        {
            cx.log.rec(client, Action::Refused, None, None);
            return Some(update_response(request, ResponseCode::Refused.0, None));
        }
        if !cx.net.admit(None) {
            f.admission.limiters.refund(client);
            return None;
        }
        let answered = cx.net.answered(|reply| {
            self.queue_update(Update {
                request: request.clone(),
                raw: ctx.raw.map(Box::from),
                src: ctx.src,
                reply,
            });
        });
        let Some((response, logged)) = answered.await else {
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

    fn queue_update(&self, update: Update) {
        if !self.updates.push(update) {
            return;
        }
        let updater = self.updater();
        let run = move || updater.run();
        if self.blocking.submit(Box::new(run)).is_err() {
            self.updates.give_up();
        }
    }

    fn updater(&self) -> Updater {
        Updater {
            waiting: self.updates.clone(),
            zones: self.zones.clone(),
            features: self.features.clone(),
            seen: self.seen_signatures.clone(),
        }
    }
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
    records: &mut NamedRecords,
    prerequisites: &[Record],
) -> Result<(), u16> {
    let mut prerequisite_classes = HashMap::new();
    let mut required_sets: HashMap<(Vec<u8>, u16), (&Name, Vec<Vec<u8>>)> = HashMap::new();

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
        if p.class == DnsClass::IN
            && (p.rtype == RecordType(255) || p.rdata.record_type() != p.rtype)
        {
            return Err(ResponseCode::FormErr.0);
        }
        let owner = records.at(&p.name);
        let key = (p.name.canonical_key(), p.rtype.0);
        if prerequisite_classes
            .insert(key.clone(), p.class.0)
            .is_some_and(|class| class != p.class.0)
        {
            return Err(ResponseCode::FormErr.0);
        }
        let exists_name = !owner.is_empty();
        let exists_type = owner.has(p.rtype);
        match p.class.0 {
            255 if p.rtype == RecordType(255) => {
                if !exists_name {
                    return Err(ResponseCode::NXDomain.0);
                }
            }
            255 => {
                if !exists_type {
                    return Err(8);
                }
            }
            254 if p.rtype == RecordType(255) => {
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
                let (_, required) = required_sets
                    .entry(key)
                    .or_insert_with(|| (&p.name, Vec::new()));
                required.push(p.rdata.canonical());
            }
            _ => return Err(ResponseCode::FormErr.0),
        }
    }
    for ((_, rtype), (name, mut required)) in required_sets {
        required.sort_unstable();
        required.dedup();
        let present = records.at(name).rdata(RecordType(rtype));
        if !present.eq(required.iter().map(Vec::as_slice)) {
            return Err(8);
        }
    }
    Ok(())
}

/// RFC 2136 tells these apart by class.
enum Change<'a> {
    Add(&'a Record),
    DeleteName(&'a Name),
    DeleteRrset(&'a Name, RecordType),
    DeleteRr(&'a Record),
}

/// All of it before any is applied, so a bad RR changes nothing.
fn read_changes<'a>(
    zone: &onetdns_authority::Zone,
    updates: &'a [Record],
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
                1 if u.rtype != RecordType(255)
                    && !update_rdata_is_empty(u)
                    && u.rdata.record_type() == u.rtype =>
                {
                    Ok(Change::Add(u))
                }
                255 if u.ttl == 0 && update_rdata_is_empty(u) => {
                    Ok(if u.rtype == RecordType(255) {
                        Change::DeleteName(&u.name)
                    } else {
                        Change::DeleteRrset(&u.name, u.rtype)
                    })
                }
                254 if u.ttl == 0
                    && u.rtype != RecordType(255)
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

impl Change<'_> {
    /// RFC 2136 skips some changes instead of failing the message.
    fn apply(self, records: &mut Draft, apex: &Name) {
        match self {
            Change::Add(u) => {
                if u.rtype == RecordType::SOA {
                    let serial = records.owner(apex).soa_serial();
                    if !u.name.eq_ignore_case(apex) || !soa_update_moves_forward(serial, u) {
                        return;
                    }
                }
                let owner = records.owner(&u.name);
                // RFC 2136 skips only this RR: a CNAME cannot coexist with other data.
                let conflicting_cname = if u.rtype == RecordType::CNAME {
                    owner.has_other_than(RecordType::CNAME)
                } else {
                    owner.has(RecordType::CNAME)
                };
                if conflicting_cname {
                    return;
                }
                // RFC 2136: one CNAME and one SOA a name, one WKS an address and protocol.
                if u.rtype == RecordType::CNAME || u.rtype == RecordType::SOA {
                    owner.remove_type(u.rtype);
                } else if u.rtype == RecordType(11) {
                    owner.remove_matching(u.rtype, |r| wks_endpoint(r) == wks_endpoint(u));
                }
                owner.add(u.clone());
            }
            Change::DeleteName(name) => {
                let at_apex = name.eq_ignore_case(apex);
                records.owner(name).retain_types(|rtype| {
                    at_apex && (rtype == RecordType::SOA || rtype == RecordType::NS)
                });
            }
            Change::DeleteRrset(name, rtype) => {
                if name.eq_ignore_case(apex)
                    && (rtype == RecordType::SOA || rtype == RecordType::NS)
                {
                    return;
                }
                records.owner(name).remove_type(rtype);
            }
            Change::DeleteRr(u) => {
                if u.rtype == RecordType::SOA {
                    return;
                }
                let owner = records.owner(&u.name);
                // RFC 2136 keeps the apex's last NS.
                if u.rtype == RecordType::NS
                    && u.name.eq_ignore_case(apex)
                    && !owner.has_other_record(u)
                {
                    return;
                }
                owner.remove(u);
            }
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/authority/update.rs"]
mod tests;
