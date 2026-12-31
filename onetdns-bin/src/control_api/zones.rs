use std::fmt::{self, Write};

use onetdns_authority::{Zone, ZoneStore};
use onetdns_control::ChangeError;
use onetdns_core::json::{array, escape, parse, Json};
use onetdns_dnssec::{validate_rrset_in_zone, Dnskey, Ds, Rrsig};
use onetdns_proto::{Name, Record, RecordType};

use super::ControlDeps;
use crate::zones::{write_zone_record, Keeper, ZoneApplyResult};

/// By origin: the store keeps no order.
fn write_zones(store: &ZoneStore, out: &mut dyn Write) -> fmt::Result {
    let mut zones: Vec<(String, &Zone)> = store
        .zones()
        .map(|zone| (zone.origin().to_ascii_lower(), zone))
        .collect();
    zones.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let zones = array(&zones, |(origin, zone), out| {
        write!(
            out,
            "{{\"origin\":{},\"source\":\"{}\",\"serial\":{},\"records\":{},\"record_items\":{}}}",
            escape(origin),
            Keeper::of(zone).name(),
            zone.soa().serial,
            zone.record_count().saturating_sub(1),
            Records(zone)
        )
    });
    write!(out, "{zones}")
}

struct Records<'a>(&'a Zone);

impl fmt::Display for Records<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let zone = self.0;
        out.write_char('[')?;
        for (at, record) in zone.axfr().take(zone.record_count()).enumerate() {
            if at > 0 {
                out.write_char(',')?;
            }
            write_zone_record(&record, out)?;
        }
        out.write_char(']')
    }
}

fn zone_at<'s>(store: &'s ZoneStore, origin: &str) -> Result<&'s Zone, String> {
    let name = Name::from_str(origin).map_err(|_| format!("Invalid DNS zone name: {origin}"))?;
    store
        .zone_exact(&name)
        .ok_or_else(|| format!("DNS zone not found: {origin}"))
}

fn applied_fields(applied: &ZoneApplyResult) -> String {
    format!(
        "\"origin\":{},\"serial\":{},\"records\":{},\"changed\":{},\"persisted\":{},\"signed\":{}",
        escape(applied.origin.to_ascii_lower()),
        applied.serial,
        applied.records,
        applied.changed,
        applied.persisted,
        applied.signed
    )
}

/// Left out, a value that is not text would delete every record of the type.
fn named_record<'a>(
    body: &'a Json<'_>,
) -> Result<(&'a str, &'a str, Option<&'a str>), ChangeError> {
    let text = |key: &str| body.get(key).and_then(Json::as_str);
    let value = match body.get("value") {
        None | Some(Json::Null) => None,
        Some(value) => Some(value.as_str().ok_or("`value` must be text")?),
    };
    Ok((
        text("name").ok_or("`name` is required")?,
        text("type").ok_or("`type` is required")?,
        value,
    ))
}

impl ControlDeps {
    pub(super) fn zones_list(&self, out: &mut dyn Write) -> fmt::Result {
        write_zones(&self.zones.store.load(), out)
    }

    pub(super) fn zone_get(
        &self,
        origin: &str,
        out: &mut dyn Write,
    ) -> Result<fmt::Result, String> {
        let store = self.zones.store.load();
        let zone = zone_at(&store, origin)?;
        Ok(write!(
            out,
            "{{\"origin\":{},\"source\":\"{}\",\"serial\":{},\"record_count\":{},\"records\":{}}}",
            escape(zone.origin().to_ascii_lower()),
            Keeper::of(zone).name(),
            zone.soa().serial,
            zone.record_count(),
            Records(zone)
        ))
    }

    pub(super) fn zone_put(
        &self,
        origin: &str,
        text: &str,
        only_new: bool,
    ) -> Result<String, ChangeError> {
        let applied = self.zones.put(&self.runtime_cfg, origin, text, only_new)?;
        Ok(format!(
            "{{{},\"served\":{}}}",
            applied_fields(&applied),
            self.runtime_cfg.load().has_zone_sources()
        ))
    }

    pub(super) fn zone_delete(&self, origin: &str) -> Result<String, ChangeError> {
        let file_removed = self.zones.delete(&self.runtime_cfg, origin)?;
        Ok(format!(
            "{{\"deleted\":true,\"file_removed\":{file_removed}}}"
        ))
    }

    pub(super) fn zone_record_add(&self, origin: &str, text: &str) -> Result<String, ChangeError> {
        let applied = self.zones.add_records(&self.runtime_cfg, origin, text)?;
        Ok(format!("{{{}}}", applied_fields(&applied)))
    }

    pub(super) fn zone_record_delete(
        &self,
        origin: &str,
        body: &str,
    ) -> Result<String, ChangeError> {
        let body = parse(body).map_err(|error| format!("Invalid JSON request body: {error}"))?;
        let (owner, rtype, value) = named_record(&body)?;
        let (deleted, applied) =
            self.zones
                .delete_records(&self.runtime_cfg, origin, owner, rtype, value)?;
        Ok(format!(
            "{{\"deleted\":{deleted},\"origin\":{},\"serial\":{},\"persisted\":{}}}",
            escape(applied.origin.to_ascii_lower()),
            applied.serial,
            applied.persisted
        ))
    }

    pub(super) fn zone_dnssec(&self, origin: &str) -> Result<String, String> {
        let store = self.zones.store.load();
        let zone = zone_at(&store, origin)?;
        Ok(dnssec_json(zone, self.zones.signer_of(zone).is_some()))
    }
}

fn dnssec_json(zone: &Zone, managed: bool) -> String {
    let origin = zone.origin();
    let at_apex = |rtype| zone.query(origin, rtype).answers;
    let key_records = at_apex(RecordType::DNSKEY);
    let keys: Vec<Dnskey> = key_records.iter().filter_map(Dnskey::from_record).collect();
    let signatures: Vec<Rrsig> = at_apex(RecordType::RRSIG)
        .iter()
        .filter_map(Rrsig::from_record)
        .collect();
    let signs = |key: &&Dnskey| {
        signatures.iter().any(|signature| {
            signature.key_tag == key.key_tag() && signature.algorithm == key.algorithm
        })
    };
    let split = keys.iter().filter(signs).any(|key| !key.is_sep());
    let items: Vec<String> = keys
        .iter()
        .map(|key| {
            let role = match (key.is_sep(), split) {
                (false, _) => "ZSK",
                (true, true) => "KSK",
                (true, false) => "CSK",
            };
            format!(
                "{{\"key_tag\":{},\"flags\":{},\"algorithm\":{},\"role\":\"{role}\",\
                 \"signing\":{}}}",
                key.key_tag(),
                key.flags,
                key.algorithm,
                signs(&key),
            )
        })
        .collect();
    let ds = keys
        .iter()
        .filter(signs)
        .find(|key| key.is_sep())
        .and_then(|key| Ds::from_dnskey(key, origin, 2))
        .map_or("null".to_string(), |ds| {
            format!(
                "{{\"key_tag\":{},\"algorithm\":{},\"digest_type\":{},\"digest\":\"{}\"}}",
                ds.key_tag,
                ds.algorithm,
                ds.digest_type,
                onetdns_core::to_hex(&ds.digest)
            )
        });
    let now = onetdns_core::unix_now() as u32;
    let verifies =
        |rrset: &[Record]| validate_rrset_in_zone(rrset, &signatures, &keys, origin, now).is_ok();
    format!(
        "{{\"origin\":{},\"signed\":{},\"managed\":{managed},\"valid\":{},\"dnskeys\":[{}],\"ds\":{ds}}}",
        escape(origin.to_ascii_lower()),
        keys.iter().any(|key| signs(&key)),
        verifies(&key_records) && verifies(&[zone.soa_record()]),
        items.join(",")
    )
}

#[cfg(test)]
#[path = "../../tests/unit/control_api/zones.rs"]
mod tests;
