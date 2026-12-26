//! Management API: authoritative zones and their records.

use super::*;
use crate::native::config::qtype_numbers;
use crate::zones::{
    apply_zone_mutation, apply_zone_mutation_locked, ensure_zone_file_unchanged, remove_zones,
    resolve_zone_name, zone_api_target, zone_delete_target, zone_record_json, zone_record_value,
    zone_records_without_closing_soa,
};
use onetdns_dnssec::sign::ZoneSigner;

/// In origin order: the store keeps none, and the dashboard lists zones as given.
fn zones_json(store: &onetdns_authority::ZoneStore) -> String {
    let mut zones: Vec<(String, &onetdns_authority::Zone)> = store
        .zones()
        .map(|zone| (zone.origin().to_ascii_lower(), zone))
        .collect();
    zones.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let items: Vec<String> = zones
        .iter()
        .map(|(origin, zone)| {
            let records: Vec<String> = zone_records_without_closing_soa(zone)
                .iter()
                .map(zone_record_json)
                .collect();
            format!(
                "{{\"origin\":{},\"serial\":{},\"records\":{},\"record_items\":[{}]}}",
                onetdns_core::json::escape(origin),
                zone.soa().serial,
                zone.axfr_records().len().saturating_sub(2),
                records.join(",")
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

impl ControlDeps {
    pub(super) fn zones_list(&self) -> String {
        zones_json(&self.zones.store.load())
    }

    pub(super) fn zone_get(&self, origin: &str) -> Result<String, String> {
        let name = onetdns_proto::Name::from_str(origin)
            .map_err(|_| format!("Invalid DNS zone name: {origin}"))?;
        let store = self.zones.store.load();
        let zone = store
            .zone_exact(&name)
            .ok_or_else(|| format!("DNS zone not found: {origin}"))?;
        let records: Vec<String> = zone_records_without_closing_soa(zone)
            .iter()
            .map(zone_record_json)
            .collect();
        Ok(format!(
            "{{\"origin\":{},\"serial\":{},\"record_count\":{},\"records\":[{}]}}",
            onetdns_core::json::escape(&zone.origin().to_ascii_lower()),
            zone.soa().serial,
            records.len(),
            records.join(",")
        ))
    }

    /// Replaces the whole zone.
    pub(super) fn zone_put(&self, origin: &str, text: &str) -> Result<String, String> {
        let current_cfg = self.runtime_cfg.load();
        let target = zone_api_target(&current_cfg, &self.zones.store.load(), origin, "modify")?;
        let key = target.key.clone();
        let zone = onetdns_authority::parse_zone(text, origin)
            .map_err(|e| format!("Invalid DNS zone data: {e}"))?;

        let path = target.path.clone();
        let applied = apply_zone_mutation(
            &self.zones.store,
            zone,
            &self.zones.signers.load(),
            &self.zones.journal,
            path.as_deref(),
            &self.zones.notify,
            "zone save",
        )?;
        onetdns_core::info!(event = "authority.zone_saved", origin = %key, serial = applied.serial, persisted = applied.persisted, "Saved DNS zone");
        Ok(format!(
            "{{\"origin\":\"{}\",\"serial\":{},\"records\":{},\"persisted\":{},\"signed\":{},\"served\":{}}}",
            applied.origin,
            applied.serial,
            applied.records,
            applied.persisted,
            applied.signed,
            current_cfg.has_zone_sources()
        ))
    }

    /// Removes the zone file too.
    pub(super) fn zone_delete(&self, origin: &str) -> Result<String, String> {
        let current_cfg = self.runtime_cfg.load();
        let target = zone_delete_target(&current_cfg, &self.zones.store.load(), origin)?;
        let key = target.key.clone();
        let name = onetdns_proto::Name::from_str(origin)
            .map_err(|_| format!("Invalid DNS zone name: {origin}"))?;
        let mut journals = self.zones.journal.lock().unwrap_or_else(|e| e.into_inner());
        let store = self.zones.store.load();
        let Some(zone) = store.zone_exact(&name) else {
            return Err(format!("DNS zone not found: {origin}"));
        };
        let path = target.path.clone();
        let mut file_removed = false;
        if let Some(p) = path {
            ensure_zone_file_unchanged(&p, Some(zone))?;
            if p.exists() {
                std::fs::remove_file(&p).map_err(|e| {
                    format!("Could not delete the DNS zone file ({}): {e}", p.display())
                })?;
                file_removed = true;
            }
        }
        remove_zones(
            &self.zones.store,
            &mut journals,
            std::slice::from_ref(&name),
        );
        onetdns_core::info!(event = "authority.zone_deleted", origin = %key, file_removed, "Deleted DNS zone");
        Ok(format!(
            "{{\"deleted\":true,\"file_removed\":{file_removed}}}"
        ))
    }

    pub(super) fn zone_record_add(&self, origin: &str, body: &str) -> Result<String, String> {
        let current_cfg = self.runtime_cfg.load();
        let target = zone_api_target(&current_cfg, &self.zones.store.load(), origin, "modify")?;
        let name = onetdns_proto::Name::from_str(origin)
            .map_err(|_| format!("Invalid DNS zone name: {origin}"))?;
        let line = body.trim();
        if line.is_empty() {
            return Err("DNS record text is empty".to_string());
        }
        let mut journals = self.zones.journal.lock().unwrap_or_else(|e| e.into_inner());
        let current = {
            let store = self.zones.store.load();
            let zone = store
                .zone_exact(&name)
                .ok_or_else(|| format!("DNS zone not found: {origin}"))?;
            zone.to_master_file()
        };
        let zone = onetdns_authority::parse_zone(&format!("{current}\n{line}\n"), origin)
            .map_err(|e| format!("Invalid DNS record: {e}"))?;
        let path = target.path.clone();
        let applied = apply_zone_mutation_locked(
            &self.zones.store,
            zone,
            &self.zones.signers.load(),
            &mut journals,
            path.as_deref(),
            &self.zones.notify,
            "record add",
        )?;
        onetdns_core::info!(event = "authority.record_added", origin = %applied.origin, serial = applied.serial, "Added DNS record");
        Ok(format!(
            "{{\"origin\":\"{}\",\"serial\":{},\"records\":{},\"persisted\":{},\"signed\":{}}}",
            applied.origin, applied.serial, applied.records, applied.persisted, applied.signed
        ))
    }

    /// Removes records matching the name and type.
    pub(super) fn zone_record_delete(&self, origin: &str, body: &str) -> Result<String, String> {
        let current_cfg = self.runtime_cfg.load();
        let target = zone_api_target(&current_cfg, &self.zones.store.load(), origin, "modify")?;
        let name = onetdns_proto::Name::from_str(origin)
            .map_err(|_| format!("Invalid DNS zone name: {origin}"))?;
        let j = onetdns_core::json::parse(body).unwrap_or(onetdns_core::json::Json::Null);
        let rname_s = j
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or("`name` is required".to_string())?;
        let rtype_s = j
            .get("type")
            .and_then(|v| v.as_str())
            .ok_or("`type` is required".to_string())?;

        let rvalue = j
            .get("value")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let rtype_num = *qtype_numbers(&[rtype_s.to_string()])
            .first()
            .ok_or_else(|| format!("Unsupported DNS record type: {rtype_s}"))?;
        if rtype_num == 6 {
            return Err("The SOA record cannot be deleted".to_string());
        }
        let rtype = onetdns_proto::RecordType(rtype_num);
        let rname = resolve_zone_name(rname_s, origin)
            .ok_or_else(|| format!("Invalid DNS name: {rname_s}"))?;
        let mut journals = self.zones.journal.lock().unwrap_or_else(|e| e.into_inner());
        let mut recs = {
            let store = self.zones.store.load();
            let zone = store
                .zone_exact(&name)
                .ok_or_else(|| format!("DNS zone not found: {origin}"))?;
            zone.axfr_records()
        };
        recs.pop();
        let before = recs.len();
        recs.retain(|record| {
            let same_owner = record.name.eq_ignore_case(&rname);
            let same_type = record.rtype == rtype;
            let same_value = rvalue
                .map(|expected| zone_record_value(record) == expected)
                .unwrap_or(true);
            !(same_owner && same_type && same_value)
        });
        let removed = before - recs.len();
        if removed == 0 {
            return Err(format!("No matching DNS record: {rname_s} {rtype_s}"));
        }
        let zone = onetdns_authority::Zone::from_records(recs)
            .map_err(|e| format!("Could not rebuild the DNS zone: {e}"))?;
        let path = target.path.clone();
        let applied = apply_zone_mutation_locked(
            &self.zones.store,
            zone,
            &self.zones.signers.load(),
            &mut journals,
            path.as_deref(),
            &self.zones.notify,
            "record delete",
        )?;
        onetdns_core::info!(event = "authority.record_deleted", origin = %applied.origin, removed, serial = applied.serial, "Deleted DNS record");
        Ok(format!(
            "{{\"deleted\":{removed},\"origin\":{},\"serial\":{},\"persisted\":{}}}",
            onetdns_core::json::escape(&applied.origin.to_string()),
            applied.serial,
            applied.persisted
        ))
    }

    /// Signing keys and DS records.
    pub(super) fn zone_dnssec(&self, origin: &str) -> Result<String, String> {
        let name = onetdns_proto::Name::from_str(origin)
            .map_err(|_| format!("Invalid DNS zone name: {origin}"))?;
        let signers = self.zones.signers.load();
        let signer = signers
            .iter()
            .find(|(o, _)| o.eq_ignore_case(&name))
            .map(|(_, ctx)| &*ctx.signer);
        Ok(dnssec_json(&name, signer))
    }
}

/// Every DNSKEY the zone publishes, a key published ahead of a rollover with `signing` false, and
/// the DS for the parent.
fn dnssec_json(origin: &onetdns_proto::Name, signer: Option<&ZoneSigner>) -> String {
    let origin = onetdns_core::json::escape(&origin.to_ascii_lower());
    let Some(signer) = signer else {
        return format!("{{\"origin\":{origin},\"signed\":false,\"dnskeys\":[],\"ds\":null}}");
    };
    let split = signer.is_split();
    let signing = [Some(signer.dnskey()), signer.ksk_dnskey()];
    let keys: Vec<String> = signer
        .dnskeys()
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
                signing.iter().flatten().any(|active| active == key),
            )
        })
        .collect();
    let ds = match signer.ds() {
        Some(ds) => format!(
            "{{\"key_tag\":{},\"algorithm\":{},\"digest_type\":{},\"digest\":\"{}\"}}",
            ds.key_tag,
            ds.algorithm,
            ds.digest_type,
            onetdns_core::to_hex(&ds.digest)
        ),
        None => "null".to_string(),
    };
    format!(
        "{{\"origin\":{origin},\"signed\":true,\"dnskeys\":[{}],\"ds\":{ds}}}",
        keys.join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_zone_list_is_in_origin_order() {
        let origins: Vec<String> = (0..20).map(|index| format!("z{index:02}.test")).collect();
        let store: onetdns_authority::ZoneStore = origins
            .iter()
            .map(|origin| {
                onetdns_authority::parse_zone(
                    &format!(
                        "$ORIGIN {origin}.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n"
                    ),
                    origin,
                )
                .unwrap()
            })
            .collect();
        let listed = zones_json(&store);
        let positions: Vec<usize> = origins
            .iter()
            .map(|origin| listed.find(&format!("\"origin\":\"{origin}\"")).unwrap())
            .collect();
        assert!(
            positions.windows(2).all(|pair| pair[0] < pair[1]),
            "영역 목록이 이름순이 아닙니다: {listed}"
        );
    }

    #[test]
    fn the_dnssec_status_lists_a_key_published_for_a_rollover() {
        let origin = onetdns_proto::Name::from_str("signed.test").unwrap();
        let next = ZoneSigner::generate_split(origin.clone(), [32; 32], [33; 32]).dnskey();
        let signer = ZoneSigner::generate_split(origin.clone(), [30; 32], [31; 32])
            .with_published_keys(vec![next.clone()]);
        let status = onetdns_core::json::parse(&dnssec_json(&origin, Some(&signer))).unwrap();
        let keys: Vec<(u16, String, bool)> = status
            .get("dnskeys")
            .and_then(|keys| keys.as_array())
            .unwrap()
            .iter()
            .map(|key| {
                (
                    u16::try_from(key.get("key_tag").and_then(|v| v.as_u64()).unwrap()).unwrap(),
                    key.get("role")
                        .and_then(|v| v.as_str())
                        .unwrap()
                        .to_string(),
                    key.get("signing").and_then(|v| v.as_bool()).unwrap(),
                )
            })
            .collect();
        assert_eq!(
            keys,
            [
                (signer.dnskey().key_tag(), "ZSK".to_string(), true),
                (
                    signer.ksk_dnskey().unwrap().key_tag(),
                    "KSK".to_string(),
                    true
                ),
                (next.key_tag(), "ZSK".to_string(), false),
            ],
            "키를 바꾸려고 미리 게시한 DNSKEY 가 상태에서 빠졌습니다"
        );
    }
}
