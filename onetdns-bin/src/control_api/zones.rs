//! Management API: authoritative zones and their records.

use onetdns_authority::{Zone, ZoneStore};
use onetdns_control::ChangeError;
use onetdns_core::json::{self, Json};
use onetdns_dnssec::{validate_rrset_in_zone, Dnskey, Ds, Rrsig};
use onetdns_proto::{Name, Record, RecordType};

use super::ControlDeps;
use crate::zones::{zone_record_json, zone_records_without_closing_soa, Keeper, ZoneApplyResult};

/// In origin order: the store keeps none, and the dashboard lists zones as given.
fn zones_json(store: &ZoneStore) -> String {
    let mut zones: Vec<(String, &Zone)> = store
        .zones()
        .map(|zone| (zone.origin().to_ascii_lower(), zone))
        .collect();
    zones.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let items: Vec<String> = zones
        .iter()
        .map(|(origin, zone)| {
            let records = record_items(zone);
            format!(
                "{{\"origin\":{},\"source\":\"{}\",\"serial\":{},\"records\":{},\"record_items\":[{}]}}",
                json::escape(origin),
                Keeper::of(zone).name(),
                zone.soa().serial,
                records.len().saturating_sub(1),
                records.join(",")
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

/// Every record as JSON, the SOA first.
fn record_items(zone: &Zone) -> Vec<String> {
    zone_records_without_closing_soa(zone)
        .iter()
        .map(zone_record_json)
        .collect()
}

fn zone_at<'s>(store: &'s ZoneStore, origin: &str) -> Result<&'s Zone, String> {
    let name = Name::from_str(origin).map_err(|_| format!("Invalid DNS zone name: {origin}"))?;
    store
        .zone_exact(&name)
        .ok_or_else(|| format!("DNS zone not found: {origin}"))
}

/// The fields every answer to a zone change has.
fn applied_fields(applied: &ZoneApplyResult) -> String {
    format!(
        "\"origin\":{},\"serial\":{},\"records\":{},\"changed\":{},\"persisted\":{},\"signed\":{}",
        json::escape(&applied.origin),
        applied.serial,
        applied.records,
        applied.changed,
        applied.persisted,
        applied.signed
    )
}

/// The owner, type and value a record delete names. A value that is not text is an error: left out,
/// it would have every record of the type deleted.
fn named_record(body: &Json) -> Result<(&str, &str, Option<&str>), ChangeError> {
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
    pub(super) fn zones_list(&self) -> String {
        zones_json(&self.zones.store.load())
    }

    pub(super) fn zone_get(&self, origin: &str) -> Result<String, String> {
        let store = self.zones.store.load();
        let zone = zone_at(&store, origin)?;
        let records = record_items(zone);
        Ok(format!(
            "{{\"origin\":{},\"source\":\"{}\",\"serial\":{},\"record_count\":{},\"records\":[{}]}}",
            json::escape(&zone.origin().to_ascii_lower()),
            Keeper::of(zone).name(),
            zone.soa().serial,
            records.len(),
            records.join(",")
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
        let body =
            json::parse(body).map_err(|error| format!("Invalid JSON request body: {error}"))?;
        let (owner, rtype, value) = named_record(&body)?;
        let (deleted, applied) =
            self.zones
                .delete_records(&self.runtime_cfg, origin, owner, rtype, value)?;
        Ok(format!(
            "{{\"deleted\":{deleted},\"origin\":{},\"serial\":{},\"persisted\":{}}}",
            json::escape(&applied.origin),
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

/// What the zone shows validators: every DNSKEY it publishes, a key published ahead of a rollover
/// with `signing` false, whether the signatures over its SOA and DNSKEY records verify now, and the
/// DS for the parent. `managed` when this server signs it.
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
        json::escape(&origin.to_ascii_lower()),
        keys.iter().any(|key| signs(&key)),
        verifies(&key_records) && verifies(&[zone.soa_record()]),
        items.join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_dnssec::sign::{sign_zone_with, DenialMode, ZoneSigner};

    fn parsed(origin: &str) -> Zone {
        onetdns_authority::parse_zone(
            "@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n",
            origin,
        )
        .unwrap()
    }

    #[test]
    fn the_zone_list_is_in_origin_order() {
        let origins: Vec<String> = (0..20).map(|index| format!("z{index:02}.test")).collect();
        let store: ZoneStore = origins.iter().map(|origin| parsed(origin)).collect();
        let listed = zones_json(&store);
        let positions: Vec<usize> = origins
            .iter()
            .map(|origin| listed.find(&format!("\"origin\":\"{origin}\"")).unwrap())
            .collect();
        assert!(
            positions.windows(2).all(|pair| pair[0] < pair[1]),
            "영역 목록이 이름순이 아닙니다: {listed}"
        );
        let listed = json::parse(&listed).unwrap();
        let first = &listed.as_array().unwrap()[0];
        assert_eq!(first.get("records").and_then(Json::as_u64), Some(2));
        assert_eq!(first.get("source").and_then(Json::as_str), Some("memory"));
    }

    #[test]
    fn a_record_delete_does_not_widen_for_a_value_it_cannot_read() {
        let named = |body: &str| {
            let body = json::parse(body).unwrap();
            named_record(&body)
                .map(|(owner, rtype, value)| format!("{owner} {rtype} {value:?}"))
                .ok()
        };
        assert_eq!(
            named(r#"{"name":"www","type":"A"}"#).as_deref(),
            Some("www A None")
        );
        assert_eq!(
            named(r#"{"name":"www","type":"A","value":""}"#).as_deref(),
            Some("www A Some(\"\")"),
            "빈 값은 값을 주지 않은 것과 다릅니다"
        );
        assert_eq!(named(r#"{"name":"www","type":"A","value":1}"#), None);
        assert_eq!(named(r#"{"type":"A"}"#), None);
    }

    /// `origin` signed by `signer` `seconds_ago`.
    fn signed(origin: &str, signer: &ZoneSigner, seconds_ago: u64) -> Zone {
        Zone::from_records(sign_zone_with(
            &zone_records_without_closing_soa(&parsed(origin)),
            signer,
            onetdns_core::unix_now() - seconds_ago,
            &DenialMode::Nsec,
        ))
        .unwrap()
    }

    #[test]
    fn the_dnssec_status_lists_a_key_published_for_a_rollover() {
        let origin = Name::from_str("signed.test").unwrap();
        let next = ZoneSigner::generate_split(origin.clone(), [32; 32], [33; 32]).dnskey();
        let signer = ZoneSigner::generate_split(origin, [30; 32], [31; 32])
            .with_published_keys(vec![next.clone()]);
        let status = json::parse(&dnssec_json(&signed("signed.test", &signer, 0), true)).unwrap();
        let mut keys: Vec<(u64, String, bool)> = status
            .get("dnskeys")
            .and_then(Json::as_array)
            .unwrap()
            .iter()
            .map(|key| {
                (
                    key.get("key_tag").and_then(Json::as_u64).unwrap(),
                    key.get("role").and_then(Json::as_str).unwrap().to_string(),
                    key.get("signing").and_then(Json::as_bool).unwrap(),
                )
            })
            .collect();
        keys.sort();
        let mut expected = [
            (signer.dnskey().key_tag().into(), "ZSK".to_string(), true),
            (
                signer.ksk_dnskey().unwrap().key_tag().into(),
                "KSK".to_string(),
                true,
            ),
            (next.key_tag().into(), "ZSK".to_string(), false),
        ];
        expected.sort();
        assert_eq!(
            keys, expected,
            "키를 바꾸려고 미리 게시한 DNSKEY 가 상태에서 빠졌습니다"
        );
    }

    #[test]
    /// The status describes the zone served, whoever signed it.
    fn the_dnssec_status_shows_a_zone_signed_elsewhere() {
        let signer = ZoneSigner::generate(Name::from_str("ext.test").unwrap(), [4; 32]);
        let status = |zone: &Zone| {
            let status = json::parse(&dnssec_json(zone, false)).unwrap();
            let flag = |key: &str| status.get(key).and_then(Json::as_bool).unwrap();
            let ds = status
                .get("ds")
                .and_then(|ds| ds.get("digest"))
                .and_then(Json::as_str)
                .map(str::to_string);
            (flag("signed"), flag("managed"), flag("valid"), ds)
        };
        let ds = Some(onetdns_core::to_hex(&signer.ds().unwrap().digest));
        assert_eq!(
            status(&signed("ext.test", &signer, 0)),
            (true, false, true, ds.clone())
        );
        assert_eq!(
            status(&signed("ext.test", &signer, 30 * 86_400)),
            (true, false, false, ds),
            "기한이 지난 서명을 유효하다고 했습니다"
        );
        assert_eq!(status(&parsed("ext.test")), (false, false, false, None));
    }
}
