//! Catalog zones (RFC 9432): the one this server publishes, and the members of one it follows.

use onetdns_core::unix_now;
use onetdns_proto::{Name, RData, Record};

/// The zones the catalog lists, as the PTR targets at its member nodes `<id>.zones.<catalog>`:
/// lowercase, sorted, without duplicates. A PTR further down is a member property such as `coo`,
/// whose target is another catalog. RFC 9432 calls a catalog with two PTRs at one member node
/// broken and forbids using it.
pub(crate) fn catalog_members(records: &[Record], catalog: &Name) -> Result<Vec<Name>, String> {
    let node_labels = catalog.num_labels() + 2;
    let mut nodes: Vec<(Name, Name)> = records
        .iter()
        .filter_map(|record| match &record.rdata {
            RData::Ptr(member)
                if record.name.num_labels() == node_labels
                    && record.name.ends_with_ignore_case(catalog)
                    && record
                        .name
                        .labels()
                        .nth(1)
                        .is_some_and(|label| label.eq_ignore_ascii_case(b"zones")) =>
            {
                Some((
                    record.name.to_ascii_lower_name().into_owned(),
                    member.to_ascii_lower_name().into_owned(),
                ))
            }
            _ => None,
        })
        .collect();
    nodes.sort();
    nodes.dedup();
    if let Some(pair) = nodes.windows(2).find(|pair| pair[0].0 == pair[1].0) {
        return Err(format!(
            "The catalog member node {} has more than one PTR record",
            pair[0].0.to_ascii_lower()
        ));
    }
    let mut members: Vec<Name> = nodes.into_iter().map(|(_, member)| member).collect();
    members.sort();
    members.dedup();
    Ok(members)
}

/// The catalog zone this server publishes as `catalog`, listing every other zone in `store`. None
/// when it cannot be built.
pub(super) fn catalog_zone(
    store: &onetdns_authority::ZoneStore,
    catalog: &str,
) -> Option<onetdns_authority::Zone> {
    let Ok(origin) = Name::from_str(catalog) else {
        onetdns_core::error!(event = "authority.catalog_name_invalid", catalog = %catalog, "Invalid catalog zone name");
        return None;
    };
    let members: Vec<Name> = store
        .zones()
        .iter()
        .map(|zone| zone.origin().to_ascii_lower_name().into_owned())
        .filter(|member| !member.eq_ignore_case(&origin))
        .collect();
    match build_catalog_zone(&origin, &members, catalog_serial(unix_now())) {
        Ok(zone) => {
            onetdns_core::info!(event = "authority.catalog_published", catalog = %catalog, members = members.len(), "Published catalog DNS zone");
            Some(zone)
        }
        Err(error) => {
            onetdns_core::error!(event = "authority.catalog_build_failed", catalog = %catalog, %error, "Could not build the catalog DNS zone");
            None
        }
    }
}

/// Must not change between builds: a consumer resets a member whose ID changes. Zero keys and the
/// 0xff terminator keep the IDs earlier releases published.
fn catalog_member_id(member: &Name) -> String {
    let mut h = onetdns_security::siphash::SipHasher13::new_with_keys(0, 0);
    h.write(member.to_ascii_lower().as_bytes());
    h.write(&[0xff]);
    format!("m{:016x}", h.finish())
}

/// The catalog is rebuilt with every zone store rebuild. With an unchanged serial, consumers
/// checking only the SOA would not fetch new members, so the serial comes from the clock and keeps
/// rising.
fn catalog_serial(now: u64) -> u32 {
    (now & u64::from(u32::MAX)) as u32
}

fn build_catalog_zone(
    origin: &Name,
    members: &[Name],
    serial: u32,
) -> Result<onetdns_authority::Zone, String> {
    use onetdns_proto::Soa;
    let apex = origin.to_ascii_lower();
    let mut recs = vec![
        Record::new(
            origin.clone(),
            3600,
            RData::soa(Soa {
                mname: origin.clone(),
                rname: origin.clone(),
                serial,
                refresh: 3600,
                retry: 600,
                expire: 604_800,
                minimum: 0,
            }),
        ),
        Record::new(
            origin.clone(),
            3600,
            RData::Ns(Name::from_str("invalid.").map_err(|_| "NS")?),
        ),
        Record::new(
            Name::from_str(&format!("version.{apex}")).map_err(|_| "version name")?,
            0,
            RData::Txt(vec![b"2".to_vec()]),
        ),
    ];
    for member in members {
        let id = catalog_member_id(member);
        let owner = Name::from_str(&format!("{id}.zones.{apex}")).map_err(|_| "member name")?;
        recs.push(Record::new(owner, 0, RData::Ptr(member.clone())));
    }
    onetdns_authority::Zone::from_records(recs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zones::testing::tiny_zone;

    fn n(text: &str) -> Name {
        Name::from_str(text).unwrap()
    }

    /// In the order `catalog_members` promises.
    fn sorted(texts: &[&str]) -> Vec<Name> {
        let mut names: Vec<Name> = texts.iter().map(|text| n(text)).collect();
        names.sort();
        names
    }

    fn ptr(owner: &str, target: &str) -> Record {
        Record::new(n(owner), 0, RData::Ptr(n(target)))
    }

    #[test]
    /// Values earlier releases published; a consumer resets every member whose ID changes.
    fn catalog_member_ids_are_pinned() {
        assert_eq!(catalog_member_id(&n("example.com.")), "m48f6f9c480b4e2ac");
        assert_eq!(catalog_member_id(&n("Example.COM")), "m48f6f9c480b4e2ac");
        assert_eq!(catalog_member_id(&n("a.example.")), "m510e234a2f16be7d");
        assert_eq!(catalog_member_id(&n("b.test.")), "mf13a2f9fee1ce3c8");
        assert_eq!(
            catalog_member_id(&n("zone-1.internal.")),
            "m102f777cd2f94aad"
        );
    }

    #[test]
    /// A label holding a dot makes a different zone; read as text, it would bring in the other one.
    fn catalog_producer_consumer_roundtrip() {
        let origin = n("catalog.example");
        let members = sorted(&["a.example", "b.test", r"a\.b.test", "a.b.test"]);
        let zone = build_catalog_zone(&origin, &members, 1).unwrap();
        let recs = zone.axfr_records();
        assert_eq!(catalog_members(&recs, &origin), Ok(members));

        assert!(recs.iter().any(|r| {
            r.name.to_ascii_lower() == "version.catalog.example"
                && matches!(&r.rdata, RData::Txt(t) if t == &vec![b"2".to_vec()])
        }));
    }

    #[test]
    /// A zone named like the catalog is not its own member.
    fn the_published_catalog_lists_every_other_zone() {
        let mut store = onetdns_authority::ZoneStore::new();
        for origin in ["b.test", "a.test", "catalog.test"] {
            store.add(tiny_zone(origin, 1));
        }
        let catalog = catalog_zone(&store, "Catalog.Test.").unwrap();
        assert_eq!(
            catalog_members(&catalog.axfr_records(), &n("catalog.test")),
            Ok(sorted(&["a.test", "b.test"]))
        );
    }

    #[test]
    fn catalog_members_extracts_ptr_under_zones() {
        let recs = vec![
            ptr("a1.zones.catalog.example", "Alpha.TEST"),
            ptr("b2.zones.catalog.example", "beta.test"),
            ptr("other.catalog.example", "nope.test"),
            ptr("evilzones.catalog.example", "suffix-bypass.test"),
            ptr("zones.catalog.example", "not-a-node.test"),
            ptr("coo.a1.zones.catalog.example", "next.catalog.test"),
        ];
        assert_eq!(
            catalog_members(&recs, &n("CATALOG.EXAMPLE.")),
            Ok(sorted(&["alpha.test", "beta.test"]))
        );
    }

    #[test]
    /// RFC 9432 forbids using such a catalog; picking one of the PTRs would guess at the zone.
    fn a_member_node_with_two_ptrs_breaks_the_catalog() {
        let recs = vec![
            ptr("a1.zones.catalog.example", "alpha.test"),
            ptr("A1.zones.catalog.example", "other.test"),
        ];
        assert!(catalog_members(&recs, &n("catalog.example")).is_err());
    }
}
