//! Catalog zones (RFC 9432): the one this server publishes, and the members of one it follows.

pub(crate) fn catalog_members(records: &[onetdns_proto::Record], catalog: &str) -> Vec<String> {
    let catalog = catalog.trim_end_matches('.').to_ascii_lowercase();
    let zones_suffix = format!(".zones.{catalog}");
    let mut out = Vec::new();
    for r in records {
        if let onetdns_proto::RData::Ptr(member) = &r.rdata {
            let owner = r.name.to_ascii_lower();
            if owner.ends_with(&zones_suffix) {
                out.push(member.to_ascii_lower());
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Must not change between builds: a consumer resets a member whose ID changes. Zero keys and the
/// 0xff terminator keep the IDs earlier releases published.
fn catalog_member_id(member: &str) -> String {
    let mut h = onetdns_security::siphash::SipHasher13::new_with_keys(0, 0);
    h.write(member.trim_end_matches('.').to_ascii_lowercase().as_bytes());
    h.write(&[0xff]);
    format!("m{:016x}", h.finish())
}

/// The catalog is rebuilt with every zone store rebuild. With an unchanged serial, consumers
/// checking only the SOA would not fetch new members, so the serial comes from the clock and keeps
/// rising.
pub(crate) fn catalog_serial(now: u64) -> u32 {
    (now & u64::from(u32::MAX)) as u32
}

pub(super) fn build_catalog_zone(
    origin: &onetdns_proto::Name,
    members: &[String],
    serial: u32,
) -> Result<onetdns_authority::Zone, String> {
    use onetdns_proto::{Name, RData, Record, Soa};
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
    for m in members {
        let id = catalog_member_id(m);
        let owner = Name::from_str(&format!("{id}.zones.{apex}")).map_err(|_| "member name")?;
        let member = Name::from_str(m).map_err(|_| "member origin")?;
        recs.push(Record::new(owner, 0, RData::Ptr(member)));
    }
    onetdns_authority::Zone::from_records(recs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// Values earlier releases published; a consumer resets every member whose ID changes.
    fn catalog_member_ids_are_pinned() {
        assert_eq!(catalog_member_id("example.com."), "m48f6f9c480b4e2ac");
        assert_eq!(catalog_member_id("Example.COM"), "m48f6f9c480b4e2ac");
        assert_eq!(catalog_member_id("a.example."), "m510e234a2f16be7d");
        assert_eq!(catalog_member_id("b.test."), "mf13a2f9fee1ce3c8");
        assert_eq!(catalog_member_id("zone-1.internal."), "m102f777cd2f94aad");
    }

    #[test]
    fn catalog_producer_consumer_roundtrip() {
        use onetdns_proto::Name;
        let origin = Name::from_str("catalog.example").unwrap();
        let members = vec!["a.example.".to_string(), "b.test.".to_string()];
        let zone = build_catalog_zone(&origin, &members, 1).unwrap();
        let recs = zone.axfr_records();
        assert_eq!(
            catalog_members(&recs, "catalog.example"),
            vec!["a.example".to_string(), "b.test".to_string()]
        );

        assert!(recs.iter().any(|r| {
            r.name.to_ascii_lower() == "version.catalog.example"
                && matches!(&r.rdata, onetdns_proto::RData::Txt(t) if t == &vec![b"2".to_vec()])
        }));
    }

    #[test]
    fn catalog_members_extracts_ptr_under_zones() {
        use onetdns_proto::{Name, RData, Record};
        let recs = vec![
            Record::new(
                Name::from_str("a1.zones.catalog.example").unwrap(),
                0,
                RData::Ptr(Name::from_str("alpha.test").unwrap()),
            ),
            Record::new(
                Name::from_str("b2.zones.catalog.example").unwrap(),
                0,
                RData::Ptr(Name::from_str("beta.test").unwrap()),
            ),
            Record::new(
                Name::from_str("other.catalog.example").unwrap(),
                0,
                RData::Ptr(Name::from_str("nope.test").unwrap()),
            ),
            Record::new(
                Name::from_str("evilzones.catalog.example").unwrap(),
                0,
                RData::Ptr(Name::from_str("suffix-bypass.test").unwrap()),
            ),
        ];
        let m = catalog_members(&recs, "CATALOG.EXAMPLE.");
        assert_eq!(m, vec!["alpha.test".to_string(), "beta.test".to_string()]);
    }
}
