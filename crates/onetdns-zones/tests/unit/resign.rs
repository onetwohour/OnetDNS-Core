use super::*;

use onetdns_core::test_scratch::ScratchDir;

use crate::signing::ZoneSigners;
use crate::testing::signed_with;

#[test]
fn resigning_renews_and_saves_only_a_zone_with_signatures_due() {
    let dir = ScratchDir::new();
    let signed = |origin: &str, seconds_ago: u64| {
        let file = dir.join(format!("{origin}.zone"));
        let text = crate::testing::tiny_zone_text(origin, 1);
        std::fs::write(&file, &text).unwrap();
        let name = onetdns_proto::Name::from_str(origin).unwrap();
        let signer = onetdns_dnssec::sign::ZoneSigner::generate(name, [5; 32]);
        let records = onetdns_dnssec::sign::sign_zone_with(
            &onetdns_authority::parse_zone(&text, origin)
                .unwrap()
                .all_records()
                .collect::<Vec<_>>(),
            &signer,
            onetdns_core::unix_now() - seconds_ago,
            &onetdns_dnssec::sign::DenialMode::Nsec,
        );
        let zone = crate::testing::kept_in(
            onetdns_authority::Zone::from_records(records).unwrap(),
            &file,
        )
        .with_source_digest(onetdns_authority::source::SourceDigest::of(text.as_bytes()));
        (zone, ZoneSigningCtx::nsec(signer), file)
    };
    // A signature is valid 14 days and renewed in its last quarter.
    let (due, due_keys, due_file) = signed("due.test", 13 * 86_400);
    let (fresh, fresh_keys, fresh_file) = signed("fresh.test", 86_400);
    let zones = crate::testing::serving(
        onetdns_authority::ZoneStore::from_iter([due, fresh]),
        crate::CatalogSerials::beside(None),
    );
    let signers = [due_keys, fresh_keys].into_iter().collect();
    signed_with(&zones, Arc::new(signers));

    resign_zones(&zones);
    let serial = |origin: &str, file: &std::path::Path| {
        let saved = std::fs::read_to_string(file).unwrap();
        let saved = onetdns_authority::parse_zone(&saved, origin).unwrap();
        let store = zones.store.load();
        let served = store.zone_exact(saved.origin()).unwrap();
        (served.soa().serial, saved.soa().serial)
    };
    assert_eq!(serial("due.test", &due_file), (2, 2));
    assert_eq!(serial("fresh.test", &fresh_file), (1, 1));
    assert_eq!(zones.notify.queued(), [("due.test".to_string(), 2)]);
}

#[test]
fn resigning_leaves_a_zone_the_keys_are_not_for() {
    let origin = onetdns_proto::Name::from_str("taken.test").unwrap();
    let zones = crate::testing::serving(
        onetdns_authority::ZoneStore::from_iter([
            crate::testing::tiny_zone("taken.test", 1).with_source_name("dir:zones".into())
        ]),
        crate::CatalogSerials::beside(None),
    );
    let signers = ZoneSigners::generated(&["taken.test"], 5);
    signed_with(&zones, Arc::new(signers));
    resign_zones(&zones);
    let store = zones.store.load();
    let zone = store.zone_exact(&origin).unwrap();
    assert_eq!(zone.soa().serial, 1);
    assert!(!crate::edit::has_apex_dnskey(&zone.axfr_records()));
}
