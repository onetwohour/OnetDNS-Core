use super::*;
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::{unix_now, MutexExt};
use std::sync::Arc;

use crate::zones::testing::{kept_in, serving, tiny_zone};
use crate::zones::CatalogSerials;

fn served_from(zones: impl IntoIterator<Item = Zone>) -> ZoneState {
    serving(ZoneStore::from_iter(zones), CatalogSerials::beside(None))
}

fn apply(zones: &ZoneState, zone: &Zone) -> Result<ZoneApplyResult, ChangeError> {
    zones.apply(&mut zones.ledger.lock_recover().journals, zone, "test")
}

#[test]
/// Otherwise the file and memory would disagree.
fn failed_zone_persistence_keeps_store_and_ixfr_journal_unchanged() {
    let dir = ScratchDir::new();
    let path = dir.join("no-parent").join("atomic.test.zone");
    let zones = served_from([kept_in(tiny_zone("atomic.test", 1), &path)]);

    let result = apply(&zones, &kept_in(tiny_zone("atomic.test", 2), &path));
    assert!(matches!(result, Err(ChangeError::Failed(_))));
    assert_eq!(zones.store.load().zones().next().unwrap().soa().serial, 1);
    assert!(zones.ledger.lock_recover().journals.is_empty());
    assert!(
        zones.notify.queued().is_empty(),
        "저장하지 못한 변경을 세컨더리에 알렸습니다"
    );
}

#[test]
fn a_change_is_not_saved_to_a_file_its_source_could_not_read_back() {
    let dir = ScratchDir::new();
    use onetdns_proto::Name;

    let mut records = onetdns_authority::parse_records(
        "$ORIGIN big.test.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n",
        "big.test",
    )
    .unwrap();
    // The text writes each of these bytes as a four-character escape.
    let strings = vec![vec![0u8; 255]; 255];
    let owners = onetdns_authority::budget::ZONE_BYTES / (4 * 255 * 255) + 1;
    for owner in 0..owners {
        let name = Name::from_str(&format!("t{owner}.big.test")).unwrap();
        records.push(Record::new(name, 60, RData::Txt(strings.clone())));
    }
    let path = dir.join("too-big.zone");
    let zone = kept_in(Zone::from_records(records).unwrap(), &path);
    let error = persist_zone(None, zone, false).err();
    assert!(
        matches!(&error, Some(ChangeError::Invalid(error)) if error.contains("size limit")),
        "원본이 다시 읽지 못할 크기의 영역을 저장했습니다: {error:?}"
    );
    assert!(!path.exists(), "다시 읽지 못할 파일을 남겼습니다");
}

#[cfg(unix)]
#[test]
/// A restart or the watcher would otherwise read the change reported as not saved.
fn a_zone_save_that_fails_after_the_rename_leaves_the_file_as_it_was() {
    let dir = ScratchDir::new();
    let path = dir.join("sync.test.zone");
    let text =
        "$ORIGIN sync.test.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n";
    std::fs::write(&path, text).unwrap();
    let zones =
        served_from([onetdns_authority::source::load_zone_file(&path, "sync.test").unwrap()]);

    onetdns_core::fs::FAIL_DIRECTORY_SYNC.with(|fail| fail.set(true));
    let result = apply(&zones, &kept_in(tiny_zone("sync.test", 2), &path));
    onetdns_core::fs::FAIL_DIRECTORY_SYNC.with(|fail| fail.set(false));

    assert!(matches!(result, Err(ChangeError::Failed(_))));
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        text,
        "저장하지 못했다고 알린 변경이 파일에 남았습니다"
    );
    assert_eq!(zones.store.load().zones().next().unwrap().soa().serial, 1);
}

#[test]
/// Also covers the management API and re-signing. When creating a zone not in memory, an
/// existing file of the same name is not overwritten either: the watcher may not have read it
/// yet.
fn zone_mutation_refuses_to_overwrite_an_externally_edited_file() {
    let dir = ScratchDir::new();
    let path = dir.join("edit.test.zone");
    std::fs::write(
        &path,
        "$ORIGIN edit.test.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n",
    )
    .unwrap();
    let zones =
        served_from([onetdns_authority::source::load_zone_file(&path, "edit.test").unwrap()]);
    let mutate = |serial| apply(&zones, &kept_in(tiny_zone("edit.test", serial), &path));

    let applied = mutate(2).unwrap();
    assert_eq!(applied.serial, 2);
    assert_eq!(applied.records, 2, "SOA 를 뺀 NS 와 A 두 개입니다");
    assert_eq!(mutate(3).unwrap().serial, 3);

    let edited =
        "$ORIGIN edit.test.\n@ IN SOA ns admin 9 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.9\n";
    std::fs::write(&path, edited).unwrap();
    assert!(matches!(mutate(4), Err(ChangeError::Refused(_))));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
    assert_eq!(zones.store.load().zones().next().unwrap().soa().serial, 3);

    let unseen = dir.join("new.test.zone");
    std::fs::write(&unseen, "not yet loaded\n").unwrap();
    let created = apply(&zones, &kept_in(tiny_zone("new.test", 1), &unseen));
    assert!(matches!(created, Err(ChangeError::Refused(_))));
    assert_eq!(
        std::fs::read_to_string(&unseen).unwrap(),
        "not yet loaded\n"
    );
}

#[test]
/// A mark on a zone this server did not sign would vouch for signatures it never made. The keys
/// are those of the zone the config names, so a zone of that name from a source stays unsigned.
fn a_zone_change_marks_only_a_zone_this_server_signed() {
    let dir = ScratchDir::new();
    let name = onetdns_proto::Name::from_str("signed.test").unwrap();
    let signer = ZoneSigningCtx::nsec(onetdns_dnssec::sign::ZoneSigner::generate(
        name.clone(),
        [3; 32],
    ));
    for (origin, source, signed) in [
        ("plain.test", None, false),
        ("signed.test", None, true),
        ("signed.test", Some("dir:zones"), false),
    ] {
        let zones = served_from([]);
        zones
            .signers
            .store(Arc::new(vec![(name.clone(), signer.clone())]));
        let path = dir.join(format!("{origin}-{signed}.zone"));
        let mut zone = kept_in(tiny_zone(origin, 1), &path);
        if let Some(source) = source {
            zone = zone.with_source_name(source.into());
        }
        assert_eq!(apply(&zones, &zone).unwrap().signed, signed);
        let saved = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            SourceDigest::of_marked(&saved).1,
            signed,
            "{origin} {source:?}"
        );
    }
}

#[test]
/// Moving the serial of a zone signed elsewhere would leave its SOA under a signature over the
/// old serial. So a record edit fails, and only the zone given whole, signed again under a later
/// serial, replaces it, exactly as given.
fn a_zone_signed_elsewhere_changes_only_whole_and_as_given() {
    let signed = |serial: u32, extra: &str| {
        let unsigned = onetdns_authority::parse_zone(
            &format!("$ORIGIN ext.test.\n@ IN SOA ns admin {serial} 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n{extra}"),
            "ext.test",
        )
        .unwrap();
        let signer = onetdns_dnssec::sign::ZoneSigner::generate(unsigned.origin().clone(), [4; 32]);
        Zone::from_records(onetdns_dnssec::sign::sign_zone_with(
            &zone_records_without_closing_soa(&unsigned),
            &signer,
            unix_now(),
            &onetdns_dnssec::sign::DenialMode::Nsec,
        ))
        .unwrap()
    };
    let zones = served_from([signed(10, "")]);
    let served = || zones.store.load().zones().next().unwrap().clone();

    let mut added = zone_records_without_closing_soa(&served());
    added.extend(onetdns_authority::parse_records("new IN A 192.0.2.2\n", "ext.test").unwrap());
    assert!(matches!(
        apply(&zones, &Zone::from_records(added).unwrap()),
        Err(ChangeError::Refused(_))
    ));
    assert!(
        apply(&zones, &signed(10, "new IN A 192.0.2.2\n")).is_err(),
        "다시 서명했어도 serial 이 앞서지 않으면 받지 않아야 합니다"
    );
    assert_eq!(served().soa().serial, 10);

    let resigned = signed(11, "new IN A 192.0.2.2\n");
    let given = resigned.axfr_records();
    assert_eq!(apply(&zones, &resigned).unwrap().serial, 11);
    let served = served().axfr_records();
    assert!(
        served.len() == given.len() && given.iter().all(|record| served.contains(record)),
        "다시 서명해 통째로 준 영역은 준 그대로 답해야 합니다"
    );
}
