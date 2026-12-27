use super::*;
use onetdns_core::test_scratch::ScratchDir;
use std::sync::Arc;
use std::time::Duration;

use crate::zones::testing::{kept_in, tiny_zone, tiny_zone_text};

#[test]
fn configured_authority_zone_cannot_disappear_silently() {
    let dir = ScratchDir::new();
    let mut config = Config::default();
    config.zones.push(onetdns_config::ZoneConfig {
        origin: "example.test".to_string(),
        ..Default::default()
    });
    let serials = CatalogSerials::beside(None);
    assert!(build_zone_store(&config, &Default::default(), &[], None, &serials).is_err());

    config.zones[0].file = Some(dir.join("missing-zone.zone"));
    assert!(build_zone_store(&config, &Default::default(), &[], None, &serials).is_err());
}

#[test]
fn missing_secondary_cache_never_blocks_service_startup_on_network() {
    let primary = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    primary
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let address = primary.local_addr().unwrap();
    let mut config = Config::default();
    config.secondary.push(onetdns_config::SecondaryZone {
        origin: "startup-secondary.test".to_string(),
        file: None,
        primary: Some(address.ip()),
        primary_port: Some(address.port()),
        tsig_key: None,
    });

    let started = std::time::Instant::now();
    let store = build_zone_store(
        &config,
        &Default::default(),
        &[],
        None,
        &CatalogSerials::beside(None),
    )
    .unwrap()
    .store;
    assert!(started.elapsed() < Duration::from_millis(500));
    assert!(store.is_empty());
    let mut wire = [0u8; 512];
    let error = primary.recv_from(&mut wire).unwrap_err();
    assert!(matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ));
}

#[test]
/// A rebuild that cannot read a source keeps what that source gave the running store, and its
/// watcher reads again at the first check.
fn a_store_build_keeps_the_zones_of_a_source_it_cannot_read() {
    let scratch = ScratchDir::new();
    let config = Config {
        zones_db: Some(scratch.join("missing-zones.db")),
        ..Config::default()
    };
    let source_name = zone_source_specs(&config).remove(0).name;
    let running = onetdns_authority::ZoneStore::from_iter([
        tiny_zone("kept.test", 1).with_source_name(source_name),
        tiny_zone("dropped.test", 1).with_source_name(Arc::from("dir:removed")),
    ]);
    let build = build_zone_store(
        &config,
        &Default::default(),
        &[],
        Some(Served {
            store: &running,
            signers: &[],
        }),
        &CatalogSerials::beside(None),
    )
    .unwrap();
    let name = |origin: &str| onetdns_proto::Name::from_str(origin).unwrap();
    assert!(
        build.store.zone_exact(&name("kept.test")).is_some(),
        "읽지 못한 원본의 영역을 버렸다"
    );
    assert!(
        build.store.zone_exact(&name("dropped.test")).is_none(),
        "설정에서 빠진 원본의 영역을 남겼다"
    );
    assert!(build.sources[0].read_at.is_none());
}

#[test]
/// What transfers gave is the refresh task's, so a rebuild keeps it: a secondary's copy in the
/// place of the one its file saved, the rest where the config serves nothing.
fn a_store_build_keeps_what_transfers_gave() {
    let dir = ScratchDir::new();
    for origin in ["kept.test", "taken.test", "reread.test"] {
        std::fs::write(
            dir.join(format!("{origin}.zone")),
            tiny_zone_text(origin, 1),
        )
        .unwrap();
    }
    let secondary = |origin: &str| onetdns_config::SecondaryZone {
        origin: origin.to_string(),
        file: None,
        primary: Some("192.0.2.53".parse().unwrap()),
        primary_port: None,
        tsig_key: None,
    };
    let config = Config {
        zones_dir: Some(dir.to_path_buf()),
        secondary: vec![secondary("kept.test"), secondary("reread.test")],
        ..Config::default()
    };
    let transferred = |origin: &str, serial: u32, source: &str| {
        tiny_zone(origin, serial).with_source_name(Arc::from(source))
    };
    let running = onetdns_authority::ZoneStore::from_iter([
        transferred("kept.test", 5, "secondary"),
        transferred("member.test", 3, "member of catalog.test"),
        transferred("taken.test", 9, "member of catalog.test"),
    ]);
    assert!(running.zones().all(is_transferred));
    // Served from the directory, not transferred, so it is read again.
    let running = running.with_changes(&[], vec![tiny_zone("reread.test", 9)]);
    let build = build_zone_store(
        &config,
        &Default::default(),
        &[],
        Some(Served {
            store: &running,
            signers: &[],
        }),
        &CatalogSerials::beside(None),
    )
    .unwrap();
    let serial = |origin: &str| {
        build
            .store
            .zone_exact(&onetdns_proto::Name::from_str(origin).unwrap())
            .map(|zone| zone.soa().serial)
    };
    assert_eq!(
        serial("kept.test"),
        Some(5),
        "세컨더리가 받은 영역은 저장해 둔 사본처럼 같은 이름의 원본 영역보다 앞서야 합니다"
    );
    assert_eq!(
        serial("member.test"),
        Some(3),
        "재구성이 전송받은 영역을 버렸습니다"
    );
    assert_eq!(
        serial("taken.test"),
        Some(1),
        "설정이 직접 내놓는 이름에는 설정의 영역을 써야 합니다"
    );
    assert_eq!(
        serial("reread.test"),
        Some(1),
        "전송받지 않은 영역은 원본에서 다시 읽어야 합니다"
    );
}

#[test]
/// Any setting applied rebuilds the store, and nothing else holds a zone the management API made
/// without a zone directory. A name the config now uses goes to the config.
fn a_store_build_keeps_the_zones_held_in_memory() {
    let running = onetdns_authority::ZoneStore::from_iter([
        tiny_zone("kept.test", 4),
        tiny_zone("transferred.test", 4),
    ]);
    let config = Config {
        secondary: vec![onetdns_config::SecondaryZone {
            origin: "Transferred.Test.".to_string(),
            file: None,
            primary: Some("192.0.2.53".parse().unwrap()),
            primary_port: None,
            tsig_key: None,
        }],
        ..Config::default()
    };
    let build = build_zone_store(
        &config,
        &Default::default(),
        &[],
        Some(Served {
            store: &running,
            signers: &[],
        }),
        &CatalogSerials::beside(None),
    )
    .unwrap();
    let origins: Vec<String> = build
        .store
        .zones()
        .map(|zone| zone.origin().to_ascii_lower())
        .collect();
    assert_eq!(origins, ["kept.test"]);
}

#[test]
/// A file listed for the wrong zone would otherwise serve its own zone and leave the configured
/// one missing.
fn a_configured_zone_file_holds_the_zone_it_is_configured_for() {
    let dir = ScratchDir::new();
    let file = dir.join("other.test.zone");
    std::fs::write(&file, tiny_zone_text("other.test", 1)).unwrap();
    let build = |origin: &str| {
        build_zone_store(
            &unsigned_zone(origin, &file),
            &Default::default(),
            &[],
            None,
            &CatalogSerials::beside(None),
        )
        .map(|build| build.store.len())
    };
    assert!(build("configured.test").is_err());
    assert_eq!(build("Other.Test."), Ok(1));
}

#[test]
/// Signing and removing the signing both change what the digest covers, and the next start
/// checks the saved file.
fn a_zone_this_server_signs_passes_the_zonemd_check_at_each_start() {
    let dir = ScratchDir::new();
    let file = dir.join("digest.test.zone");
    let mut records = onetdns_authority::parse_records(
        &format!(
            "{}@ IN ZONEMD 7 1 1 {}\n",
            tiny_zone_text("digest.test", 7),
            "00".repeat(48)
        ),
        "digest.test",
    )
    .unwrap();
    onetdns_dnssec::refresh_zonemd(&mut records);
    let given = onetdns_authority::Zone::from_records(records).unwrap();
    std::fs::write(&file, given.to_master_file()).unwrap();
    let checked = |zone: onetdns_config::ZoneConfig| Config {
        zones: vec![zone],
        zonemd_check: true,
        zonemd_reject_absence: true,
        ..Config::default()
    };
    let signers = keys("digest.test", 1);
    let signed = checked(signed_zone("digest.test", &file));
    let unsigned = checked(onetdns_config::ZoneConfig {
        dnssec_sign: false,
        ..signed_zone("digest.test", &file)
    });
    for (config, signers, serial) in [
        (&signed, signers.as_slice(), 8),
        (&signed, signers.as_slice(), 8),
        (&unsigned, &[], 9),
        (&unsigned, &[], 9),
    ] {
        let (store, _) = start(config, signers).into_served().unwrap();
        assert_eq!(store.zones().next().unwrap().soa().serial, serial);
    }
}

/// A signed zone the config serves from `file`.
fn signed_zone(origin: &str, file: &std::path::Path) -> onetdns_config::ZoneConfig {
    onetdns_config::ZoneConfig {
        origin: origin.to_string(),
        file: Some(file.to_path_buf()),
        dnssec_sign: true,
        ..Default::default()
    }
}

/// Keys for `origin`; a different `seed` gives different keys.
fn keys(origin: &str, seed: u8) -> Vec<(onetdns_proto::Name, ZoneSigningCtx)> {
    let origin = onetdns_proto::Name::from_str(origin).unwrap();
    let signer = onetdns_dnssec::sign::ZoneSigner::generate(origin.clone(), [seed; 32]);
    vec![(origin, ZoneSigningCtx::nsec(signer))]
}

#[test]
/// Signing a zone again for every rebuild costs time with its size, and gives secondaries new
/// signatures under a serial they already hold.
fn a_store_build_serves_a_zone_whose_file_and_keys_did_not_change_as_it_is() {
    let dir = ScratchDir::new();
    let file = dir.join("kept.test.zone");
    let text = tiny_zone_text("kept.test", 1);
    std::fs::write(&file, &text).unwrap();
    let signed = Config {
        zones: vec![signed_zone("kept.test", &file)],
        ..Config::default()
    };
    let unsigned = Config {
        zones: vec![onetdns_config::ZoneConfig {
            dnssec_sign: false,
            ..signed_zone("kept.test", &file)
        }],
        ..Config::default()
    };
    // Building from the file again would not give the marker, so seeing it shows the zone kept.
    let served = onetdns_authority::ZoneStore::from_iter([onetdns_authority::parse_zone(
        &format!("{text}marker IN TXT \"served\"\n"),
        "kept.test",
    )
    .unwrap()
    .with_source_digest(SourceDigest::of(text.as_bytes()))]);
    let before = keys("kept.test", 1);
    let marked = |config: &Config,
                  signers: &[(onetdns_proto::Name, ZoneSigningCtx)],
                  signed_with: &[(onetdns_proto::Name, ZoneSigningCtx)]| {
        let build = build_zone_store(
            config,
            &Default::default(),
            signers,
            Some(Served {
                store: &served,
                signers: signed_with,
            }),
            &CatalogSerials::beside(None),
        )
        .unwrap();
        build
            .store
            .zone_exact(&onetdns_proto::Name::from_str("kept.test").unwrap())
            .unwrap()
            .query(
                &onetdns_proto::Name::from_str("marker.kept.test").unwrap(),
                onetdns_proto::RecordType::TXT,
            )
            .answers
            .len()
            == 1
    };
    assert!(
        marked(&signed, &before, &before),
        "파일과 키가 그대로인 서명 영역을 다시 만들었습니다"
    );
    assert!(
        marked(&unsigned, &[], &[]),
        "파일이 그대로인 영역을 다시 만들었습니다"
    );
    assert!(
        !marked(&signed, &keys("kept.test", 2), &before),
        "키가 바뀐 영역을 그대로 두었습니다"
    );
    assert!(
        !marked(&unsigned, &[], &before),
        "서명을 끈 영역을 서명한 채로 두었습니다"
    );
    assert!(
        !marked(&signed, &before, &[]),
        "서명을 켠 영역을 서명하지 않은 채로 두었습니다"
    );
    std::fs::write(&file, tiny_zone_text("kept.test", 2)).unwrap();
    assert!(
        !marked(&signed, &before, &before),
        "고친 파일을 다시 읽지 않았습니다"
    );
}

#[test]
/// A ZSK rollover step changes the DNSKEY set and the signatures. Secondaries fetch the zone
/// only for a new serial, and a restart must not go back to the serial the file had.
fn a_store_build_signs_a_zone_whose_keys_changed_under_a_new_serial_it_saves() {
    let dir = ScratchDir::new();
    let file = dir.join("rolled.test.zone");
    std::fs::write(&file, tiny_zone_text("rolled.test", 1)).unwrap();
    let config = Config {
        zones: vec![signed_zone("rolled.test", &file)],
        ..Config::default()
    };
    let origin = onetdns_proto::Name::from_str("rolled.test").unwrap();
    let (before, after) = (keys("rolled.test", 1), keys("rolled.test", 2));
    let build = |signers, served: Option<Served<'_>>| {
        build_zone_store(
            &config,
            &Default::default(),
            signers,
            served,
            &CatalogSerials::beside(None),
        )
        .unwrap()
    };
    let (first, _) = build(&before, None).into_served().unwrap();

    let rolled = build(
        &after,
        Some(Served {
            store: &first,
            signers: &before,
        }),
    );
    let zone = rolled.store.zone_exact(&origin).unwrap();
    assert_eq!(
        zone.soa().serial,
        3,
        "키를 바꾸고도 serial 을 올리지 않았습니다"
    );
    assert_eq!(
        zone.records_of_type(onetdns_proto::RecordType(48)),
        after[0]
            .1
            .signer
            .dnskey_records(onetdns_dnssec::sign::DNSKEY_TTL)
    );
    assert!(signed_only_with(zone, &after), "옛 키의 서명이 남았습니다");
    assert_eq!(rolled.unsaved, [unsaved(&origin, true)]);

    let (served, _) = rolled.into_served().unwrap();
    let saved = std::fs::read_to_string(&file).unwrap();
    assert_eq!(
        onetdns_authority::parse_zone(&saved, "rolled.test")
            .unwrap()
            .soa()
            .serial,
        3,
        "올린 serial 을 파일에 적지 않았습니다"
    );
    let again = build(
        &after,
        Some(Served {
            store: &served,
            signers: &after,
        }),
    );
    assert_eq!(
        again.store.zone_exact(&origin).unwrap().soa().serial,
        3,
        "저장한 영역을 다시 서명했습니다"
    );
    assert!(again.unsaved.is_empty());
}

#[test]
/// The serial of a signed zone is what secondaries compare, so an edit moves it past the one
/// served unless the file already did.
fn an_edit_to_a_signed_zone_file_moves_the_serial_only_when_the_file_did_not() {
    let dir = ScratchDir::new();
    let file = dir.join("edited.test.zone");
    std::fs::write(&file, tiny_zone_text("edited.test", 4)).unwrap();
    let config = Config {
        zones: vec![signed_zone("edited.test", &file)],
        ..Config::default()
    };
    let signers = keys("edited.test", 1);
    let origin = onetdns_proto::Name::from_str("edited.test").unwrap();
    let build = |served: Option<&onetdns_authority::ZoneStore>| {
        build_zone_store(
            &config,
            &Default::default(),
            &signers,
            served.map(|store| Served {
                store,
                signers: &signers,
            }),
            &CatalogSerials::beside(None),
        )
        .unwrap()
    };
    let (served, _) = build(None).into_served().unwrap();
    let edit = |serial: u32| {
        std::fs::write(
            &file,
            format!(
                "{}www IN A 192.0.2.80\n",
                tiny_zone_text("edited.test", serial)
            ),
        )
        .unwrap();
        let build = build(Some(&served));
        let serial = build.store.zone_exact(&origin).unwrap().soa().serial;
        (serial, build.unsaved.len())
    };
    assert_eq!(
        edit(5),
        (6, 1),
        "serial 을 그대로 둔 수정에 serial 을 올리지 않았습니다"
    );
    assert_eq!(edit(9), (9, 0), "파일이 올린 serial 을 바꿨습니다");
}

#[test]
/// Signing the whole zone again for one changed name costs time with its size, and makes the
/// IXFR difference as large as the zone.
fn an_edit_to_a_signed_zone_file_keeps_the_signatures_of_what_it_did_not_change() {
    let dir = ScratchDir::new();
    let file = dir.join("reused.test.zone");
    let text = tiny_zone_text("reused.test", 1);
    let config = Config {
        zones: vec![signed_zone("reused.test", &file)],
        ..Config::default()
    };
    let signers = keys("reused.test", 1);
    let origin = onetdns_proto::Name::from_str("reused.test").unwrap();
    // Signed a minute ago, so a signature made again differs from the one held.
    let records = zone_records_without_closing_soa(
        &onetdns_authority::parse_zone(&text, "reused.test").unwrap(),
    );
    let held = onetdns_authority::Zone::from_records(
        onetdns_dnssec::sign::sign_zone_reusing(
            &records,
            &signers[0].1.signer,
            onetdns_core::unix_now() - 60,
            &onetdns_dnssec::sign::DenialMode::Nsec,
            &[],
        )
        .records,
    )
    .unwrap()
    .with_source_digest(SourceDigest::of(text.as_bytes()));
    let served = onetdns_authority::ZoneStore::from_iter([held]);
    std::fs::write(&file, format!("{text}www IN A 192.0.2.80\n")).unwrap();
    let rebuilt = build_zone_store(
        &config,
        &Default::default(),
        &signers,
        Some(Served {
            store: &served,
            signers: &signers,
        }),
        &CatalogSerials::beside(None),
    )
    .unwrap()
    .store;
    let signature = |store: &onetdns_authority::ZoneStore, covered: onetdns_proto::RecordType| {
        let signatures = store
            .zone_exact(&origin)
            .unwrap()
            .records_of_type(onetdns_proto::RecordType(46));
        signatures.into_iter().find(|signature| {
            signature.name.eq_ignore_case(&origin)
                && matches!(
                    &signature.rdata,
                    onetdns_proto::RData::Unknown(46, raw) if u16::from_be_bytes([raw[0], raw[1]]) == covered.0
                )
        })
    };
    let (ns, soa) = (
        onetdns_proto::RecordType::NS,
        onetdns_proto::RecordType::SOA,
    );
    assert!(signature(&served, ns).is_some());
    assert_eq!(
        signature(&rebuilt, ns),
        signature(&served, ns),
        "바꾸지 않은 RRset 을 다시 서명했습니다"
    );
    assert_ne!(signature(&rebuilt, soa), signature(&served, soa));
}

#[test]
/// Saving over an edit this server has not read would lose that edit.
fn a_zone_signed_again_is_not_saved_over_a_file_changed_after_the_build() {
    let dir = ScratchDir::new();
    let file = dir.join("raced.test.zone");
    std::fs::write(&file, tiny_zone_text("raced.test", 1)).unwrap();
    let config = Config {
        zones: vec![signed_zone("raced.test", &file)],
        ..Config::default()
    };
    let (before, after) = (keys("raced.test", 1), keys("raced.test", 2));
    let build = |signers, served| {
        build_zone_store(
            &config,
            &Default::default(),
            signers,
            served,
            &CatalogSerials::beside(None),
        )
        .unwrap()
    };
    let first = build(&before, None);
    let rolled = build(
        &after,
        Some(Served {
            store: &first.store,
            signers: &before,
        }),
    );
    let edited = tiny_zone_text("raced.test", 3);
    std::fs::write(&file, &edited).unwrap();
    assert!(rolled.into_served().is_err());
    assert_eq!(std::fs::read_to_string(&file).unwrap(), edited);
}

#[test]
/// The store that is not served is the one the earlier files would match.
fn zones_signed_again_are_saved_all_or_none() {
    let dir = ScratchDir::new();
    let origins = ["first.test", "second.test"];
    let files = origins.map(|origin| dir.join(format!("{origin}.zone")));
    for (origin, file) in origins.iter().zip(&files) {
        std::fs::write(file, tiny_zone_text(origin, 1)).unwrap();
    }
    let config = Config {
        zones: origins
            .iter()
            .zip(&files)
            .map(|(origin, file)| signed_zone(origin, file))
            .collect(),
        ..Config::default()
    };
    let both = |seed| -> Vec<_> {
        origins
            .iter()
            .flat_map(|origin| keys(origin, seed))
            .collect()
    };
    let (before, after) = (both(1), both(2));
    let build = |signers, served| {
        build_zone_store(
            &config,
            &Default::default(),
            signers,
            served,
            &CatalogSerials::beside(None),
        )
        .unwrap()
    };
    let first = build(&before, None);
    let rolled = build(
        &after,
        Some(Served {
            store: &first.store,
            signers: &before,
        }),
    );
    assert_eq!(rolled.unsaved.len(), 2);
    let edited = tiny_zone_text("second.test", 3);
    std::fs::write(&files[1], &edited).unwrap();
    assert!(rolled.into_served().is_err());
    assert_eq!(
        std::fs::read_to_string(&files[0]).unwrap(),
        tiny_zone_text("first.test", 1),
        "뒤 영역을 저장하지 못했는데 앞 영역의 파일이 바뀌었습니다"
    );
    assert_eq!(std::fs::read_to_string(&files[1]).unwrap(), edited);
}

/// The records of `text`, signed `seconds_ago` with the key in `signers`.
fn signed_records(
    text: &str,
    signers: &[(onetdns_proto::Name, ZoneSigningCtx)],
    seconds_ago: u64,
) -> Vec<onetdns_proto::Record> {
    let (origin, ctx) = &signers[0];
    let zone = onetdns_authority::parse_zone(text, &origin.to_ascii_lower()).unwrap();
    onetdns_dnssec::sign::sign_zone_reusing(
        &zone_records_without_closing_soa(&zone),
        &ctx.signer,
        onetdns_core::unix_now() - seconds_ago,
        &onetdns_dnssec::sign::DenialMode::Nsec,
        &[],
    )
    .records
}

/// Saves `records` to `file` as this server saves a zone it signed.
fn save_signed(
    file: &std::path::Path,
    records: Vec<onetdns_proto::Record>,
) -> onetdns_authority::Zone {
    let zone = onetdns_authority::Zone::from_records(records).unwrap();
    persist_zone(None, kept_in(zone, file), true).unwrap()
}

fn unsaved(origin: &onetdns_proto::Name, signed: bool) -> Unsaved {
    Unsaved {
        origin: origin.clone(),
        signed,
    }
}

/// The build of a start, when nothing is served yet.
fn start(config: &Config, signers: &[(onetdns_proto::Name, ZoneSigningCtx)]) -> ZoneBuild {
    build_zone_store(
        config,
        &Default::default(),
        signers,
        None,
        &CatalogSerials::beside(None),
    )
    .unwrap()
}

fn signatures(zone: &onetdns_authority::Zone) -> Vec<Vec<u8>> {
    let mut signatures: Vec<Vec<u8>> = zone
        .records_of_type(onetdns_proto::RecordType(46))
        .into_iter()
        .filter_map(|record| match record.rdata {
            onetdns_proto::RData::Unknown(46, raw) => Some(raw),
            _ => None,
        })
        .collect();
    signatures.sort();
    signatures
}

fn signed_only_with(
    zone: &onetdns_authority::Zone,
    signers: &[(onetdns_proto::Name, ZoneSigningCtx)],
) -> bool {
    let key_tag = signers[0].1.signer.dnskey().key_tag();
    signatures(zone)
        .iter()
        .all(|raw| u16::from_be_bytes([raw[16], raw[17]]) == key_tag)
}

#[test]
/// Signing the whole zone at each start costs time with its size, and gives secondaries other
/// signatures under a serial they already hold.
fn a_start_serves_a_signed_zone_this_server_saved_as_it_is() {
    let dir = ScratchDir::new();
    let file = dir.join("saved.test.zone");
    let signers = keys("saved.test", 1);
    // Signed a minute ago, so a signature made again differs from the saved one.
    let saved = save_signed(
        &file,
        signed_records(&tiny_zone_text("saved.test", 7), &signers, 60),
    );
    let text = std::fs::read_to_string(&file).unwrap();
    let config = Config {
        zones: vec![signed_zone("saved.test", &file)],
        ..Config::default()
    };

    let build = start(&config, &signers);
    let zone = build.store.zone_exact(saved.origin()).unwrap();
    assert_eq!(zone.soa().serial, 7);
    assert_eq!(
        signatures(zone),
        signatures(&saved),
        "저장한 서명을 다시 만들었습니다"
    );
    assert!(build.unsaved.is_empty());
    build.into_served().unwrap();
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        text,
        "그대로 답한 영역의 파일을 다시 썼습니다"
    );
}

#[test]
/// Keys replaced while the server was down change the DNSKEY set and every signature, and
/// secondaries fetch those only under a new serial.
fn a_start_with_other_keys_signs_a_saved_zone_again_under_a_new_serial() {
    let dir = ScratchDir::new();
    let file = dir.join("rekeyed.test.zone");
    let (before, after) = (keys("rekeyed.test", 1), keys("rekeyed.test", 2));
    let saved = save_signed(
        &file,
        signed_records(&tiny_zone_text("rekeyed.test", 7), &before, 60),
    );
    let config = Config {
        zones: vec![signed_zone("rekeyed.test", &file)],
        ..Config::default()
    };

    let build = start(&config, &after);
    let zone = build.store.zone_exact(saved.origin()).unwrap();
    assert_eq!(
        zone.soa().serial,
        8,
        "키를 바꾸고도 serial 을 올리지 않았습니다"
    );
    assert!(signed_only_with(zone, &after), "옛 키의 서명이 남았습니다");
    assert_eq!(build.unsaved, [unsaved(saved.origin(), true)]);
}

#[test]
/// A server restarted more often than it re-signs would serve the saved signatures until they
/// expire, and so would its secondaries. The others are kept, as a re-signing keeps them.
fn a_start_renews_saved_signatures_near_expiry_under_a_new_serial() {
    let dir = ScratchDir::new();
    let file = dir.join("aged.test.zone");
    let signers = keys("aged.test", 1);
    let text = tiny_zone_text("aged.test", 7);
    let origin = onetdns_proto::Name::from_str("aged.test").unwrap();
    let covers_apex_ns = |record: &onetdns_proto::Record| {
        record.name.eq_ignore_case(&origin)
            && matches!(&record.rdata, onetdns_proto::RData::Unknown(46, raw)
                if raw[..2] == onetdns_proto::RecordType::NS.0.to_be_bytes())
    };
    // The NS RRset was signed 13 days ago: a day is left of the 14 a signature is valid, less
    // than the quarter reuse needs. The rest was signed a minute ago.
    let mut records: Vec<_> = signed_records(&text, &signers, 60)
        .into_iter()
        .filter(|record| !covers_apex_ns(record))
        .collect();
    records.extend(
        signed_records(&text, &signers, 13 * 86_400)
            .into_iter()
            .filter(covers_apex_ns),
    );
    let saved = save_signed(&file, records);
    let config = Config {
        zones: vec![signed_zone("aged.test", &file)],
        ..Config::default()
    };

    let build = start(&config, &signers);
    let zone = build.store.zone_exact(&origin).unwrap();
    assert_eq!(zone.soa().serial, 8);
    let aged = saved
        .records_of_type(onetdns_proto::RecordType(46))
        .into_iter()
        .find(covers_apex_ns)
        .unwrap();
    assert!(
        !zone
            .records_of_type(onetdns_proto::RecordType(46))
            .contains(&aged),
        "만료가 가까운 서명을 그대로 답했습니다"
    );
    let old = signatures(&saved);
    assert_eq!(
        signatures(zone)
            .iter()
            .filter(|raw| !old.contains(raw))
            .count(),
        2,
        "NS 와 serial 을 올린 SOA 말고도 다시 서명했습니다"
    );
    assert_eq!(build.unsaved, [unsaved(&origin, true)]);
}

#[test]
/// An operator who changes a record and leaves its RRSIG would get that RRSIG served
/// unverified, so a file changed since this server saved it is signed again whole.
fn a_start_signs_a_saved_zone_changed_since_again_whole() {
    let dir = ScratchDir::new();
    let file = dir.join("touched.test.zone");
    let signers = keys("touched.test", 1);
    let saved = save_signed(
        &file,
        signed_records(&tiny_zone_text("touched.test", 7), &signers, 60),
    );
    let text = std::fs::read_to_string(&file).unwrap();
    let changed = text.replace("192.0.2.1", "192.0.2.99");
    assert_ne!(changed, text);
    std::fs::write(&file, changed).unwrap();
    let config = Config {
        zones: vec![signed_zone("touched.test", &file)],
        ..Config::default()
    };

    let build = start(&config, &signers);
    let zone = build.store.zone_exact(saved.origin()).unwrap();
    assert_eq!(zone.soa().serial, 8);
    let old = signatures(&saved);
    assert!(
        signatures(zone).iter().all(|raw| !old.contains(raw)),
        "바뀐 파일의 서명을 다시 썼습니다"
    );
}

#[test]
/// Nothing tells what secondaries hold under the serial of a file this server never saved, so
/// what it signs goes out under a new serial, which the next start keeps.
fn a_start_signs_a_zone_file_this_server_never_saved_under_a_new_serial_it_saves() {
    let dir = ScratchDir::new();
    let file = dir.join("fresh.test.zone");
    std::fs::write(&file, tiny_zone_text("fresh.test", 7)).unwrap();
    let signers = keys("fresh.test", 1);
    let config = Config {
        zones: vec![signed_zone("fresh.test", &file)],
        ..Config::default()
    };
    let origin = onetdns_proto::Name::from_str("fresh.test").unwrap();

    let build = start(&config, &signers);
    assert_eq!(build.store.zone_exact(&origin).unwrap().soa().serial, 8);
    assert_eq!(build.unsaved, [unsaved(&origin, true)]);
    build.into_served().unwrap();
    let again = start(&config, &signers);
    assert_eq!(again.store.zone_exact(&origin).unwrap().soa().serial, 8);
    assert!(
        again.unsaved.is_empty(),
        "저장한 영역을 다음 시작에 다시 서명했습니다"
    );
}

#[test]
/// The file is served as it is only when signing it again gives the file. Otherwise what
/// signing drops stays served under the serial secondaries hold.
fn a_start_saves_a_signed_zone_without_what_signing_drops() {
    let dir = ScratchDir::new();
    let file = dir.join("dropped.test.zone");
    let signers = keys("dropped.test", 1);
    let mut records = signed_records(&tiny_zone_text("dropped.test", 7), &signers, 60);
    // Signing gives no signature for a name the zone does not have.
    let gone = onetdns_proto::Name::from_str("gone.dropped.test").unwrap();
    let mut stray = records
        .iter()
        .find(|record| record.rtype.0 == 46)
        .unwrap()
        .clone();
    stray.name = gone.clone();
    records.push(stray);
    let saved = save_signed(&file, records);
    let config = Config {
        zones: vec![signed_zone("dropped.test", &file)],
        ..Config::default()
    };

    let build = start(&config, &signers);
    let zone = build.store.zone_exact(saved.origin()).unwrap();
    assert_eq!(
        zone.soa().serial,
        8,
        "서명이 버리는 레코드를 그대로 답했습니다"
    );
    assert!(!zone
        .records_of_type(onetdns_proto::RecordType(46))
        .iter()
        .any(|record| record.name.eq_ignore_case(&gone)));
}

/// `origin` served unsigned from `file`.
fn unsigned_zone(origin: &str, file: &std::path::Path) -> Config {
    Config {
        zones: vec![onetdns_config::ZoneConfig {
            dnssec_sign: false,
            ..signed_zone(origin, file)
        }],
        ..Config::default()
    }
}

#[test]
/// Left in the file, what signing added would go out as plain records, under the serial
/// secondaries hold with the signed zone.
fn turning_signing_off_removes_what_signing_added_under_a_new_serial() {
    let dir = ScratchDir::new();
    let file = dir.join("unsigned.test.zone");
    let signers = keys("unsigned.test", 1);
    let saved = save_signed(
        &file,
        signed_records(&tiny_zone_text("unsigned.test", 7), &signers, 60),
    );
    let origin = saved.origin().clone();
    let config = unsigned_zone("unsigned.test", &file);
    let parsed =
        onetdns_authority::parse_zone(&std::fs::read_to_string(&file).unwrap(), "unsigned.test")
            .unwrap();
    assert_eq!(
        requested_ds(&parsed.axfr_records(), &origin),
        [ds_record_text(
            "unsigned.test",
            &signers[0].1.signer.ds().unwrap()
        )],
        "경고가 이 서버가 등록하라고 한 DS 를 적지 않습니다"
    );

    let build = start(&config, &[]);
    let zone = build.store.zone_exact(&origin).unwrap();
    assert_eq!(
        zone.to_master_file(),
        onetdns_authority::parse_zone(&tiny_zone_text("unsigned.test", 8), "unsigned.test")
            .unwrap()
            .to_master_file(),
        "서명을 끈 영역은 서명하기 전의 영역에서 serial 만 올린 것이어야 합니다"
    );
    assert_eq!(build.unsaved, [unsaved(&origin, false)]);
    build.into_served().unwrap();
    assert!(
        !SourceDigest::of_marked(&std::fs::read_to_string(&file).unwrap()).1,
        "서명하지 않은 영역의 파일에 서명 표시를 남겼습니다"
    );

    let again = start(&config, &[]);
    assert_eq!(again.store.zone_exact(&origin).unwrap().soa().serial, 8);
    assert!(
        again.unsaved.is_empty(),
        "서명을 지워 저장한 파일을 다시 고쳤습니다"
    );
}

#[test]
/// Secondaries hold the serial served now, which may be past the file's.
fn turning_signing_off_moves_past_the_served_serial() {
    let dir = ScratchDir::new();
    let file = dir.join("served.test.zone");
    let signers = keys("served.test", 1);
    let saved = save_signed(
        &file,
        signed_records(&tiny_zone_text("served.test", 7), &signers, 60),
    );
    let served = onetdns_authority::ZoneStore::from_iter([onetdns_authority::parse_zone(
        &tiny_zone_text("served.test", 20),
        "served.test",
    )
    .unwrap()]);

    let build = build_zone_store(
        &unsigned_zone("served.test", &file),
        &Default::default(),
        &[],
        Some(Served {
            store: &served,
            signers: &signers,
        }),
        &CatalogSerials::beside(None),
    )
    .unwrap();
    assert_eq!(
        build.store.zone_exact(saved.origin()).unwrap().soa().serial,
        21,
        "답하던 serial 을 넘지 않았습니다"
    );
}

#[test]
/// The DNSSEC records of a file other than as this server saved it may be the operator's: a
/// zone signed elsewhere, or one edited since. Those go out as written.
fn a_zone_file_not_as_this_server_signed_it_keeps_its_dnssec_records() {
    let dir = ScratchDir::new();
    let signers = keys("presigned.test", 1);
    let records = signed_records(&tiny_zone_text("presigned.test", 7), &signers, 60);
    let signed = onetdns_authority::Zone::from_records(records.clone()).unwrap();
    let presigned = dir.join("presigned.zone");
    std::fs::write(&presigned, signed.to_master_file()).unwrap();
    let edited = dir.join("edited.zone");
    save_signed(&edited, records);
    let text = std::fs::read_to_string(&edited).unwrap();
    std::fs::write(&edited, text.replace("192.0.2.1", "192.0.2.99")).unwrap();

    for file in [presigned, edited] {
        let before = std::fs::read_to_string(&file).unwrap();
        let build = start(&unsigned_zone("presigned.test", &file), &[]);
        let zone = build.store.zone_exact(signed.origin()).unwrap();
        assert_eq!(zone.soa().serial, 7, "{}", file.display());
        assert_eq!(
            signatures(zone),
            signatures(&signed),
            "{}: 운영자의 서명을 지웠습니다",
            file.display()
        );
        assert!(build.unsaved.is_empty(), "{}", file.display());
        build.into_served().unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
    }
}

#[test]
fn a_store_build_publishes_a_catalog_of_the_zones_it_holds() {
    let dir = ScratchDir::new();
    for origin in ["a.test", "b.test"] {
        std::fs::write(
            dir.join(format!("{origin}.zone")),
            tiny_zone_text(origin, 1),
        )
        .unwrap();
    }
    let config = Config {
        zones_dir: Some(dir.to_path_buf()),
        catalog_serve: Some("catalog.test".to_string()),
        ..Config::default()
    };
    let build = build_zone_store(
        &config,
        &Default::default(),
        &[],
        None,
        &CatalogSerials::beside(None),
    )
    .unwrap();
    let catalog = build
        .store
        .zone_exact(&onetdns_proto::Name::from_str("catalog.test").unwrap())
        .expect("내보내는 카탈로그가 저장소에 없다");
    let mut members: Vec<String> =
        super::super::catalog::catalog_members(&catalog.axfr_records(), catalog.origin())
            .unwrap()
            .iter()
            .map(|member| member.to_ascii_lower())
            .collect();
    members.sort();
    assert_eq!(members, ["a.test", "b.test"]);
}
