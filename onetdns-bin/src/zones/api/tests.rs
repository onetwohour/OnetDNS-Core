use super::*;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use onetdns_authority::ZoneSource;
use onetdns_core::test_scratch::ScratchDir;
use onetdns_dnssec::sign::ZoneSigner;
use onetdns_proto::DnsClass;

use crate::zones::signing::ZoneSigningCtx;
use crate::zones::testing::{serving, tiny_zone, tiny_zone_text};
use crate::zones::{build_zone_store, CatalogSerials, ZoneBuild};

fn served_from(zones: impl IntoIterator<Item = Zone>) -> ZoneState {
    serving(ZoneStore::from_iter(zones), CatalogSerials::beside(None))
}

fn running(toml: &str) -> SnapshotCell<Config> {
    SnapshotCell::from_pointee(Config::from_toml_str(toml).unwrap())
}

/// The zone `text` is, read from `file` as the config names it.
fn from_file(file: &Path, origin: &str, text: &str) -> Zone {
    std::fs::write(file, text).unwrap();
    onetdns_authority::source::load_zone_file(file, origin).unwrap()
}

fn serial(zones: &ZoneState, origin: &str) -> Option<u32> {
    zones
        .store
        .load()
        .zone_exact(&Name::from_str(origin).unwrap())
        .map(|zone| zone.soa().serial)
}

#[test]
/// Escaping would let a zone name overwrite any file.
fn safe_zone_key_rejects_path_traversal() {
    assert_eq!(safe_zone_key("Example.COM.").unwrap(), "example.com");
    assert_eq!(
        safe_zone_key("1.0.0.127.in-addr.arpa").unwrap(),
        "1.0.0.127.in-addr.arpa"
    );
    assert_eq!(
        safe_zone_key("xn--80ak6aa92e.com").unwrap(),
        "xn--80ak6aa92e.com"
    );

    for bad in [
        "/tmp/pwn",
        "..",
        "../../etc/passwd",
        "a/b",
        "a\\b",
        "c:\\windows\\temp\\x",
        "evil/../zone",
        "%2e%2e",
        "a/.zone",
        "",
        ".",
    ] {
        assert!(safe_zone_key(bad).is_err(), "{bad} 는 거부되어야 함");
    }
}

/// The error of each way to edit the zone at `origin`.
fn edit_errors(
    zones: &ZoneState,
    cfg: &SnapshotCell<Config>,
    origin: &str,
) -> [Option<ChangeError>; 4] {
    [
        zones
            .put(cfg, origin, &tiny_zone_text(origin, 2), false)
            .err(),
        zones.add_records(cfg, origin, "www IN A 192.0.2.9").err(),
        zones.delete_records(cfg, origin, "ns", "A", None).err(),
        zones.delete(cfg, origin).err(),
    ]
}

#[test]
/// The next transfer or read would undo the edit, and saving it in a file of the same name would
/// change a zone that is not served.
fn a_zone_kept_elsewhere_is_not_edited_through_the_api() {
    let dir = ScratchDir::new();
    let zones = served_from([
        tiny_zone("transferred.test", 1).with_source_name("secondary".into()),
        tiny_zone("member.test", 1).with_source_name("member of catalog.test".into()),
        tiny_zone("stored.test", 1).with_source_name("sqlite:zones.db:zones".into()),
    ]);
    let cfg = SnapshotCell::from_pointee(Config {
        zones_dir: Some(dir.to_path_buf()),
        ..Config::default()
    });
    for origin in ["transferred.test", "member.test", "stored.test"] {
        let file = dir.join(format!("{origin}.zone"));
        std::fs::write(&file, tiny_zone_text(origin, 1)).unwrap();
        let errors = edit_errors(&zones, &cfg, origin);
        assert!(
            errors
                .iter()
                .all(|error| matches!(error, Some(ChangeError::Refused(_)))),
            "{origin}: {errors:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            tiny_zone_text(origin, 1)
        );
        assert_eq!(serial(&zones, origin), Some(1));
    }
}

#[test]
fn a_zone_this_server_does_not_serve_has_nothing_to_edit() {
    let zones = served_from([]);
    let cfg = running("");
    let add = || zones.add_records(&cfg, "new.test", "www IN A 192.0.2.9");
    assert!(matches!(add(), Err(ChangeError::Missing(_))));
    assert!(matches!(
        zones.delete_records(&cfg, "new.test", "www", "A", None),
        Err(ChangeError::Missing(_))
    ));
    assert!(matches!(
        zones.delete(&cfg, "new.test"),
        Err(ChangeError::Missing(_))
    ));
    let created = zones
        .put(&cfg, "new.test", &tiny_zone_text("new.test", 1), false)
        .unwrap();
    assert!(
        !created.persisted,
        "저장할 디렉터리가 없는데 저장했다고 했습니다"
    );
    assert!(add().is_ok());
    assert!(matches!(zones.delete(&cfg, "new.test"), Ok(false)));
}

#[test]
/// The publisher rebuilds the catalog from the zones the store holds, so an edit would be
/// overwritten, and a deleted catalog is one the publisher no longer keeps current.
fn the_published_catalog_is_not_edited_through_the_api() {
    let origin = Name::from_str("cat.test").unwrap();
    let catalog = crate::zones::catalog::catalog_zone(
        &ZoneStore::from_iter([tiny_zone("a.test", 1)]),
        &origin,
        &CatalogSerials::beside(None),
        onetdns_core::unix_now(),
    )
    .unwrap();
    let zones = served_from([catalog]);
    let errors = edit_errors(
        &zones,
        &running("catalog_serve = \"Cat.Test.\"\n"),
        "cat.test",
    );
    assert!(
        errors
            .iter()
            .all(|error| matches!(error, Some(ChangeError::Refused(_)))),
        "게시하는 카탈로그를 고치게 두었습니다: {errors:?}"
    );
}

#[test]
/// Its file is read at every load, so deleting it would stop the next one.
fn a_zone_listed_in_the_configuration_is_not_deleted_through_the_api() {
    let dir = ScratchDir::new();
    let file = dir.join("listed.zone");
    let text = tiny_zone_text("listed.test", 1);
    let zones = served_from([from_file(&file, "listed.test", &text)]);
    let cfg = running("");
    assert!(matches!(
        zones.delete(&cfg, "listed.test"),
        Err(ChangeError::Refused(_))
    ));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), text);

    let added = zones
        .add_records(&cfg, "Listed.Test.", "www IN A 192.0.2.9\n")
        .unwrap();
    assert!(added.changed && added.persisted);
    assert!(
        std::fs::read_to_string(&file)
            .unwrap()
            .contains("www.listed.test"),
        "설정에 적힌 영역의 레코드는 그 파일에서 고칠 수 있어야 합니다"
    );
}

#[test]
/// A file is named for its zone only by habit, so an edit goes to the file the zone was read from,
/// and the watcher then finds the zone it saved.
fn a_directory_zone_is_saved_to_the_file_it_was_read_from() {
    let dir = ScratchDir::new();
    std::fs::write(dir.join("named.zone"), tiny_zone_text("d.test", 1)).unwrap();
    let cfg = Config {
        zones_dir: Some(dir.to_path_buf()),
        ..Config::default()
    };
    let (store, _) = build_zone_store(
        &cfg,
        &Default::default(),
        &[],
        None,
        &CatalogSerials::beside(None),
    )
    .and_then(ZoneBuild::into_served)
    .unwrap();
    let zones = serving(store, CatalogSerials::beside(None));
    let cfg = SnapshotCell::from_pointee(cfg);

    let added = zones
        .add_records(&cfg, "d.test", "www IN A 192.0.2.9")
        .unwrap();
    assert!(added.persisted);
    let files = || -> Vec<_> {
        std::fs::read_dir(&*dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect()
    };
    assert_eq!(files(), ["named.zone"]);
    let read = onetdns_authority::DirZoneSource::new(dir.to_path_buf())
        .poll()
        .unwrap()
        .unwrap();
    let origin = Name::from_str("d.test").unwrap();
    let store = zones.store.load();
    let served = store.zone_exact(&origin).unwrap();
    assert!(
        served.same_content(read.zone_exact(&origin).unwrap()),
        "감시자가 방금 저장한 영역을 바뀐 영역으로 봅니다"
    );
    assert_eq!(served.source_name(), Some(&*dir_source_name(&dir)));

    assert!(matches!(zones.delete(&cfg, "d.test"), Ok(true)));
    assert!(files().is_empty());
    assert_eq!(serial(&zones, "d.test"), None);
}

#[test]
/// A config apply swaps the zones before the config they came from is the running one, so an edit
/// reading the config in between would be saved where the old one says.
fn an_edit_waits_out_a_config_apply() {
    let (old, new) = (ScratchDir::new(), ScratchDir::new());
    let in_dir = |dir: &ScratchDir| Config {
        zones_dir: Some(dir.to_path_buf()),
        ..Config::default()
    };
    let zones = served_from([]);
    let cfg = SnapshotCell::from_pointee(in_dir(&old));
    let applying = config_write_lock().lock();
    std::thread::scope(|scope| {
        let edit = scope.spawn(|| {
            zones
                .put(&cfg, "new.test", &tiny_zone_text("new.test", 1), true)
                .map(|applied| applied.persisted)
        });
        std::thread::sleep(Duration::from_millis(300));
        cfg.store(Arc::new(in_dir(&new)));
        drop(applying);
        assert!(matches!(edit.join().unwrap(), Ok(true)));
    });
    assert!(new.join("new.test.zone").exists());
    assert!(
        !old.join("new.test.zone").exists(),
        "설정 적용 중에 들어온 편집을 옛 디렉터리에 저장했습니다"
    );
}

/// Keys for `origin`.
fn keys(origin: &str) -> (Name, ZoneSigningCtx) {
    let name = Name::from_str(origin).unwrap();
    let signer = ZoneSigner::generate(name.clone(), [5; 32]);
    (name, ZoneSigningCtx::nsec(signer))
}

#[test]
/// A tool that repeats its request would otherwise sign the zone and wake every secondary again.
fn an_edit_that_changes_nothing_leaves_the_zone_as_it_is() {
    for signed in [false, true] {
        let dir = ScratchDir::new();
        let file = dir.join("same.test.zone");
        let text = tiny_zone_text("same.test", 5);
        let zones = served_from([from_file(&file, "same.test", &text)]);
        if signed {
            zones.signers.store(Arc::new(vec![keys("same.test")]));
        }
        let cfg = running("");
        // The first edit signs the zone, whose file is not signed yet.
        zones
            .add_records(&cfg, "same.test", "www IN TXT \"a\"")
            .unwrap();
        let before = std::fs::read(&file).unwrap();
        let announced = zones.notify.queued();

        let again = [
            zones.add_records(&cfg, "same.test", "WWW IN TXT \"a\""),
            zones.put(
                &cfg,
                "same.test",
                &format!("www IN TXT \"a\"\n{text}"),
                false,
            ),
        ];
        for applied in again {
            let applied = applied.unwrap();
            assert!(!applied.changed, "바뀐 것이 없는데 영역을 바꿨습니다");
            assert_eq!((applied.serial, applied.records > 0), (6, true));
            assert_eq!((applied.persisted, applied.signed), (true, signed));
        }
        assert_eq!(serial(&zones, "same.test"), Some(6));
        assert_eq!(std::fs::read(&file).unwrap(), before);
        assert_eq!(zones.notify.queued(), announced);

        let later = format!("www IN TXT \"a\"\n{}", tiny_zone_text("same.test", 9));
        let applied = zones.put(&cfg, "same.test", &later, false).unwrap();
        assert!(
            applied.changed && applied.serial == 9,
            "serial 만 올린 영역도 바뀐 영역입니다"
        );
        let shorter = later.replace("www IN TXT", "www 60 IN TXT");
        assert!(
            zones
                .put(&cfg, "same.test", &shorter, false)
                .unwrap()
                .changed
        );
    }
}

#[test]
fn an_added_record_leaves_the_ttl_of_the_records_it_joins() {
    let text = format!("{}www 7200 IN A 192.0.2.8\n", tiny_zone_text("ttl.test", 1));
    let zones = served_from([onetdns_authority::parse_zone(&text, "ttl.test").unwrap()]);
    let cfg = running("");
    let www = Name::from_str("www.ttl.test").unwrap();
    let ttls = || -> Vec<u32> {
        let store = zones.store.load();
        let zone = store.zone_exact(&www.suffix(2)).unwrap();
        let answers = zone.query(&www, RecordType::A).answers;
        answers.iter().map(|record| record.ttl).collect()
    };
    let add = |record: &str| zones.add_records(&cfg, "ttl.test", record).unwrap();
    add("$TTL 300\nwww IN A 192.0.2.9");
    assert_eq!(ttls(), [7200, 7200]);
    add("www 60 IN A 192.0.2.10");
    assert_eq!(ttls(), [60, 60, 60]);
}

#[test]
fn a_record_is_deleted_by_its_data_however_it_is_written() {
    let zones = served_from([onetdns_authority::parse_zone(
        &format!(
            "{}www IN AAAA 2001:db8::1\nwww IN AAAA 2001:db8::2\nwww IN MX 10 mail\n",
            tiny_zone_text("data.test", 1)
        ),
        "data.test",
    )
    .unwrap()]);
    let cfg = running("");
    let delete = |rtype: &str, value: Option<&str>| {
        zones
            .delete_records(&cfg, "data.test", "www", rtype, value)
            .map(|(deleted, _)| deleted)
    };
    assert!(matches!(
        delete("AAAA", Some("2001:db8::3")),
        Err(ChangeError::Missing(_))
    ));
    for unreadable in ["2001:db8::zz", ""] {
        assert!(
            matches!(
                delete("AAAA", Some(unreadable)),
                Err(ChangeError::Invalid(_))
            ),
            "읽지 못한 값 {unreadable:?} 을 없는 레코드로 답했습니다"
        );
    }
    assert!(matches!(
        delete("aaaa", Some("2001:0DB8:0:0:0:0:0:1")),
        Ok(1)
    ));
    assert!(matches!(delete("15", Some("10 MAIL.Data.Test.")), Ok(1)));
    assert!(matches!(delete("TYPE28", None), Ok(1)));
    assert!(matches!(
        delete("NOSUCHTYPE", None),
        Err(ChangeError::Invalid(_))
    ));
    assert!(matches!(
        zones.delete_records(&cfg, "data.test", "@", "SOA", None),
        Err(ChangeError::Refused(_))
    ));
}

#[test]
/// Signing drops these records and makes its own, so a deletion would be counted and undone.
fn what_signing_makes_is_not_edited_in_a_zone_this_server_signs() {
    let dir = ScratchDir::new();
    let zones = served_from(["here.test", "plain.test"].map(|origin| {
        from_file(
            &dir.join(format!("{origin}.zone")),
            origin,
            &tiny_zone_text(origin, 1),
        )
    }));
    zones.signers.store(Arc::new(vec![keys("here.test")]));
    let cfg = running("");
    zones
        .add_records(&cfg, "here.test", "www IN A 192.0.2.9")
        .unwrap();
    let cds = "@ IN TYPE59 \\# 4 00010D02\n";
    assert!(matches!(
        zones.delete_records(&cfg, "here.test", "@", "CDS", None),
        Err(ChangeError::Refused(_))
    ));
    assert!(matches!(
        zones.add_records(&cfg, "here.test", cds),
        Err(ChangeError::Refused(_))
    ));
    assert_eq!(serial(&zones, "here.test"), Some(2));

    zones.add_records(&cfg, "plain.test", cds).unwrap();
    let (deleted, _) = zones
        .delete_records(&cfg, "plain.test", "@", "CDS", None)
        .unwrap();
    assert_eq!(deleted, 1);
}

#[test]
fn a_zone_is_put_only_under_its_own_name() {
    let dir = ScratchDir::new();
    let cfg = SnapshotCell::from_pointee(Config {
        zones_dir: Some(dir.to_path_buf()),
        ..Config::default()
    });
    let zones = served_from([tiny_zone("b.test", 1)]);
    assert!(matches!(
        zones.put(&cfg, "a.test", &tiny_zone_text("b.test", 2), false),
        Err(ChangeError::Invalid(_))
    ));
    assert_eq!(serial(&zones, "b.test"), Some(1));
    assert_eq!(std::fs::read_dir(&*dir).unwrap().count(), 0);
}

#[test]
fn a_create_replaces_no_zone_and_takes_no_name_the_config_uses() {
    let dir = ScratchDir::new();
    let zones = served_from([]);
    let cfg = running(&format!(
        "zones_dir = \"{}\"\ncatalog_serve = \"cat.test\"\n\n[[secondary]]\norigin = \"Sec.Test.\"\nprimary = \"192.0.2.53\"\n",
        dir.to_string_lossy().replace('\\', "/")
    ));
    let put = |origin: &str, serial: u32, only_new: bool| {
        zones
            .put(&cfg, origin, &tiny_zone_text(origin, serial), only_new)
            .map(|applied| (applied.serial, applied.persisted))
    };
    assert!(matches!(put("new.test", 1, true), Ok((1, true))));
    assert!(matches!(
        put("New.Test", 2, true),
        Err(ChangeError::Exists(_))
    ));
    assert!(matches!(put("new.test", 2, false), Ok((2, true))));
    for taken in ["sec.test", "cat.test"] {
        assert!(
            matches!(put(taken, 1, false), Err(ChangeError::Refused(_))),
            "설정이 쓰는 이름 {taken} 으로 영역을 만들었습니다"
        );
    }
    assert!(!dir.join("sec.test.zone").exists());
}

#[test]
/// The next start checks the saved file, so an edit brings the digest up to date and never leaves
/// the zone without the one the config requires.
fn an_edited_zone_passes_the_zonemd_check_of_the_next_load() {
    let dir = ScratchDir::new();
    let file = dir.join("digest.test.zone");
    let mut records = onetdns_authority::parse_records(
        &format!(
            "{}@ IN ZONEMD 1 1 1 {}\n",
            tiny_zone_text("digest.test", 1),
            "00".repeat(48)
        ),
        "digest.test",
    )
    .unwrap();
    let stale = Zone::from_records(records.clone())
        .unwrap()
        .to_master_file();
    onetdns_dnssec::refresh_zonemd(&mut records);
    let given = Zone::from_records(records).unwrap();
    let zones = served_from([from_file(&file, "digest.test", &given.to_master_file())]);
    let cfg = running("zonemd_check = true\nzonemd_reject_absence = true\n");
    let passes = || {
        let saved = onetdns_authority::source::load_zone_file(&file, "digest.test").unwrap();
        zonemd_ok(&saved, ZonemdPolicy::of(&cfg.load()))
    };

    zones
        .add_records(&cfg, "digest.test", "www IN A 192.0.2.9")
        .unwrap();
    assert!(passes(), "다음 시작이 거부할 영역을 저장했습니다");
    assert!(matches!(
        zones.delete_records(&cfg, "digest.test", "@", "ZONEMD", None),
        Err(ChangeError::Refused(_))
    ));
    for refused in [stale, tiny_zone_text("digest.test", 9)] {
        assert!(matches!(
            zones.put(&cfg, "digest.test", &refused, false),
            Err(ChangeError::Invalid(_))
        ));
    }
    assert!(passes());
}

#[test]
/// The dashboard sends a listed name back as is in delete requests.
fn listed_zone_record_name_resolves_to_the_same_owner() {
    let origin = Name::from_str("d.test").unwrap();
    for owner in ["api.d.test", "d.test"] {
        let record = Record {
            name: Name::from_str(owner).unwrap(),
            rtype: RecordType::A,
            class: DnsClass::IN,
            ttl: 300,
            rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 77)),
        };
        let json = onetdns_core::json::parse(&zone_record_json(&record)).unwrap();
        let listed = json.get("name").and_then(|v| v.as_str()).unwrap();
        let resolved = onetdns_authority::parse_name(listed, &origin).unwrap();
        assert!(
            resolved.eq_ignore_case(&record.name),
            "목록 이름 {listed} 이 {} 로 읽혔습니다",
            resolved.to_ascii_lower()
        );
    }
}

#[test]
/// The listed type goes back in delete requests too, so a type without a mnemonic keeps its
/// number.
fn a_listed_type_without_a_mnemonic_reads_back_as_itself() {
    let record = Record {
        name: Name::from_str("x.d.test").unwrap(),
        rtype: RecordType(65280),
        class: DnsClass::IN,
        ttl: 300,
        rdata: RData::Unknown(65280, vec![1, 2]),
    };
    let json = onetdns_core::json::parse(&zone_record_json(&record)).unwrap();
    let listed = json.get("type").and_then(|v| v.as_str()).unwrap();
    assert_eq!(
        record_type(listed),
        Some(record.rtype),
        "목록의 유형 {listed} 이 같은 유형으로 읽히지 않습니다"
    );
}
