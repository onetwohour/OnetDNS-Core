use super::*;
use onetdns_core::test_scratch::ScratchDir;

impl ZoneSigningCtx {
    pub(crate) fn nsec(signer: onetdns_dnssec::sign::ZoneSigner) -> Self {
        Self {
            signer: Arc::new(signer),
            mode: onetdns_dnssec::sign::DenialMode::Nsec,
        }
    }
}

impl ZoneSigners {
    pub(crate) fn generated(origins: &[&str], seed: u8) -> Self {
        let signer = |origin: &&str| {
            let origin = Name::from_str(origin).unwrap();
            onetdns_dnssec::sign::ZoneSigner::generate(origin, [seed; 32])
        };
        origins
            .iter()
            .map(signer)
            .map(ZoneSigningCtx::nsec)
            .collect()
    }

    pub(crate) fn only(&self) -> &ZoneSigningCtx {
        assert_eq!(self.0.len(), 1);
        self.0.values().next().unwrap()
    }
}

#[test]
fn signing_alike_needs_the_same_keys_in_the_same_roles_and_the_same_denial() {
    use onetdns_dnssec::sign::{DenialMode, ZoneSigner};

    let origin = onetdns_proto::Name::from_str("alike.test").unwrap();
    let ctx = |active: u8, published: u8, mode| {
        let extra = ZoneSigner::generate(origin.clone(), [published; 32]).dnskey();
        let signer = ZoneSigner::generate(origin.clone(), [active; 32]);
        ZoneSigningCtx {
            signer: Arc::new(signer.with_published_keys(vec![extra])),
            mode,
        }
    };
    let usual = ctx(1, 2, DenialMode::Nsec);
    assert!(usual.signs_like(&ctx(1, 2, DenialMode::Nsec)));
    assert!(
        !usual.signs_like(&ctx(2, 1, DenialMode::Nsec)),
        "서명에 쓰는 키가 바뀐 것을 보지 못했습니다"
    );
    assert!(
        !usual.signs_like(&ctx(1, 3, DenialMode::Nsec)),
        "공개한 키가 바뀐 것을 보지 못했습니다"
    );
    assert!(
        !usual.signs_like(&ctx(1, 2, DenialMode::Nsec3(Default::default()))),
        "부재 증명이 바뀐 것을 보지 못했습니다"
    );
}

#[test]
fn resigning_renews_and_saves_only_a_zone_with_signatures_due() {
    let dir = ScratchDir::new();
    let signed = |origin: &str, seconds_ago: u64| {
        let file = dir.join(format!("{origin}.zone"));
        let text = crate::zones::testing::tiny_zone_text(origin, 1);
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
        let zone = crate::zones::testing::kept_in(
            onetdns_authority::Zone::from_records(records).unwrap(),
            &file,
        )
        .with_source_digest(onetdns_authority::source::SourceDigest::of(text.as_bytes()));
        (zone, ZoneSigningCtx::nsec(signer), file)
    };
    // A signature is valid 14 days and renewed in its last quarter.
    let (due, due_keys, due_file) = signed("due.test", 13 * 86_400);
    let (fresh, fresh_keys, fresh_file) = signed("fresh.test", 86_400);
    let zones = crate::zones::testing::serving(
        onetdns_authority::ZoneStore::from_iter([due, fresh]),
        crate::zones::CatalogSerials::beside(None),
    );
    let signers = [due_keys, fresh_keys].into_iter().collect();
    zones.signers.store(Arc::new(signers));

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
    let zones = crate::zones::testing::serving(
        onetdns_authority::ZoneStore::from_iter([crate::zones::testing::tiny_zone(
            "taken.test",
            1,
        )
        .with_source_name("dir:zones".into())]),
        crate::zones::CatalogSerials::beside(None),
    );
    let signers = ZoneSigners::generated(&["taken.test"], 5);
    zones.signers.store(Arc::new(signers));
    resign_zones(&zones);
    let store = zones.store.load();
    let zone = store.zone_exact(&origin).unwrap();
    assert_eq!(zone.soa().serial, 1);
    assert!(!crate::zones::edit::has_apex_dnskey(&zone.axfr_records()));
}

#[test]
fn the_logged_ds_names_the_algorithm_of_the_key() {
    let origin = onetdns_proto::Name::from_str("example.test").unwrap();
    for algorithm in [
        SignAlgorithm::EcdsaP256,
        SignAlgorithm::Ed25519,
        SignAlgorithm::MlDsa44,
    ] {
        let signer = onetdns_dnssec::sign::ZoneSigner::generate_with(
            origin.clone(),
            random_seed(),
            algorithm,
        );
        let ds = signer.ds().unwrap();
        let fields: Vec<String> = ds_record_text("example.test", &ds)
            .split(' ')
            .map(str::to_string)
            .collect();
        assert_eq!(
            fields[..6],
            [
                "example.test".to_string(),
                "IN".to_string(),
                "DS".to_string(),
                ds.key_tag.to_string(),
                algorithm.number().to_string(),
                "2".to_string()
            ],
            "DS 의 알고리즘 번호가 키와 달라졌습니다"
        );
        assert_eq!(fields[6], onetdns_core::to_hex(&ds.digest).to_uppercase());
    }
}

#[test]
fn unreadable_dnssec_key_is_not_silently_replaced() {
    let dir = ScratchDir::new();
    let (config, zsk) = rolled_zone(&dir);
    std::fs::write(&zsk, [0xff; 64]).unwrap();

    assert!(ZoneSigners::load(&[config]).is_err());
    assert_eq!(std::fs::read(&zsk).unwrap(), [0xff; 64]);
}

#[test]
fn zones_get_a_key_each_unless_they_share_a_file_and_keep_it() {
    let dir = ScratchDir::new();
    let zone = |origin: &str, key: Option<&str>, ksk: Option<&str>| ZoneConfig {
        origin: origin.to_string(),
        file: Some(dir.join(format!("{origin}.zone"))),
        dnssec_sign: true,
        dnssec_key: key.map(|name| dir.join(name)),
        dnssec_ksk: ksk.map(|name| dir.join(name)),
        ..Default::default()
    };
    let zones = [
        zone("alone.test", None, None),
        zone("split.test", None, Some("split.ksk")),
        zone("shared.test", Some("shared.key"), None),
        zone("sharing.test", Some("shared.key"), None),
        ZoneConfig {
            dnssec_sign: false,
            ..zone("unsigned.test", None, None)
        },
    ];
    let keys = |signers: &ZoneSigners| {
        zones.each_ref().map(|zone| {
            let ctx = signers.of(&Name::from_str(&zone.origin).unwrap())?;
            Some(ctx.signer.dnskeys())
        })
    };
    let created = keys(&ZoneSigners::load(&zones).unwrap());
    let [alone, split, shared, sharing, unsigned] = &created;
    assert_eq!(
        split.as_ref().unwrap().len(),
        2,
        "KSK 를 따로 두지 않았습니다"
    );
    assert_eq!(shared, sharing, "같은 키 파일을 쓰는 영역의 키가 다릅니다");
    assert!(shared.is_some() && alone != shared && unsigned.is_none());
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|file| file.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    assert_eq!(
        files,
        [
            "alone.test.zone.key",
            "shared.key",
            "split.ksk",
            "split.test.zone.key"
        ]
    );
    assert_eq!(
        keys(&ZoneSigners::load(&zones).unwrap()),
        created,
        "저장한 키 대신 새 키를 만들었습니다"
    );
}

#[cfg(unix)]
#[test]
fn a_new_key_is_readable_only_by_its_owner() {
    use std::os::unix::fs::PermissionsExt;

    let dir = ScratchDir::new();
    let (config, zsk) = rolled_zone(&dir);
    ZoneSigners::load(&[config]).unwrap();
    let mode = std::fs::metadata(&zsk).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

fn rolled_zone(dir: &ScratchDir) -> (onetdns_config::ZoneConfig, std::path::PathBuf) {
    let file = dir.join("roll.test.zone");
    let zsk = dir.join("roll.test.zone.key");
    let config = onetdns_config::ZoneConfig {
        origin: "roll.test".to_string(),
        file: Some(file),
        dnssec_sign: true,
        ..Default::default()
    };
    (config, zsk)
}

fn key_pem(seed: u8, algorithm: SignAlgorithm) -> String {
    let signer = onetdns_dnssec::sign::ZoneSigner::generate_with(
        onetdns_proto::Name::root(),
        [seed; 32],
        algorithm,
    );
    signer.to_pkcs8_pem().unwrap().to_string()
}

fn save_phase(zsk: &std::path::Path, phase: rollover::Phase) {
    let state = rollover::RollState {
        phase,
        since: 0,
        ttl: 0,
    };
    std::fs::write(rollover::state_path(zsk), state.serialize()).unwrap();
}

#[test]
fn a_promotion_stopped_between_its_moves_resumes_with_the_key_it_had() {
    let dir = ScratchDir::new();
    let (config, zsk) = rolled_zone(&dir);
    let algorithm = key_algorithm(&config).unwrap();
    let active = key_pem(1, algorithm);
    std::fs::write(rollover::prev_path(&zsk), &active).unwrap();
    std::fs::write(rollover::next_path(&zsk), key_pem(2, algorithm)).unwrap();
    save_phase(&zsk, rollover::Phase::Publish);
    ZoneSigners::load(&[config]).unwrap();
    assert_eq!(
        std::fs::read_to_string(&zsk).unwrap(),
        active,
        "승격이 멈춘 뒤 시작하면서 활성 ZSK 를 되돌리지 않고 새 키를 만들었습니다"
    );
}

#[test]
fn a_lost_active_zsk_is_refused_unless_a_promotion_stopped_between_its_moves() {
    let cases = [
        (false, Some(rollover::Phase::Activate)),
        (false, Some(rollover::Phase::Publish)),
        (true, Some(rollover::Phase::Activate)),
        (true, None),
    ];
    for (next, phase) in cases {
        let dir = ScratchDir::new();
        let (config, zsk) = rolled_zone(&dir);
        let algorithm = key_algorithm(&config).unwrap();
        let old = key_pem(1, algorithm);
        std::fs::write(rollover::prev_path(&zsk), &old).unwrap();
        if next {
            std::fs::write(rollover::next_path(&zsk), key_pem(2, algorithm)).unwrap();
        }
        if let Some(phase) = phase {
            save_phase(&zsk, phase);
        }
        assert!(
            ZoneSigners::load(std::slice::from_ref(&config)).is_err(),
            "활성 ZSK 를 잃은 영역을 그대로 시작했습니다: .next {next}, 단계 {phase:?}"
        );
        assert!(
            !zsk.exists(),
            "끝난 승격의 이전 키를 활성 ZSK 로 되돌렸습니다: .next {next}, 단계 {phase:?}"
        );
        assert_eq!(
            std::fs::read_to_string(rollover::prev_path(&zsk)).unwrap(),
            old
        );
    }
}

#[test]
fn a_missing_active_zsk_beside_a_rollover_key_is_not_replaced() {
    let dir = ScratchDir::new();
    let (config, zsk) = rolled_zone(&dir);
    let algorithm = key_algorithm(&config).unwrap();
    std::fs::write(rollover::next_path(&zsk), key_pem(2, algorithm)).unwrap();
    assert!(ZoneSigners::load(&[config]).is_err());
    assert!(
        !zsk.exists(),
        "교체 중인 영역에 활성 ZSK 를 새로 만들었습니다"
    );
}

#[test]
fn different_keys_that_share_a_tag_are_both_published() {
    let key = |public_key: Vec<u8>| onetdns_dnssec::Dnskey {
        flags: 256,
        protocol: 3,
        algorithm: 13,
        public_key,
    };
    let (active, next) = (key(vec![1, 0, 0, 0]), key(vec![0, 0, 1, 0]));
    assert_eq!(active.key_tag(), next.key_tag());
    assert!(
        is_new_key(&next, &active, &[]),
        "키 태그만 같은 다른 키를 이미 게시한 키로 보았습니다"
    );
    assert!(!is_new_key(&active.clone(), &active, &[]));
}
