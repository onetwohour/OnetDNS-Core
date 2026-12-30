use super::*;
use onetdns_core::test_scratch::ScratchDir;

impl ZoneSigningCtx {
    /// NSEC denial with a generated key.
    pub(crate) fn nsec(signer: onetdns_dnssec::sign::ZoneSigner) -> Self {
        Self {
            signer: Arc::new(signer),
            mode: onetdns_dnssec::sign::DenialMode::Nsec,
        }
    }
}

#[test]
/// A zone a rebuild keeps must be what these keys would sign now.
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
/// A new serial has every secondary transfer the zone, so one goes out only when signatures are
/// due. It is saved to the zone's own file: in memory only, a restart would go back.
fn resigning_renews_and_saves_only_a_zone_with_signatures_due() {
    let dir = ScratchDir::new();
    let signed = |origin: &str, seconds_ago: u64| {
        let file = dir.join(format!("{origin}.zone"));
        let text = crate::zones::testing::tiny_zone_text(origin, 1);
        std::fs::write(&file, &text).unwrap();
        let name = onetdns_proto::Name::from_str(origin).unwrap();
        let signer = onetdns_dnssec::sign::ZoneSigner::generate(name.clone(), [5; 32]);
        let records = onetdns_dnssec::sign::sign_zone_with(
            &zone_records_without_closing_soa(
                &onetdns_authority::parse_zone(&text, origin).unwrap(),
            ),
            &signer,
            onetdns_core::unix_now() - seconds_ago,
            &onetdns_dnssec::sign::DenialMode::Nsec,
        );
        let zone = crate::zones::testing::kept_in(
            onetdns_authority::Zone::from_records(records).unwrap(),
            &file,
        )
        .with_source_digest(onetdns_authority::source::SourceDigest::of(text.as_bytes()));
        (zone, (name, ZoneSigningCtx::nsec(signer)), file)
    };
    // A signature is valid 14 days and renewed in its last quarter.
    let (due, due_keys, due_file) = signed("due.test", 13 * 86_400);
    let (fresh, fresh_keys, fresh_file) = signed("fresh.test", 86_400);
    let zones = crate::zones::testing::serving(
        onetdns_authority::ZoneStore::from_iter([due, fresh]),
        crate::zones::CatalogSerials::beside(None),
    );
    zones.signers.store(Arc::new(vec![due_keys, fresh_keys]));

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
/// The keys are those of the zone the config names, and a config apply may have replaced it
/// with one from a source.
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
    let signer = onetdns_dnssec::sign::ZoneSigner::generate(origin.clone(), [5; 32]);
    zones.signers.store(Arc::new(vec![(
        origin.clone(),
        ZoneSigningCtx::nsec(signer),
    )]));
    resign_zones(&zones);
    let store = zones.store.load();
    let zone = store.zone_exact(&origin).unwrap();
    assert_eq!(zone.soa().serial, 1);
    assert!(!crate::zones::has_apex_dnskey(&zone.axfr_records()));
}

#[test]
/// The parent rejects a DS whose algorithm is not the key's, and the zone then fails validation.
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
/// A new key would change every signature.
fn unreadable_dnssec_key_is_not_silently_replaced() {
    let dir = ScratchDir::new();
    let path = dir.join("binary-key");
    std::fs::write(&path, [0xff; 64]).unwrap();

    assert!(load_or_create_key_pem(&path, "test key", Default::default()).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), [0xff; 64]);
}

/// A signed zone in `dir`, with the path of its active ZSK.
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
    // The active key moved aside, the next one not yet moved in.
    std::fs::write(rollover::prev_path(&zsk), &active).unwrap();
    std::fs::write(rollover::next_path(&zsk), key_pem(2, algorithm)).unwrap();
    save_phase(&zsk, rollover::Phase::Publish);
    load_zone_signer(&config).unwrap();
    assert_eq!(
        std::fs::read_to_string(&zsk).unwrap(),
        active,
        "승격이 멈춘 뒤 시작하면서 활성 ZSK 를 되돌리지 않고 새 키를 만들었습니다"
    );
}

#[test]
/// A finished promotion leaves the old key in `.prev` too; putting it back for a lost active
/// key would sign with it again and use up the copy the operator restores from.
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
            load_active_zsk(&zsk, algorithm).is_err(),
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
    assert!(load_zone_signer(&config).is_err());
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
