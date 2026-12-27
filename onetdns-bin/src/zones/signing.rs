//! Loads or creates signing keys for authoritative zones, rolls ZSKs and renews signatures.

/// Signing key rollover.
mod rollover;

pub(crate) use rollover::rollover_restart;

use std::sync::Arc;

use onetdns_core::fs::read_regular_text;
use onetdns_core::MutexExt;
use onetdns_dnssec::sign::SignAlgorithm;
use zeroize::Zeroizing;

use super::{zone_records_without_closing_soa, ZoneState};
use crate::atomic_file::atomic_write_private;
use crate::threads::sleep_or_shutdown;

pub(crate) fn zsk_path_for(zc: &onetdns_config::ZoneConfig) -> std::path::PathBuf {
    zc.dnssec_key.clone().unwrap_or_else(|| {
        let base = zc.file.clone().unwrap_or_default();
        std::path::PathBuf::from(format!("{}.key", base.display()))
    })
}

/// KSK and ZSK as separate keys.
pub(crate) fn zone_is_split_key(zc: &onetdns_config::ZoneConfig) -> bool {
    if zc.dnssec_ksk.is_some() {
        return true;
    }
    let base = zc.file.clone().unwrap_or_default();
    std::path::PathBuf::from(format!("{}.ksk", base.display())).exists()
}

/// The algorithm of the zone's new keys; an existing key file carries its own.
fn key_algorithm(zc: &onetdns_config::ZoneConfig) -> Result<SignAlgorithm, String> {
    if zc.dnssec_algorithm.is_empty() {
        return Ok(SignAlgorithm::default());
    }
    SignAlgorithm::from_str(&zc.dnssec_algorithm).ok_or_else(|| {
        format!(
            "DNS zone '{}' has an unknown `dnssec_algorithm`: {}",
            zc.origin, zc.dnssec_algorithm
        )
    })
}

/// Renews the signatures due in the signed zones once a day, before they expire.
pub(crate) fn spawn_resign_timer(
    zones: ZoneState,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("dnssec-resign".into())
        .spawn(move || {
            while !sleep_or_shutdown(86_400, &shutdown) {
                resign_zones(&zones);
            }
        })
}

/// Signs each signed zone that has signatures due again, under a new serial and reusing the others,
/// and saves it. A zone with none due stays under the serial its secondaries hold.
fn resign_zones(zones: &ZoneState) {
    let origins: Vec<onetdns_proto::Name> = zones
        .signers
        .load()
        .iter()
        .map(|(origin, _)| origin.clone())
        .collect();
    for origin in origins {
        // The zone and its keys are read under one lock. Read before it, the old content signed
        // again would overwrite a dynamic update, and old keys could sign a zone a config apply
        // replaced.
        let mut ledger = zones.ledger.lock_recover();
        let store = zones.store.load();
        let Some(zone) = store.zone_exact(&origin) else {
            continue;
        };
        let Some(ctx) = zones.signer_of(zone) else {
            continue;
        };
        let records = zone_records_without_closing_soa(zone);
        if ctx.sign_reusing(&records, &records).new_signatures == 0 {
            continue;
        }
        let resigned = zones.apply(&mut ledger.journals, zone, "dnssec resign");
        drop(ledger);
        if let Err(error) = resigned {
            onetdns_core::error!(event = "dnssec.resign_failed", zone = %origin.to_ascii_lower(), %error, "DNSSEC re-signing failed; keeping the existing signatures");
        } else {
            onetdns_core::info!(event = "dnssec.resigned", zone = %origin.to_ascii_lower(), "Re-signed RRSIGs and bumped the zone serial");
        }
    }
}

/// Signed zones and their keys. Key rolls and config changes swap this one handle.
pub(crate) type SharedZoneSigners =
    Arc<onetdns_core::SnapshotCell<Vec<(onetdns_proto::Name, ZoneSigningCtx)>>>;

pub(crate) type ZoneStoreHandle = Arc<onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>>;

#[derive(Clone)]
pub(crate) struct ZoneSigningCtx {
    pub(crate) signer: Arc<onetdns_dnssec::sign::ZoneSigner>,
    mode: onetdns_dnssec::sign::DenialMode,
}

impl ZoneSigningCtx {
    /// Whether `other` signs as this does: the same keys published, the same one in use and the
    /// same denial.
    pub(crate) fn signs_like(&self, other: &Self) -> bool {
        self.mode == other.mode && self.signer.dnskeys() == other.signer.dnskeys()
    }

    /// Logs the DS the parent zone needs for a zone these keys sign.
    pub(crate) fn log_signed(&self) {
        let Some(ds) = self.signer.ds() else {
            return;
        };
        let zone = self.signer.owner.to_ascii_lower();
        let kind = if self.signer.is_split() {
            "separate KSK/ZSK"
        } else {
            "CSK"
        };
        onetdns_core::info!(
            event = "dnssec.zone_signed",
            zone = %zone,
            ds = %ds_record_text(&zone, &ds),
            mode = kind,
            "DNSSEC signing finished; register the DS record shown here with the parent zone"
        );
    }

    /// Reuses signatures from `previous`, which must be records this server signed; signatures from
    /// elsewhere would go out unverified.
    pub(crate) fn sign_reusing(
        &self,
        records: &[onetdns_proto::Record],
        previous: &[onetdns_proto::Record],
    ) -> onetdns_dnssec::sign::Signed {
        onetdns_dnssec::sign::sign_zone_reusing(
            records,
            &self.signer,
            onetdns_core::unix_now(),
            &self.mode,
            previous,
        )
    }

    #[cfg(test)]
    /// NSEC denial with a generated key.
    pub(crate) fn nsec(signer: onetdns_dnssec::sign::ZoneSigner) -> Self {
        Self {
            signer: Arc::new(signer),
            mode: onetdns_dnssec::sign::DenialMode::Nsec,
        }
    }
}

fn random_seed() -> [u8; 32] {
    let mut s = [0u8; 32];
    onetdns_tls::sys::fill_random(&mut s);
    s
}

/// The private key file of a new key.
fn new_key_pem(algorithm: SignAlgorithm) -> Result<Zeroizing<String>, String> {
    // The file names no owner.
    let owner = onetdns_proto::Name::root();
    onetdns_dnssec::sign::ZoneSigner::generate_with(owner, random_seed(), algorithm)
        .to_pkcs8_pem()
        .ok_or_else(|| "Could not convert a new DNSSEC key to PKCS#8".to_string())
}

/// `algorithm` applies only to a new key; an existing file carries its own.
fn load_or_create_key_pem(
    path: &std::path::Path,
    label: &str,
    algorithm: SignAlgorithm,
) -> Result<Zeroizing<String>, String> {
    match read_regular_text(path) {
        Ok(pem) => return Ok(Zeroizing::new(pem)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(format!(
                "Could not read {label} DNSSEC key '{}': {error}",
                path.display()
            ));
        }
    }
    let pem = new_key_pem(algorithm)?;
    if let Err(e) = atomic_write_private(path, pem.as_bytes()) {
        return Err(format!(
            "Could not save {label} DNSSEC key '{}': {e}",
            path.display()
        ));
    }
    onetdns_core::info!(event = "dnssec.key_created", key_role = label, path = %path.display(), key_algorithm = algorithm.number(), "Generated and saved DNSSEC signing keys");
    Ok(pem)
}

/// The active ZSK at `path`, a new one only for a zone that has no ZSK yet. A promotion stopped
/// between its moves is put back first ([`rollover::recover_promotion`]); any other missing active
/// key beside a rollover key is refused: a new key would sign with what no validator has seen, and
/// the old one would hide that the active key was lost.
fn load_active_zsk(
    path: &std::path::Path,
    algorithm: SignAlgorithm,
) -> Result<Zeroizing<String>, String> {
    if rollover::recover_promotion(path).map_err(|e| {
        format!(
            "Could not put back the active ZSK '{}' that a stopped rollover moved: {e}",
            path.display()
        )
    })? {
        onetdns_core::warn!(event = "dnssec.zsk_promotion_recovered", path = %path.display(), "Put back the active ZSK that a stopped rollover had moved aside; the rollover resumes from the published key");
    }
    let rolling = [rollover::next_path(path), rollover::prev_path(path)];
    if !path.exists() && rolling.iter().any(|slot| slot.exists()) {
        return Err(format!(
            "The active ZSK '{}' is missing while its rollover keys exist; restore the active key rather than start with a new one",
            path.display()
        ));
    }
    load_or_create_key_pem(path, "ZSK", algorithm)
}

/// Whether `key` is not yet in the DNSKEY set of `active` and `published`. Different keys can share
/// a key tag, so only the same key is already there.
fn is_new_key(
    key: &onetdns_dnssec::Dnskey,
    active: &onetdns_dnssec::Dnskey,
    published: &[onetdns_dnssec::Dnskey],
) -> bool {
    key != active && !published.contains(key)
}

pub(crate) fn load_zone_signer(zc: &onetdns_config::ZoneConfig) -> Result<ZoneSigningCtx, String> {
    use onetdns_dnssec::sign::{DenialMode, Nsec3Params, ZoneSigner};
    let origin = onetdns_proto::Name::from_str(&zc.origin)
        .map_err(|_| format!("Invalid DNS zone name: {}", zc.origin))?;
    let base = zc.file.clone().unwrap_or_default();
    let zsk_path = zc
        .dnssec_key
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from(format!("{}.key", base.display())));
    let algorithm = key_algorithm(zc)?;
    let zsk_pem = load_active_zsk(&zsk_path, algorithm)?;

    let ksk_path = zc
        .dnssec_ksk
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from(format!("{}.ksk", base.display())));
    let split = zc.dnssec_ksk.is_some() || ksk_path.exists();
    let signer = if split {
        let ksk_pem = load_or_create_key_pem(&ksk_path, "KSK", algorithm)?;
        ZoneSigner::from_pkcs8_pems(zsk_pem.as_str(), Some(ksk_pem.as_str()), origin.clone())
            .ok_or_else(|| format!("DNS zone '{}' has a malformed ZSK or KSK", zc.origin))?
    } else {
        ZoneSigner::from_pkcs8_pem(zsk_pem.as_str(), origin.clone())
            .ok_or_else(|| format!("DNS zone '{}' has a malformed ZSK", zc.origin))?
    };

    if signer.algorithm() != algorithm {
        return Err(format!(
            "The stored key for DNS zone '{}' uses algorithm {}, but `dnssec_algorithm` is {}. Move the key files or change the setting to match",
            zc.origin,
            signer.algorithm().number(),
            algorithm.number()
        ));
    }

    let mut published: Vec<onetdns_dnssec::Dnskey> = Vec::new();
    let active = signer.dnskey();
    let mut add = |pem: &str, label: &str| -> Result<(), String> {
        if let Some(dk) = onetdns_dnssec::sign::zsk_dnskey_from_pkcs8_pem(pem) {
            if is_new_key(&dk, &active, &published) {
                onetdns_core::info!(event = "dnssec.additional_zsk_published", zone = %zc.origin, key_tag = dk.key_tag(), key_source = label, "Published an additional ZSK in DNSKEY responses");
                published.push(dk);
            }
            Ok(())
        } else {
            Err(format!(
                "DNS zone '{}' has a malformed additional ZSK: {label}",
                zc.origin
            ))
        }
    };
    if let Some(next_path) = &zc.dnssec_key_next {
        let pem = Zeroizing::new(read_regular_text(next_path).map_err(|error| {
            format!(
                "Could not read the next ZSK '{}': {error}",
                next_path.display()
            )
        })?);
        add(pem.as_str(), "pre-published next ZSK (dnssec_key_next)")?;
    }
    for slot in [
        rollover::next_path(&zsk_path),
        rollover::prev_path(&zsk_path),
    ] {
        match read_regular_text(&slot) {
            Ok(pem) => {
                let pem = Zeroizing::new(pem);
                add(pem.as_str(), "rollover slot key published in DNSKEY")?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "Could not read the rollover ZSK '{}': {error}",
                    slot.display()
                ));
            }
        }
    }
    let signer = if published.is_empty() {
        signer
    } else {
        signer.with_published_keys(published)
    };
    let mode = if zc.dnssec_nsec3 {
        DenialMode::Nsec3(Nsec3Params {
            iterations: zc.dnssec_nsec3_iterations,
            salt: Vec::new(),
        })
    } else {
        DenialMode::Nsec
    };
    Ok(ZoneSigningCtx {
        signer: Arc::new(signer),
        mode,
    })
}

/// The DS as a zone file line, as the parent zone takes it.
pub(super) fn ds_record_text(zone: &str, ds: &onetdns_dnssec::Ds) -> String {
    format!(
        "{zone} IN DS {} {} {} {}",
        ds.key_tag,
        ds.algorithm,
        ds.digest_type,
        onetdns_core::to_hex(&ds.digest).to_uppercase()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_core::test_scratch::ScratchDir;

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
}
