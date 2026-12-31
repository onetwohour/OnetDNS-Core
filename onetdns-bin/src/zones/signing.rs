mod rollover;

pub(crate) use rollover::rollover_restart;

use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use onetdns_authority::Zone;
use onetdns_config::ZoneConfig;
use onetdns_control::ChangeError;
use onetdns_core::fs::{read_regular_text, sync_folders, Staged};
use onetdns_core::signal::Signal;
use onetdns_core::{parallel, MutexExt};
use onetdns_dnssec::sign::{made_by_signing, SignAlgorithm, SIGNATURES_PER_THREAD};
use onetdns_proto::Name;
use zeroize::Zeroizing;

use super::{ZoneLedger, ZoneState};

pub(crate) fn zsk_path_for(zc: &onetdns_config::ZoneConfig) -> std::path::PathBuf {
    zc.dnssec_key.clone().unwrap_or_else(|| {
        let base = zc.file.clone().unwrap_or_default();
        std::path::PathBuf::from(format!("{}.key", base.display()))
    })
}

fn ksk_path_for(zc: &ZoneConfig) -> PathBuf {
    zc.dnssec_ksk.clone().unwrap_or_else(|| {
        let base = zc.file.clone().unwrap_or_default();
        PathBuf::from(format!("{}.ksk", base.display()))
    })
}

pub(crate) fn zone_is_split_key(zc: &ZoneConfig) -> bool {
    zc.dnssec_ksk.is_some() || ksk_path_for(zc).exists()
}

/// An existing key file carries its own.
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

pub(crate) fn spawn_resign_timer(
    zones: ZoneState,
    shutdown: Arc<Signal>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("dnssec-resign".into())
        .spawn(move || {
            while !shutdown.sleep(Duration::from_secs(86_400)) {
                resign_zones(&zones);
            }
        })
}

/// A zone with no signature due stays under the serial its secondaries hold.
fn resign_zones(zones: &ZoneState) {
    let origins: Vec<Name> = zones.signers.load().zones().cloned().collect();
    for origin in origins {
        // Read before the lock, old content or keys could overwrite a change made meanwhile.
        let mut ledger = zones.ledger.lock_recover();
        let store = zones.store.load();
        let Some(zone) = store.zone_exact(&origin) else {
            continue;
        };
        let Some(ctx) = zones.signer_of(zone) else {
            continue;
        };
        let resigned = resign_zone(zones, &mut ledger, zone, &ctx);
        drop(ledger);
        match resigned {
            Ok(false) => {}
            Ok(true) => {
                onetdns_core::info!(event = "dnssec.resigned", zone = %origin.to_ascii_lower(), "Re-signed RRSIGs and bumped the zone serial");
            }
            Err(error) => {
                onetdns_core::error!(event = "dnssec.resign_failed", zone = %origin.to_ascii_lower(), %error, "DNSSEC re-signing failed; keeping the existing signatures");
            }
        }
    }
}

fn resign_zone(
    zones: &ZoneState,
    ledger: &mut ZoneLedger,
    zone: &Zone,
    ctx: &ZoneSigningCtx,
) -> Result<bool, ChangeError> {
    if ctx.is_up_to_date(zone)? {
        return Ok(false);
    }
    let held = (zone.unpack(made_by_signing)?, zone.home().clone());
    zones.apply(&mut ledger.journals, held, Some(zone), "dnssec resign")?;
    Ok(true)
}

/// Key rolls and config changes swap this one handle.
pub(crate) type SharedZoneSigners = Arc<onetdns_core::SnapshotCell<ZoneSigners>>;

#[derive(Default)]
pub(crate) struct ZoneSigners(HashMap<Box<[u8]>, ZoneSigningCtx>);

impl ZoneSigners {
    pub(crate) fn load(zones: &[ZoneConfig]) -> Result<Self, String> {
        let signed: Vec<&ZoneConfig> = zones.iter().filter(|zone| zone.dnssec_sign).collect();
        create_missing_keys(&signed)?;
        // A key takes at least as long to read as the fastest signature to make.
        parallel::map(signed.len(), SIGNATURES_PER_THREAD, |at| {
            load_zone_signer(signed[at])
        })
        .into_iter()
        .collect()
    }

    pub(crate) fn of(&self, zone: &Name) -> Option<&ZoneSigningCtx> {
        let mut key = [0; 255];
        self.0.get(zone.canonical_key_into(&mut key)?)
    }

    fn zones(&self) -> impl Iterator<Item = &Name> {
        self.0.values().map(|ctx| &ctx.signer.owner)
    }
}

impl FromIterator<ZoneSigningCtx> for ZoneSigners {
    fn from_iter<I: IntoIterator<Item = ZoneSigningCtx>>(signers: I) -> Self {
        let keyed = |ctx: ZoneSigningCtx| (ctx.signer.owner.canonical_key().into(), ctx);
        Self(signers.into_iter().map(keyed).collect())
    }
}

pub(crate) type ZoneStoreHandle = Arc<onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>>;

#[derive(Clone)]
pub(crate) struct ZoneSigningCtx {
    pub(crate) signer: Arc<onetdns_dnssec::sign::ZoneSigner>,
    mode: onetdns_dnssec::sign::DenialMode,
}

impl ZoneSigningCtx {
    pub(crate) fn signs_like(&self, other: &Self) -> bool {
        self.mode == other.mode && self.signer.dnskeys() == other.signer.dnskeys()
    }

    pub(super) fn is_up_to_date(&self, zone: &Zone) -> Result<bool, String> {
        let (records, _share) = zone.unpack(made_by_signing)?.into_parts();
        Ok(self.plan(records, Some(zone)).is_unchanged())
    }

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

    /// `previous` must be signed by this server: other signatures would go out unverified.
    pub(crate) fn plan(
        &self,
        records: Vec<onetdns_proto::Record>,
        previous: Option<&Zone>,
    ) -> onetdns_dnssec::sign::Plan<'_> {
        let now = onetdns_core::unix_now();
        let previous = previous.into_iter().flat_map(Zone::all_records);
        onetdns_dnssec::sign::Plan::new(records, &self.signer, now, &self.mode, previous)
    }
}

fn random_seed() -> [u8; 32] {
    let mut s = [0u8; 32];
    onetdns_tls::sys::fill_random(&mut s);
    s
}

fn new_key_pem(algorithm: SignAlgorithm) -> Result<Zeroizing<String>, String> {
    // The file names no owner.
    let owner = onetdns_proto::Name::root();
    onetdns_dnssec::sign::ZoneSigner::generate_with(owner, random_seed(), algorithm)
        .to_pkcs8_pem()
        .ok_or_else(|| "Could not convert a new DNSSEC key to PKCS#8".to_string())
}

struct KeyFiles {
    zsk: PathBuf,
    ksk: Option<PathBuf>,
}

impl KeyFiles {
    fn of(zone: &ZoneConfig) -> Self {
        Self {
            zsk: zsk_path_for(zone),
            ksk: zone_is_split_key(zone).then(|| ksk_path_for(zone)),
        }
    }

    fn with_roles(self) -> impl Iterator<Item = (PathBuf, &'static str)> {
        std::iter::once((self.zsk, "ZSK")).chain(self.ksk.map(|ksk| (ksk, "KSK")))
    }
}

fn create_missing_keys(zones: &[&ZoneConfig]) -> Result<(), String> {
    let mut missing = BTreeMap::new();
    for zone in zones {
        let (algorithm, files) = (key_algorithm(zone)?, KeyFiles::of(zone));
        recover_active_zsk(&files.zsk)?;
        for (path, role) in files.with_roles() {
            let exists = path.try_exists();
            if !exists.map_err(|error| unread_key(role, &path, &error))? {
                missing.insert(path, (role, algorithm));
            }
        }
    }
    let missing: Vec<_> = missing.into_iter().collect();
    let unsaved = |(path, (role, _)): &(PathBuf, (&str, _)), error: &dyn std::fmt::Display| {
        let path = path.display();
        format!("Could not save {role} DNSSEC key '{path}': {error}")
    };
    let staged = parallel::map(missing.len(), SIGNATURES_PER_THREAD, |at| {
        let key @ (path, (_, algorithm)) = &missing[at];
        let pem = new_key_pem(*algorithm)?;
        Staged::write(path, true, |file| file.write_all(pem.as_bytes()))
            .map(|(staged, ())| staged)
            .map_err(|error| unsaved(key, &error))
    });
    let staged: Vec<Staged> = staged.into_iter().collect::<Result<_, _>>()?;
    for (key, file) in missing.iter().zip(&staged) {
        file.flush().map_err(|error| unsaved(key, &error))?;
    }
    for (key, file) in missing.iter().zip(staged) {
        file.put().map_err(|error| unsaved(key, &error))?;
    }
    sync_folders(missing.iter().map(|(path, _)| path.as_path()))
        .map_err(|error| format!("Could not save new DNSSEC keys: {error}"))?;
    for (path, (role, algorithm)) in &missing {
        onetdns_core::info!(event = "dnssec.key_created", key_role = role, path = %path.display(), key_algorithm = algorithm.number(), "Generated and saved DNSSEC signing keys");
    }
    Ok(())
}

fn unread_key(role: &str, path: &Path, error: &std::io::Error) -> String {
    format!(
        "Could not read {role} DNSSEC key '{}': {error}",
        path.display()
    )
}

fn read_key(role: &str, path: &Path) -> Result<Zeroizing<String>, String> {
    let pem = read_regular_text(path).map(Zeroizing::new);
    pem.map_err(|error| unread_key(role, path, &error))
}

/// No new key when a rollover key is there, as validators have not seen it.
fn recover_active_zsk(path: &Path) -> Result<(), String> {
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
    Ok(())
}

/// Different keys can share a key tag, so only the same key is already there.
fn is_new_key(
    key: &onetdns_dnssec::Dnskey,
    active: &onetdns_dnssec::Dnskey,
    published: &[onetdns_dnssec::Dnskey],
) -> bool {
    key != active && !published.contains(key)
}

fn load_zone_signer(zc: &ZoneConfig) -> Result<ZoneSigningCtx, String> {
    use onetdns_dnssec::sign::{DenialMode, Nsec3Params, ZoneSigner};
    let origin =
        Name::from_str(&zc.origin).map_err(|_| format!("Invalid DNS zone name: {}", zc.origin))?;
    let algorithm = key_algorithm(zc)?;
    let KeyFiles { zsk, ksk } = KeyFiles::of(zc);
    let zsk_pem = read_key("ZSK", &zsk)?;
    let signer = if let Some(ksk) = ksk {
        let ksk_pem = read_key("KSK", &ksk)?;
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
    for slot in [rollover::next_path(&zsk), rollover::prev_path(&zsk)] {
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
    if zc.dnssec_nsec3 && !onetdns_dnssec::sign::nsec3_fits(&origin) {
        return Err(format!(
            "The name of DNS zone '{}' leaves no room for the hashed names of NSEC3; remove `dnssec_nsec3`",
            zc.origin
        ));
    }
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
#[path = "../../tests/unit/zones/signing.rs"]
mod tests;
