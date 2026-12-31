use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::JoinHandle;

use onetdns_core::fs::read_regular_text;
use onetdns_core::SnapshotCell;
use onetdns_dnssec::anchor::{extract_dnskey_rrset, AnchorManager};
use onetdns_dnssec::{Dnskey, Ds, Rrsig};
use onetdns_proto::{Name, Record};

use super::{JobSignals, RecursivePlan};
use crate::error::{BoxResult, Context};

/// A handle, as RFC 5011 updates change the anchors at run time.
pub(crate) type TrustAnchors = Arc<SnapshotCell<Vec<Ds>>>;

pub(crate) struct AnchorFile {
    pub(crate) anchors: Vec<Ds>,
    pub(crate) state: Option<AnchorManager>,
}

pub(crate) fn read_anchor_file(path: &Path) -> BoxResult<AnchorFile> {
    let text = read_regular_text(path).with_context(|| {
        format!(
            "Could not read the DNSSEC trust anchor file '{}'",
            path.display()
        )
    })?;
    parse_anchor_file(path, &text)
}

fn parse_anchor_file(path: &Path, text: &str) -> BoxResult<AnchorFile> {
    let file = if AnchorManager::is_state(text) {
        AnchorManager::deserialize(text)
            .ok_or_else(|| "The saved state is malformed".to_string())
            .and_then(|state| {
                if state.zone.is_root() {
                    Ok(AnchorFile {
                        anchors: state.active_ds(),
                        state: Some(state),
                    })
                } else {
                    Err("Only a root zone anchor is supported".to_string())
                }
            })
    } else {
        record_anchors(text).map(|anchors| AnchorFile {
            anchors,
            state: None,
        })
    }
    .map_err(|reason| {
        crate::anyhow!(format!(
            "Could not use the DNSSEC trust anchor file '{}': {reason}",
            path.display()
        ))
    })?;
    if file.anchors.is_empty() {
        return Err(crate::anyhow!(
            "DNSSEC trust anchor file '{}' has no root key this server can validate with",
            path.display()
        ));
    }
    Ok(file)
}

/// Leaves out revoked keys, non-zone keys and unsupported algorithms or digests.
fn record_anchors(text: &str) -> Result<Vec<Ds>, String> {
    let root = Name::root();
    let mut anchors = Vec::new();
    for record in onetdns_authority::parse_records(text, ".")?.iter() {
        let anchor = match record.rtype {
            onetdns_proto::RecordType::DS => Ds::from_record(record),
            onetdns_proto::RecordType::DNSKEY => Dnskey::from_record(record)
                .filter(|key| key.is_zone_key() && !key.is_revoked())
                .and_then(|key| Ds::from_dnskey(&key, &root, 2)),
            _ => continue,
        };
        if !record.name.is_root() {
            return Err("Only a root zone anchor is supported".to_string());
        }
        anchors.extend(anchor.filter(onetdns_dnssec::ds_is_supported));
    }
    Ok(anchors)
}

/// Reread on every build, or old keys would go on validating after the file changes.
pub(crate) fn forward_trust_anchors(anchor_file: Option<&Path>) -> BoxResult<Vec<Ds>> {
    match anchor_file {
        Some(path) => read_anchor_file(path).map(|file| file.anchors),
        None => Ok(onetdns_dnssec::anchor::root_trust_anchors()),
    }
}

/// None means the built-in anchors. A saved state that cannot be read is an error.
pub(crate) fn starting_anchors(plan: &RecursivePlan) -> BoxResult<Option<AnchorFile>> {
    match plan.dnssec_anchor_file.as_deref() {
        Some(path) => read_anchor_file(path).map(Some),
        None if plan.dnssec_rfc5011 => read_saved_anchors(&plan.anchor_state_file()),
        None => Ok(None),
    }
}

fn read_saved_anchors(path: &Path) -> BoxResult<Option<AnchorFile>> {
    match read_regular_text(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        read => {
            let text = read.with_context(|| {
                format!(
                    "Could not read the saved DNSSEC trust anchors '{}'",
                    path.display()
                )
            })?;
            parse_anchor_file(path, &text).map(Some)
        }
    }
}

pub(crate) struct Rfc5011 {
    pub(crate) file: PathBuf,
    pub(crate) state: Option<AnchorManager>,
    pub(crate) anchors: Arc<SnapshotCell<Vec<Ds>>>,
    pub(crate) fetcher: onetdns_recurse::Recursor,
}

impl Rfc5011 {
    pub(crate) fn spawn(mut self, signals: JobSignals) -> std::io::Result<JoinHandle<()>> {
        std::thread::Builder::new()
            .name("rfc5011".into())
            .spawn(move || {
                if !signals.installed() {
                    return;
                }
                let root = Name::root();
                let mut retry = onetdns_dnssec::anchor::MIN_REFRESH_SECS;
                loop {
                    let wait = match self.fetcher.fetch_zone_dnskey(&root) {
                        Ok(records) => {
                            let (keys, sigs) = extract_dnskey_rrset(&records, &root);
                            let now = onetdns_core::unix_now();
                            if self.observe(&keys, &sigs, now, &signals) {
                                retry = onetdns_dnssec::anchor::retry_secs(&keys);
                                onetdns_dnssec::anchor::refresh_secs(&keys, &sigs, now)
                            } else {
                                retry
                            }
                        }
                        Err(error) => {
                            onetdns_core::warn!(event = "dnssec.rfc5011_query_failed", error = %error, "Could not fetch the root DNSKEY for RFC 5011");
                            retry
                        }
                    };
                    if signals.sleep(wait) {
                        break;
                    }
                }
            })
    }

    /// False when the set was not taken in.
    fn observe(&mut self, keys: &[Record], sigs: &[Rrsig], now: u64, signals: &JobSignals) -> bool {
        let mut next = match &self.state {
            Some(state) => state.clone(),
            None => {
                let anchors = self.anchors.load();
                let root = Name::root();
                let trusted: Vec<Dnskey> = keys
                    .iter()
                    .filter_map(Dnskey::from_record)
                    .filter(|key| {
                        anchors
                            .iter()
                            .any(|ds| onetdns_dnssec::verify_ds(ds, key, &root).is_ok())
                    })
                    .collect();
                if trusted.is_empty() {
                    onetdns_core::warn!(event = "dnssec.rfc5011_no_matching_key", "No root DNSKEY matches the trust anchors, so RFC 5011 has no key to start from");
                    return false;
                }
                AnchorManager::bootstrap(root, trusted, now)
            }
        };
        if !next.update(keys, sigs, now) {
            onetdns_core::warn!(
                event = "dnssec.rfc5011_refused",
                "The root DNSKEY set is not signed by a trusted key; kept the trust anchor state"
            );
            return false;
        }
        let active = next.active_ds();
        if active.is_empty() {
            onetdns_core::error!(event = "dnssec.rfc5011_no_anchor_left", "The root DNSKEY set leaves no trusted root key; kept the current trust anchors. Put a current root anchor in the anchor file");
            return false;
        }
        // A replaced chain's job must not overwrite what its successor saves.
        if signals.stopped() {
            return false;
        }
        if let Err(error) =
            crate::atomic_file::atomic_write(&self.file, next.serialize().as_bytes())
        {
            onetdns_core::warn!(event = "dnssec.rfc5011_save_failed", error = %error, "Could not save the RFC 5011 trust anchor state; kept the previous one");
            return false;
        }
        self.state = Some(next);
        let current = self.anchors.load();
        if active.len() != current.len() || active.iter().any(|ds| !current.contains(ds)) {
            onetdns_core::info!(
                event = "dnssec.rfc5011_anchors_changed",
                anchors = active.len(),
                "Root trust anchors changed"
            );
            self.anchors.store(Arc::new(active));
        }
        true
    }
}

/// RFC 8145.
fn ta_signal_label(anchors: &[Ds]) -> Option<String> {
    let mut tags: Vec<u16> = anchors.iter().map(|anchor| anchor.key_tag).collect();
    tags.sort_unstable();
    tags.dedup();
    if tags.is_empty() {
        return None;
    }
    Some(format!(
        "_ta-{}",
        tags.iter()
            .map(|tag| format!("{tag:04x}"))
            .collect::<Vec<_>>()
            .join("-")
    ))
}

/// The anchors in use, or the signal would report a wrong state.
pub(crate) fn spawn_ta_signaling(
    plan: RecursivePlan,
    anchors: Arc<SnapshotCell<Vec<Ds>>>,
    signals: JobSignals,
) -> std::io::Result<JoinHandle<()>> {
    std::thread::Builder::new()
        .name("ta-signaling".into())
        .spawn(move || {
            if !signals.installed() {
                return;
            }
            loop {
                let current = anchors.load();
                if let Some(label) = ta_signal_label(&current) {
                    match Name::from_str(&label) {
                        Ok(name) => {
                            let recursor = plan.side_recursor().with_trust_anchors(current.to_vec());
                            match recursor.resolve(&name, onetdns_proto::RecordType(10)) {
                                Ok(_) => {
                                    onetdns_core::info!(event = "dnssec.ta_signal_sent", signal = %label, "Sent RFC 8145 trust anchor signal");
                                }
                                Err(error) => {
                                    onetdns_core::warn!(event = "dnssec.ta_signal_failed", signal = %label, error = ?error, "Could not send RFC 8145 trust anchor signal");
                                }
                            }
                        }
                        Err(_) => {
                            onetdns_core::warn!(event = "dnssec.ta_signal_too_long", anchors = current.len(), "The trust anchors' key tags do not fit in one DNS label; sent no RFC 8145 signal");
                        }
                    }
                }
                if signals.sleep(24 * 3600) {
                    break;
                }
            }
        })
}

#[cfg(test)]
#[path = "../../tests/unit/resolver/anchors.rs"]
mod tests;
