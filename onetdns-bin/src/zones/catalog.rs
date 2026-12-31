use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_config::Config;
use onetdns_core::signal::Signal;
use onetdns_core::{from_hex_array, to_hex, MutexExt};
use onetdns_proto::{Name, RData, Record};
use sha2::{Digest, Sha256};

use super::edit::{swap_zone_journaled, zone_records_without_closing_soa, Replaced};
use super::{serial_gt, ZoneState};

/// RFC 9432 forbids using a broken catalog.
pub(crate) fn catalog_members(records: &[Record], catalog: &Name) -> Result<Vec<Name>, String> {
    check_catalog_version(records, catalog)?;
    let node_labels = catalog.num_labels() + 2;
    let mut nodes: Vec<(Name, Name)> = records
        .iter()
        .filter_map(|record| match &record.rdata {
            RData::Ptr(member)
                if record.name.num_labels() == node_labels
                    && record.name.ends_with_ignore_case(catalog)
                    && record
                        .name
                        .labels()
                        .nth(1)
                        .is_some_and(|label| label.eq_ignore_ascii_case(b"zones")) =>
            {
                Some((
                    record.name.to_ascii_lower_name().into_owned(),
                    member.to_ascii_lower_name().into_owned(),
                ))
            }
            _ => None,
        })
        .collect();
    nodes.sort();
    nodes.dedup();
    if let Some(pair) = nodes.windows(2).find(|pair| pair[0].0 == pair[1].0) {
        return Err(format!(
            "The catalog member node {} has more than one PTR record",
            pair[0].0.to_ascii_lower()
        ));
    }
    let mut members: Vec<Name> = nodes.into_iter().map(|(_, member)| member).collect();
    members.sort();
    members.dedup();
    Ok(members)
}

/// Version 1, which BIND 9.11 introduced, lists members as version 2 of RFC 9432 does.
const SUPPORTED_CATALOG_VERSIONS: [&[u8]; 2] = [b"1", b"2"];

fn check_catalog_version(records: &[Record], catalog: &Name) -> Result<(), String> {
    let version_labels = catalog.num_labels() + 1;
    let mut versions: Vec<&Vec<Vec<u8>>> = records
        .iter()
        .filter_map(|record| match &record.rdata {
            RData::Txt(strings)
                if record.name.num_labels() == version_labels
                    && record.name.ends_with_ignore_case(catalog)
                    && record
                        .name
                        .labels()
                        .next()
                        .is_some_and(|label| label.eq_ignore_ascii_case(b"version")) =>
            {
                Some(strings)
            }
            _ => None,
        })
        .collect();
    // An RRset holds each record once, however often the transfer repeats it.
    versions.sort();
    versions.dedup();
    match versions.as_slice() {
        [] => Err("The catalog has no version TXT record".into()),
        [strings] => match strings.as_slice() {
            [version] if SUPPORTED_CATALOG_VERSIONS.contains(&version.as_slice()) => Ok(()),
            [version] => Err(format!(
                "The catalog schema version \"{}\" is not supported",
                version.escape_ascii()
            )),
            _ => Err(format!(
                "The catalog version TXT record holds {} strings rather than one",
                strings.len()
            )),
        },
        _ => Err("The catalog has more than one version TXT record".into()),
    }
}

pub(super) fn served_catalog(cfg: &Config) -> Option<Name> {
    let name = cfg.catalog_serve.as_deref()?;
    let origin = Name::from_str(name);
    if origin.is_err() {
        onetdns_core::error!(event = "authority.catalog_name_invalid", catalog = %name, "Invalid catalog zone name");
    }
    origin.ok()
}

/// So the publisher never replaces a zone another source put at that name.
const PUBLISHER: &str = "catalog publisher";

pub(super) fn is_published(zone: &onetdns_authority::Zone) -> bool {
    zone.source_name() == Some(PUBLISHER)
}

pub(super) fn build_catalog(
    store: &onetdns_authority::ZoneStore,
    origin: &Name,
    serials: &CatalogSerials,
    now: u64,
) -> Option<(onetdns_authority::Zone, Issued)> {
    let mut members: Vec<Name> = store
        .zones()
        .map(|zone| zone.origin().to_ascii_lower_name().into_owned())
        .filter(|member| !member.eq_ignore_case(origin))
        .collect();
    // The digest follows the order, and the store keeps no order.
    members.sort();
    let built = catalog_records(origin, &members).and_then(|mut records| {
        let issued = serials.next(catalog_digest(&records), now);
        records[0] = catalog_soa(origin, issued.serial);
        Ok((onetdns_authority::Zone::from_records(records)?, issued))
    });
    match built {
        Ok((zone, issued)) => Some((zone.with_source_name(Arc::from(PUBLISHER)), issued)),
        Err(error) => {
            onetdns_core::error!(event = "authority.catalog_build_failed", catalog = %origin.to_ascii_lower(), %error, "Could not build the catalog DNS zone");
            None
        }
    }
}

/// Serials follow Unix seconds, so one a second keeps them on the clock.
const PUBLISH_CHECK: Duration = Duration::from_secs(1);

pub(super) fn keep_catalog_current(zones: ZoneState, origin: Name, stop: &Signal) {
    let mut publisher = CatalogPublisher {
        zones,
        origin,
        seen: None,
    };
    while !stop.sleep(PUBLISH_CHECK) {
        publisher.check();
    }
}

struct CatalogPublisher {
    zones: ZoneState,
    origin: Name,
    seen: Option<u64>,
}

impl CatalogPublisher {
    fn check(&mut self) {
        self.zones.catalog_serials.save_pending();
        let store = self.zones.store.load();
        let origins = store.origin_set_id();
        if self.seen.replace(origins) != Some(origins) {
            self.republish(&store);
        }
    }

    /// A config rebuild meanwhile may have published its own or dropped the catalog.
    fn republish(&self, store: &onetdns_authority::ZoneStore) {
        let Some(held) = store
            .zone_exact(&self.origin)
            .filter(|zone| is_published(zone))
        else {
            return;
        };
        let serials = &self.zones.catalog_serials;
        let now = onetdns_core::unix_now();
        let Some((catalog, issued)) = build_catalog(store, &self.origin, serials, now) else {
            return;
        };
        if issued.serial == held.soa().serial {
            return;
        }
        let records = zone_records_without_closing_soa(held);
        let mut ledger = self.zones.ledger.lock_recover();
        let served = self.zones.store.load();
        if !served
            .zone_exact(&self.origin)
            .is_some_and(|zone| std::ptr::eq(zone, held))
        {
            return;
        }
        serials.record(issued, &self.origin, store);
        let replaced = Replaced {
            zone: held,
            records: &records,
        };
        let journals = &mut ledger.journals;
        swap_zone_journaled(&self.zones.store, journals, catalog, Some(replaced));
        self.zones.notify.enqueue(&self.origin, issued.serial);
    }
}

/// Must not change between builds: a consumer resets a member whose ID changes.
fn catalog_member_id(member: &Name) -> String {
    let mut h = onetdns_security::siphash::SipHasher13::new_with_keys(0, 0);
    h.write(member.to_ascii_lower().as_bytes());
    h.write(&[0xff]);
    format!("m{:016x}", h.finish())
}

/// A consumer transfers only when the serial rises, so none is ever issued twice.
pub(crate) struct CatalogSerials {
    /// None keeps the last issue in memory only.
    path: Option<PathBuf>,
    last: Mutex<Last>,
}

struct Last {
    issued: Option<Issued>,
    /// Tried again, so a restart whose clock went back cannot issue an old serial.
    saved: bool,
    /// A run of failures is logged once, and so is the save that ends it.
    failing: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Issued {
    serial: u32,
    digest: [u8; 32],
}

impl CatalogSerials {
    pub(crate) fn beside(config: Option<&Path>) -> Self {
        let path = config.map(|config| {
            let mut path = config.as_os_str().to_os_string();
            path.push(".catalog.state");
            PathBuf::from(path)
        });
        let issued = path.as_deref().and_then(read_issued);
        Self {
            path,
            last: Mutex::new(Last {
                issued,
                saved: true,
                failing: false,
            }),
        }
    }

    /// Nothing is issued until it is recorded.
    fn next(&self, digest: [u8; 32], now: u64) -> Issued {
        let serial = match self.last.lock_recover().issued {
            Some(last) if last.digest == digest => last.serial,
            Some(last) => next_serial(last.serial, now),
            None => clock_serial(now),
        };
        Issued { serial, digest }
    }

    pub(super) fn record(
        &self,
        issued: Issued,
        origin: &Name,
        store: &onetdns_authority::ZoneStore,
    ) {
        let mut last = self.last.lock_recover();
        if last.issued == Some(issued) {
            self.save(&mut last);
            return;
        }
        last.issued = Some(issued);
        last.saved = false;
        self.save(&mut last);
        let members = store.len() - usize::from(store.zone_exact(origin).is_some());
        onetdns_core::info!(event = "authority.catalog_published", catalog = %origin.to_ascii_lower(), members, serial = issued.serial, "Published catalog DNS zone");
    }

    pub(super) fn save_pending(&self) {
        self.save(&mut self.last.lock_recover());
    }

    fn save(&self, last: &mut Last) {
        let (Some(path), Some(issued), false) = (&self.path, last.issued, last.saved) else {
            return;
        };
        let text = format!("{} {}\n", issued.serial, to_hex(&issued.digest));
        match onetdns_core::fs::atomic_write(path, text.as_bytes()) {
            Ok(()) => {
                if last.failing {
                    onetdns_core::info!(event = "authority.catalog_serial_saved", path = %path.display(), serial = issued.serial, "Saved the catalog serial after earlier failures");
                }
                last.saved = true;
                last.failing = false;
            }
            Err(error) => {
                if !last.failing {
                    onetdns_core::warn!(event = "authority.catalog_serial_save_failed", path = %path.display(), %error, "Could not save the catalog serial; a restart may issue a lower one");
                }
                last.failing = true;
            }
        }
    }
}

/// A serial in decimal, a space, the digest in hex, and a newline.
const STATE_MAX_BYTES: u64 = 10 + 1 + 64 + 1;

fn read_issued(path: &Path) -> Option<Issued> {
    let read = match onetdns_core::fs::read_text_limited(path, STATE_MAX_BYTES) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        read => read.map_err(|error| error.to_string()),
    };
    match read
        .and_then(|text| parse_issued(&text).ok_or_else(|| "not a serial and a digest".into()))
    {
        Ok(issued) => Some(issued),
        Err(error) => {
            onetdns_core::warn!(event = "authority.catalog_serial_unreadable", path = %path.display(), %error, "Could not read the saved catalog serial; the next one follows the clock");
            None
        }
    }
}

fn parse_issued(text: &str) -> Option<Issued> {
    let mut fields = text.split_ascii_whitespace();
    let serial = fields.next()?.parse().ok()?;
    let digest = from_hex_array(fields.next()?)?;
    fields.next().is_none().then_some(Issued { serial, digest })
}

/// A clock set back cannot lower the serial.
fn next_serial(last: u32, now: u64) -> u32 {
    let clock = clock_serial(now);
    if serial_gt(clock, last) {
        clock
    } else {
        last.wrapping_add(1)
    }
}

fn clock_serial(now: u64) -> u32 {
    (now & u64::from(u32::MAX)) as u32
}

/// The SOA first, with serial 0 until one is issued.
fn catalog_records(origin: &Name, members: &[Name]) -> Result<Vec<Record>, String> {
    let apex = origin.to_ascii_lower();
    let mut records = Vec::with_capacity(members.len() + 3);
    records.push(catalog_soa(origin, 0));
    records.push(Record::new(
        origin.clone(),
        3600,
        RData::Ns(Name::from_str("invalid.").map_err(|_| "NS")?),
    ));
    records.push(Record::new(
        Name::from_str(&format!("version.{apex}")).map_err(|_| "version name")?,
        0,
        RData::Txt(vec![b"2".to_vec()]),
    ));
    for member in members {
        let id = catalog_member_id(member);
        let owner = Name::from_str(&format!("{id}.zones.{apex}")).map_err(|_| "member name")?;
        records.push(Record::new(owner, 0, RData::Ptr(member.clone())));
    }
    Ok(records)
}

fn catalog_soa(origin: &Name, serial: u32) -> Record {
    Record::new(
        origin.clone(),
        3600,
        RData::soa(onetdns_proto::Soa {
            mname: origin.clone(),
            rname: origin.clone(),
            serial,
            refresh: 3600,
            retry: 600,
            expire: 604_800,
            minimum: 0,
        }),
    )
}

/// Covers the catalog's name, so a renamed catalog is new content.
fn catalog_digest(records: &[Record]) -> [u8; 32] {
    let mut digest = Sha256::new();
    for record in records {
        let rdata = record.rdata.canonical();
        digest.update(record.name.canonical_key());
        digest.update(record.rtype.0.to_be_bytes());
        digest.update(record.ttl.to_be_bytes());
        // Without the length, one record's data could run into the next record's name.
        digest.update((rdata.len() as u64).to_be_bytes());
        digest.update(&rdata);
    }
    digest.finalize().into()
}

#[cfg(test)]
#[path = "../../tests/unit/zones/catalog.rs"]
mod tests;
