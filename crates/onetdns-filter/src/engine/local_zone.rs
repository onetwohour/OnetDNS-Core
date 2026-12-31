use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};

use onetdns_core::RewriteTarget;

use super::name::{covers, normalize_str, suffixes};

#[derive(Debug, Clone)]
pub enum LocalZoneAction {
    Deny,
    Refuse,
    Rewrite(RewriteTarget),
    Static(StaticZone),
    Transparent,
}

#[derive(Debug, Clone, Default)]
/// Names above a listed one get NODATA: NXDOMAIN would hide the listed name in caches.
pub struct StaticZone {
    zone: Box<str>,
    names: HashMap<Box<str>, RewriteTarget>,
    interior: HashSet<Box<str>>,
}

pub enum StaticAnswer<'a> {
    Data(&'a RewriteTarget),
    NoData,
    NxDomain,
}

impl StaticZone {
    pub fn new(zone: &str) -> Self {
        Self {
            zone: normalize_str(zone).into_boxed_str(),
            ..Self::default()
        }
    }

    pub fn insert(&mut self, name: &str, target: RewriteTarget) -> Result<(), String> {
        let name = normalize_str(name);
        let zone: &str = &self.zone;
        if !(zone.is_empty() || covers(zone, &name)) {
            return Err(format!("'{name}' is outside zone '{zone}'"));
        }
        if self.names.contains_key(name.as_str()) {
            return Err(format!("'{name}' has two answers"));
        }
        for parent in suffixes(&name).skip(1).take_while(|parent| *parent != zone) {
            self.interior.insert(parent.into());
        }
        self.names.insert(name.into_boxed_str(), target);
        Ok(())
    }

    pub fn answer(&self, normalized: &str) -> StaticAnswer<'_> {
        if let Some(target) = self.names.get(normalized) {
            StaticAnswer::Data(target)
        } else if normalized == &*self.zone || self.interior.contains(normalized) {
            StaticAnswer::NoData
        } else {
            StaticAnswer::NxDomain
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &RewriteTarget)> {
        self.names
            .iter()
            .map(|(name, target)| (name.as_ref(), target))
    }
}

#[derive(Debug)]
struct LocalZoneEntry {
    action: LocalZoneAction,
    hits: AtomicU64,
}

#[derive(Debug, Default)]
/// Apart from list rules, or a transparent zone would open subscribed blocklists too.
pub struct LocalZoneSet {
    zones: HashMap<Box<str>, LocalZoneEntry>,
}

impl LocalZoneSet {
    pub fn insert(&mut self, zone: &str, action: LocalZoneAction) -> Result<(), String> {
        let key = normalize_str(zone).into_boxed_str();
        if self.zones.contains_key(&key) {
            return Err(format!("Duplicate local zone: {key}"));
        }
        self.zones.insert(
            key,
            LocalZoneEntry {
                action,
                hits: AtomicU64::new(0),
            },
        );
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.zones.is_empty()
    }

    pub fn len(&self) -> usize {
        self.zones.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &LocalZoneAction)> {
        self.zones
            .iter()
            .map(|(zone, entry)| (zone.as_ref(), &entry.action))
    }

    /// The root zone has the empty key and comes last.
    pub(super) fn lookup(&self, normalized: &str) -> Option<(&str, &LocalZoneAction)> {
        suffixes(normalized)
            .chain((!normalized.is_empty()).then_some(""))
            .find_map(|rest| self.zones.get_key_value(rest))
            .map(|(zone, entry)| (zone.as_ref(), &entry.action))
    }

    pub(super) fn record_hit(&self, zone: &str) {
        if let Some(entry) = self.zones.get(zone) {
            entry.hits.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn hit_entries(&self) -> impl Iterator<Item = (&str, u64)> {
        self.zones
            .iter()
            .map(|(zone, entry)| (zone.as_ref(), entry.hits.load(Ordering::Relaxed)))
    }

    pub(super) fn rule_hits(&self) -> impl Iterator<Item = u64> + '_ {
        self.zones
            .values()
            .filter(|entry| !matches!(entry.action, LocalZoneAction::Transparent))
            .map(|entry| entry.hits.load(Ordering::Relaxed))
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/local_zone.rs"]
mod tests;
