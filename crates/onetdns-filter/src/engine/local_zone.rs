//! Configured local zones and the answers of static ones.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};

use onetdns_core::RewriteTarget;

use super::name::{covers, normalize_str, suffixes};

#[derive(Debug, Clone)]
/// What a configured local zone does to names under it.
pub enum LocalZoneAction {
    /// Block response; a plain allow rule wins over it.
    Deny,
    Refuse,
    /// Answers the zone and every name under it with the given records or the zero address.
    Rewrite(RewriteTarget),
    /// Only the listed names have answers; other names in the zone do not exist.
    Static(StaticZone),
    /// Lifts the enclosing local zone's action below here and resolves normally.
    Transparent,
}

#[derive(Debug, Clone, Default)]
/// Answers listed per name in a static zone. Names between a listed name and the zone exist without
/// data and get NODATA; with NXDOMAIN some resolvers would cache everything below as nonexistent,
/// and the listed names under them would vanish.
pub struct StaticZone {
    /// Normalized; the root zone is the empty string.
    zone: Box<str>,
    names: HashMap<Box<str>, RewriteTarget>,
    /// Names between the listed names and the zone name.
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

    /// Fails when the name is outside the zone or already has an answer.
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

    /// The zone name itself exists even without an answer.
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
    /// Counted only with hit tracking on.
    hits: AtomicU64,
}

#[derive(Debug, Default)]
/// Every configured local zone, kept apart from block, refuse, and rewrite rules. When zones
/// overlap on a name only the most specific applies; mixed in with the rest, a transparent zone
/// could not lift just the enclosing zone and would also open subscribed blocklists.
pub struct LocalZoneSet {
    zones: HashMap<Box<str>, LocalZoneEntry>,
}

impl LocalZoneSet {
    /// Rejects a zone that already exists.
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

    /// Strips one label at a time starting from the name itself, so the first zone found is the
    /// most specific. The root zone is stored under the empty key and checked last.
    pub(super) fn lookup(&self, normalized: &str) -> Option<(&str, &LocalZoneAction)> {
        suffixes(normalized)
            .chain((!normalized.is_empty()).then_some(""))
            .find_map(|rest| self.zones.get_key_value(rest))
            .map(|(zone, entry)| (zone.as_ref(), &entry.action))
    }

    /// Only for the zone whose action was applied.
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

    /// The hits of each zone that acts on names; a transparent one only lifts another.
    pub(super) fn rule_hits(&self) -> impl Iterator<Item = u64> + '_ {
        self.zones
            .values()
            .filter(|entry| !matches!(entry.action, LocalZoneAction::Transparent))
            .map(|entry| entry.hits.load(Ordering::Relaxed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// A name whose label holds a dot is not the name of separate labels, nor under their parent.
    fn a_static_name_keeps_its_labels() {
        let mut zone = StaticZone::new("corp.test");
        zone.insert("a.b.corp.test", RewriteTarget::Records(Vec::new()))
            .unwrap();
        zone.insert("x\\.y.corp.test", RewriteTarget::Records(Vec::new()))
            .unwrap();
        assert!(matches!(
            zone.answer("a.b.corp.test"),
            StaticAnswer::Data(_)
        ));
        assert!(matches!(
            zone.answer("a\\.b.corp.test"),
            StaticAnswer::NxDomain
        ));
        assert!(matches!(
            zone.answer("x\\.y.corp.test"),
            StaticAnswer::Data(_)
        ));
        assert!(
            matches!(zone.answer("y.corp.test"), StaticAnswer::NxDomain),
            "레이블 안의 점을 경계로 보고 상위 이름을 만들었습니다"
        );
        assert!(zone
            .insert("x\\.y.other.test", RewriteTarget::Records(Vec::new()))
            .is_err());
    }
}
