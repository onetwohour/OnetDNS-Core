//! Names whose queries are left out of the query log and the statistics.

use onetdns_proto::suffix_map::SuffixMap;
use onetdns_proto::Name;

/// The query log ignore list, matched in one walk over the name however long the list is. An
/// empty entry matches only the root; any other entry matches that name and every name under it.
pub(super) struct IgnoredNames {
    root: bool,
    /// None when the list was too large to index; nothing is ignored then.
    names: Option<SuffixMap<()>>,
}

impl IgnoredNames {
    pub(super) fn new(list: &[String]) -> Self {
        let mut root = false;
        let mut keys = Vec::with_capacity(list.len());
        for entry in list {
            let entry = entry.trim();
            match Name::from_str(entry) {
                Ok(name) if name.is_root() => root = true,
                Ok(name) => keys.push((name.canonical_key(), ())),
                Err(_) => onetdns_core::warn!(
                    event = "querylog.ignore_invalid",
                    entry = %entry,
                    "Query log ignore entry is not a DNS name and never matches"
                ),
            }
        }
        keys.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        keys.dedup_by(|a, b| a.0 == b.0);
        let names = SuffixMap::new(keys).ok();
        if names.is_none() {
            onetdns_core::warn!(
                event = "querylog.ignore_too_large",
                "Query log ignore list is too large; no names are ignored"
            );
        }
        Self { root, names }
    }

    /// `wire` is an uncompressed name in any case.
    pub(super) fn matches(&self, wire: &[u8]) -> bool {
        if wire == [0] {
            return self.root;
        }
        self.names.as_ref().is_some_and(|names| names.any(wire))
    }
}

#[cfg(test)]
#[path = "../../tests/unit/metrics/ignored.rs"]
mod tests;
