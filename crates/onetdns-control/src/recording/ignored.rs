use onetdns_proto::suffix_map::SuffixSet;
use onetdns_proto::Name;

/// An empty entry matches only the root; any other matches the name and all under it.
pub(super) struct IgnoredNames {
    root: bool,
    names: SuffixSet,
}

impl IgnoredNames {
    pub(super) fn new(list: &[String]) -> Self {
        let mut root = false;
        let mut keys = Vec::with_capacity(list.len());
        for entry in list {
            let entry = entry.trim();
            match Name::from_str(entry) {
                Ok(name) if name.is_root() => root = true,
                Ok(name) => keys.push(name.canonical_key()),
                Err(_) => onetdns_core::warn!(
                    event = "querylog.ignore_invalid",
                    entry = %entry,
                    "Query log ignore entry is not a DNS name and never matches"
                ),
            }
        }
        let names = SuffixSet::new(keys).unwrap_or_else(|_| {
            onetdns_core::warn!(
                event = "querylog.ignore_too_large",
                "Query log ignore list is too large; no names are ignored"
            );
            SuffixSet::default()
        });
        Self { root, names }
    }

    pub(super) fn matches(&self, wire: &[u8]) -> bool {
        if wire == [0] {
            return self.root;
        }
        self.names.covers(wire)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/recording/ignored.rs"]
mod tests;
