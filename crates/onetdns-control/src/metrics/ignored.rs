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
mod tests {
    use super::*;

    #[test]
    fn ignored_domain_suffix_match() {
        let matches = |name: &str, d: &str| {
            IgnoredNames::new(&[d.to_string()])
                .matches(Name::from_str(name).unwrap().as_uncompressed_wire())
        };
        assert!(matches("a.b.tracking.test.", "tracking.test"));
        assert!(matches("tracking.test", "tracking.test"));
        assert!(!matches("nottracking.test", "tracking.test"));
        assert!(
            matches("A.B.Tracking.TEST", " Tracking.Test. "),
            "목록 항목의 대소문자, 끝의 점(.), 앞뒤 공백은 미리 정규화되어 판정을 바꾸지 않아야 합니다"
        );
        assert!(matches(".", ""), "빈 항목은 루트와 일치해야 합니다");
        let dotted = Name::from_labels(vec![b"tracking".to_vec(), b"test.".to_vec()]).unwrap();
        assert!(
            IgnoredNames::new(&[dotted.to_string()]).matches(dotted.as_uncompressed_wire()),
            "끝 라벨이 마침표로 끝나는 이름을 다시 읽지 못했습니다: {dotted}"
        );
        assert!(
            !matches("tracking.test", ""),
            "빈 항목은 루트에만 일치해야 합니다"
        );
    }
}
