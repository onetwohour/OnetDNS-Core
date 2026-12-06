//! What loading skipped, and the counts the dashboard shows.

use std::collections::{BTreeMap, HashMap};

use super::domain_set::{DomainSet, NO_SOURCE};
use super::BlockEngine;

#[derive(Debug, Default, Clone)]
/// Shown on the dashboard.
pub struct FilterLoadReport {
    pub rules_total: u64,
    pub rules_skipped: u64,

    /// Count per unsupported modifier.
    pub unsupported_modifier: BTreeMap<String, u64>,

    pub invalid_regex: u64,

    pub invalid_pattern: u64,

    /// Rules that mean nothing for DNS blocking.
    pub not_applicable: u64,
}

impl FilterLoadReport {
    pub(crate) fn absorb(&mut self, other: Self) {
        self.rules_total += other.rules_total;
        self.rules_skipped += other.rules_skipped;
        self.invalid_regex += other.invalid_regex;
        self.invalid_pattern += other.invalid_pattern;
        self.not_applicable += other.not_applicable;
        for (modifier, count) in other.unsupported_modifier {
            *self.unsupported_modifier.entry(modifier).or_default() += count;
        }
    }

    pub fn rules_applied(&self) -> u64 {
        self.rules_total.saturating_sub(self.rules_skipped)
    }

    pub fn to_json(&self) -> String {
        let mods: Vec<String> = self
            .unsupported_modifier
            .iter()
            .map(|(k, v)| format!("{}:{}", onetdns_core::json::escape(k), v))
            .collect();
        format!(
            "{{\"rules_total\":{},\"rules_applied\":{},\"rules_skipped\":{},\
             \"skip_reasons\":{{\"unsupported_modifier\":{{{}}},\"invalid_regex\":{},\"invalid_pattern\":{},\"not_applicable\":{}}}}}",
            self.rules_total,
            self.rules_applied(),
            self.rules_skipped,
            mods.join(","),
            self.invalid_regex,
            self.invalid_pattern,
            self.not_applicable
        )
    }
}

#[derive(Debug, Clone)]
pub struct SourceStat {
    pub source: String,
    pub rules: u64,
    pub hits: u64,
}

impl BlockEngine {
    pub fn top_rule_hits(&self, n: usize) -> Vec<(String, u64)> {
        let p = &self.parts;
        let mut out: Vec<(String, u64)> = Vec::new();
        for set in p.domain_sets() {
            for (k, c) in set.hit_entries() {
                if c > 0 {
                    out.push((k.to_string(), c));
                }
            }
        }
        for (zone, c) in p.local_zones.hit_entries() {
            if c > 0 {
                out.push((zone.to_string(), c));
            }
        }
        out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        out.truncate(n);
        out
    }

    pub fn source_stats(&self) -> Vec<SourceStat> {
        let p = &self.parts;
        let mut agg: HashMap<u32, (u64, u64)> = HashMap::new();
        for set in p.domain_sets() {
            for (src, hits) in set.source_entries() {
                let e = agg.entry(src).or_default();
                e.0 += 1;
                e.1 += hits;
            }
        }
        for hits in p.local_zones.rule_hits() {
            let e = agg.entry(NO_SOURCE).or_default();
            e.0 += 1;
            e.1 += hits;
        }

        let mut out: Vec<SourceStat> = agg
            .into_iter()
            .map(|(id, (rules, hits))| {
                let source = if id == NO_SOURCE {
                    "inline".to_string()
                } else {
                    p.sources
                        .get(id as usize)
                        .cloned()
                        .unwrap_or_else(|| format!("source#{id}"))
                };
                SourceStat {
                    source,
                    rules,
                    hits,
                }
            })
            .collect();
        out.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| a.source.cmp(&b.source)));
        out
    }

    pub fn block_count(&self) -> usize {
        self.parts.block.len()
            + self.parts.block_important.len()
            + self.parts.refuse.len()
            + self.parts.nodata.len()
            + self.parts.no_response.len()
            + self.parts.rewrite_refuse.len()
            + self.parts.rewrite_nodata.len()
            + self.parts.rewrite_nxdomain.len()
            + self.parts.regex_block.len()
            + self.parts.regex_block_important.len()
            + self.parts.regex_refuse.len()
            + self.parts.regex_nodata.len()
            + self.parts.regex_no_response.len()
            + self.parts.regex_nxdomain.len()
            + self.parts.regex_typed_block.len()
            + self.parts.regex_typed_block_except.len()
            + self
                .parts
                .typed_block
                .iter()
                .map(|(_, s)| s.len())
                .sum::<usize>()
    }

    pub fn domain_storage_bytes(&self) -> usize {
        self.parts
            .domain_sets()
            .into_iter()
            .map(DomainSet::storage_bytes)
            .sum::<usize>()
            + self
                .clients
                .iter()
                .map(|client| client.block.storage_bytes() + client.allow.storage_bytes())
                .sum::<usize>()
    }

    pub fn allow_count(&self) -> usize {
        let p = &self.parts;
        p.allow.len()
            + p.allow_important.len()
            + p.regex_allow.len()
            + p.regex_allow_important.len()
            + p.typed_allow.iter().map(|(_, s)| s.len()).sum::<usize>()
            + p.typed_allow_except
                .iter()
                .map(|(_, s)| s.len())
                .sum::<usize>()
            + p.regex_typed_allow.len()
            + p.regex_typed_allow_except.len()
    }

    pub fn load_report(&self) -> &FilterLoadReport {
        &self.parts.report
    }
}

#[cfg(test)]
mod tests {
    use onetdns_core::FilterEngine;
    use onetdns_proto::RecordType;

    use crate::engine::testing::{client, engine_with, name};
    use crate::engine::EngineParts;

    #[test]
    fn per_rule_hit_counting() {
        let mut parts = EngineParts::default();
        parts.block.add_suffix("ads.example.com");
        parts.block.add_suffix("tracker.net");
        let eng = engine_with(parts).with_hit_tracking(true);
        assert!(eng.hits_enabled());

        for _ in 0..3 {
            eng.verdict(&name("x.ads.example.com."), RecordType::A, &client());
        }
        eng.verdict(&name("tracker.net."), RecordType::A, &client());

        eng.verdict(&name("clean.test."), RecordType::A, &client());
        assert_eq!(
            eng.top_rule_hits(10),
            vec![
                ("ads.example.com".to_string(), 3),
                ("tracker.net".to_string(), 1)
            ]
        );

        eng.explain(&name("x.ads.example.com."), RecordType::A, &client());
        eng.verdict_uncounted(&name("x.ads.example.com."), RecordType::A, &client());
        assert_eq!(eng.top_rule_hits(10)[0], ("ads.example.com".to_string(), 3));

        eng.verdict_with_rule(&name("x.ads.example.com."), RecordType::A, &client());
        assert_eq!(eng.top_rule_hits(10)[0], ("ads.example.com".to_string(), 4));
    }

    #[test]
    /// Turning it on costs memory and time.
    fn hit_tracking_off_by_default() {
        let mut parts = EngineParts::default();
        parts.block.add_suffix("ads.example.com");
        let eng = engine_with(parts);
        assert!(!eng.hits_enabled());
        eng.verdict(&name("ads.example.com."), RecordType::A, &client());
        assert!(eng.top_rule_hits(10).is_empty(), "추적 꺼지면 카운트 0");
    }
}
