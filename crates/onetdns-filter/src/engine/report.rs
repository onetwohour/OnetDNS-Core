use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::Ordering;

use onetdns_core::memory::tree_bytes;
use onetdns_proto::heap_block;

use super::domain_set::{DomainSet, NO_SOURCE};
use super::pattern::RegexRule;
use super::BlockEngine;

#[derive(Debug, Default, Clone)]
pub struct FilterLoadReport {
    pub rules_total: u64,
    pub rules_skipped: u64,

    pub unsupported_modifier: BTreeMap<String, u64>,

    pub invalid_regex: u64,

    pub invalid_pattern: u64,

    pub not_applicable: u64,
}

fn modifier_bytes(modifier: &str) -> usize {
    let (_, each) = tree_bytes::<String, u64>();
    each + heap_block(modifier.len())
}

impl FilterLoadReport {
    /// The bytes that a modifier not seen before adds.
    pub(crate) fn skip_unsupported(&mut self, modifier: &str) -> usize {
        let known = self.unsupported_modifier.len();
        let count = self.unsupported_modifier.entry(modifier.to_string());
        *count.or_default() += 1;
        match self.unsupported_modifier.len() - known {
            0 => 0,
            _ => modifier_bytes(modifier),
        }
    }

    pub(crate) fn held(&self) -> usize {
        let modifiers = self.unsupported_modifier.keys();
        modifiers.map(|modifier| modifier_bytes(modifier)).sum()
    }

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RuleKind {
    Block,
    Allow,
    Rewrite,
    Rpz,
    LocalZone,
}

impl RuleKind {
    pub fn name(self) -> &'static str {
        match self {
            RuleKind::Block => "block",
            RuleKind::Allow => "allow",
            RuleKind::Rewrite => "rewrite",
            RuleKind::Rpz => "rpz",
            RuleKind::LocalZone => "local_zone",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleHits {
    pub rule: String,
    pub kind: RuleKind,
    pub client: Option<String>,
    pub hits: u64,
}

#[derive(Debug, Clone)]
pub struct SourceStat {
    pub source: Option<String>,
    pub rules: u64,
    pub hits: u64,
}

impl BlockEngine {
    pub fn top_rule_hits(&self, n: usize) -> Vec<RuleHits> {
        let p = &self.parts;
        let mut hits: HashMap<(Cow<str>, RuleKind, Option<&str>), u64> = HashMap::new();
        let mut add = |client, kind, rule, count: u64| {
            if count > 0 {
                let sum = hits.entry((rule, kind, client)).or_default();
                *sum = sum.saturating_add(count);
            }
        };
        let lists = [
            (RuleKind::Block, p.block_sets()),
            (RuleKind::Allow, p.allow_sets()),
        ];
        for (kind, sets) in lists {
            for (rule, count) in sets.into_iter().flat_map(DomainSet::hit_entries) {
                add(None, kind, Cow::Owned(rule), count);
            }
        }
        for (name, rewrite) in p.rewrites.entries() {
            add(
                None,
                RuleKind::Rewrite,
                Cow::Borrowed(name),
                rewrite.hits.load(Ordering::Relaxed),
            );
        }
        for (kind, rule, count) in self.regex_rules() {
            if count > 0 {
                add(None, kind, Cow::Owned(format!("/{}/", rule.pattern)), count);
            }
        }
        for (rule, count) in p.rpz_qnames.hit_entries() {
            add(None, RuleKind::Rpz, rule, count);
        }
        for (rule, count) in p.local_zones.hit_entries() {
            add(None, RuleKind::LocalZone, Cow::Borrowed(rule), count);
        }
        for (client, kind, set) in self.clients.rule_sets() {
            for (rule, count) in set.hit_entries() {
                add(Some(client), kind, Cow::Owned(rule), count);
            }
        }

        let mut top: Vec<_> = hits.into_iter().collect();
        top.sort_unstable_by(|(a, a_hits), (b, b_hits)| b_hits.cmp(a_hits).then(a.cmp(b)));
        top.truncate(n);
        top.into_iter()
            .map(|((rule, kind, client), hits)| RuleHits {
                rule: rule.into_owned(),
                kind,
                client: client.map(str::to_string),
                hits,
            })
            .collect()
    }

    fn regex_rules(&self) -> impl Iterator<Item = (RuleKind, &RegexRule, u64)> {
        self.regexes.in_use(&self.parts.regexes)
    }

    fn regex_count(&self, kind: RuleKind) -> usize {
        self.regex_rules().filter(|rule| rule.0 == kind).count()
    }

    pub fn source_stats(&self) -> Vec<SourceStat> {
        let p = &self.parts;
        let mut agg: HashMap<u32, (u64, u64)> = HashMap::new();
        let mut count = |source, hits| {
            let e = agg.entry(source).or_default();
            e.0 += 1;
            e.1 += hits;
        };
        for set in p.domain_sets() {
            for (source, hits) in set.source_entries() {
                count(source, hits);
            }
        }
        for hits in p.local_zones.rule_hits().chain(p.rpz_qnames.rule_hits()) {
            count(NO_SOURCE, hits);
        }
        for (_, rewrite) in p.rewrites.entries() {
            count(rewrite.source, rewrite.hits.load(Ordering::Relaxed));
        }
        for (_, rule, hits) in self.regex_rules() {
            count(rule.source, hits);
        }

        let mut out: Vec<SourceStat> = agg
            .into_iter()
            .map(|(id, (rules, hits))| {
                let source = (id != NO_SOURCE).then(|| {
                    p.sources
                        .get(id as usize)
                        .cloned()
                        .unwrap_or_else(|| format!("source#{id}"))
                });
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
        let p = &self.parts;
        p.block_sets()
            .into_iter()
            .map(DomainSet::len)
            .sum::<usize>()
            + self.regex_count(RuleKind::Block)
            + p.rpz_qnames.block_count()
    }

    pub fn domain_storage_bytes(&self) -> usize {
        self.parts
            .domain_sets()
            .into_iter()
            .chain([
                self.parts.rpz_qnames.names(),
                self.parts.rpz_nsdnames.names(),
            ])
            .chain(self.clients.rule_sets().map(|(_, _, set)| set))
            .map(DomainSet::storage_bytes)
            .sum()
    }

    pub fn allow_count(&self) -> usize {
        let p = &self.parts;
        p.allow_sets()
            .into_iter()
            .map(DomainSet::len)
            .sum::<usize>()
            + self.regex_count(RuleKind::Allow)
            + p.rpz_qnames.allow_count()
    }

    pub fn load_report(&self) -> &FilterLoadReport {
        &self.parts.report
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/report.rs"]
mod tests;
