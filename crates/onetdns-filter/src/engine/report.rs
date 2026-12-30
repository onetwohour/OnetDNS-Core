//! What loading skipped, and the counts the dashboard shows.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};

use super::domain_set::{DomainSet, NO_SOURCE};
use super::pattern::{CompiledRegex, RegexMatcher};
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

/// What a rule is. The same text can be a rule of each kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RuleKind {
    Block,
    Allow,
    Rewrite,
    /// An RPZ query name trigger, whatever its action.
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
    /// A name, or a regex written as `/pattern/`.
    pub rule: String,
    pub kind: RuleKind,
    /// The name of the client entry the rule stands in.
    pub client: Option<String>,
    pub hits: u64,
}

#[derive(Debug, Clone)]
pub struct SourceStat {
    /// `None` for the rules of no list.
    pub source: Option<String>,
    pub rules: u64,
    pub hits: u64,
}

impl BlockEngine {
    /// The `n` rules hit most, each once for its kind and the client entry it stands in.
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
                add(None, kind, Cow::Borrowed(rule), count);
            }
        }
        for (name, rewrite) in p.rewrites.entries() {
            add(
                None,
                RuleKind::Rewrite,
                Cow::Borrowed(name),
                rewrite.hits.get(),
            );
        }
        for (kind, rule) in self.regex_rules() {
            let count = rule.hits.get();
            if count > 0 {
                add(None, kind, Cow::Owned(format!("/{}/", rule.pattern)), count);
            }
        }
        for (rule, count) in p.rpz_qnames.hit_entries() {
            add(None, RuleKind::Rpz, Cow::Borrowed(rule), count);
        }
        for (rule, count) in p.local_zones.hit_entries() {
            add(None, RuleKind::LocalZone, Cow::Borrowed(rule), count);
        }
        for (client, kind, set) in self.clients.rule_sets() {
            for (rule, count) in set.hit_entries() {
                add(Some(client), kind, Cow::Borrowed(rule), count);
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

    /// Every regex rule and the kind it is.
    fn regex_rules(&self) -> impl Iterator<Item = (RuleKind, &CompiledRegex)> {
        let block = [
            &self.regex_block,
            &self.regex_block_important,
            &self.regex_refuse,
            &self.regex_nodata,
            &self.regex_no_response,
            &self.regex_nxdomain,
        ];
        let block = block
            .into_iter()
            .flat_map(RegexMatcher::rules)
            .chain(self.regex_typed.iter().map(|(_, rule)| rule))
            .chain(self.regex_typed_except.iter().map(|(_, rule)| rule));
        let allow = [&self.regex_allow, &self.regex_allow_important];
        let allow = allow
            .into_iter()
            .flat_map(RegexMatcher::rules)
            .chain(self.regex_typed_allow.iter().map(|(_, rule)| rule))
            .chain(self.regex_typed_allow_except.iter().map(|(_, rule)| rule));
        let rewrite = self.regex_rewrites.iter().map(|(_, rule)| rule);
        block
            .map(|rule| (RuleKind::Block, rule))
            .chain(allow.map(|rule| (RuleKind::Allow, rule)))
            .chain(rewrite.map(|rule| (RuleKind::Rewrite, rule)))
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
            count(rewrite.source, rewrite.hits.get());
        }
        for (_, rule) in self.regex_rules() {
            count(rule.source, rule.hits.get());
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
            + p.regex_block.len()
            + p.regex_block_important.len()
            + p.regex_refuse.len()
            + p.regex_nodata.len()
            + p.regex_no_response.len()
            + p.regex_nxdomain.len()
            + p.regex_typed_block.len()
            + p.regex_typed_block_except.len()
            + p.rpz_qnames.block_count()
    }

    pub fn domain_storage_bytes(&self) -> usize {
        self.parts
            .domain_sets()
            .into_iter()
            .chain(self.parts.rpz_qnames.sets())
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
            + p.regex_allow.len()
            + p.regex_allow_important.len()
            + p.regex_typed_allow.len()
            + p.regex_typed_allow_except.len()
            + p.rpz_qnames.allow_count()
    }

    pub fn load_report(&self) -> &FilterLoadReport {
        &self.parts.report
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/report.rs"]
mod tests;
