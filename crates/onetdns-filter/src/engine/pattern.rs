//! Regex rules compiled in bundles.

use super::domain_set::NO_SOURCE;
use super::hits::HitCount;
use crate::regex::{Regex, RegexSet};

/// A regex rule and the list it came from.
#[derive(Debug, Clone, PartialEq)]
pub struct RegexRule {
    pub pattern: String,
    /// NO_SOURCE for a rule from no list.
    pub source: u32,
}

/// A rule from no list.
impl From<&str> for RegexRule {
    fn from(pattern: &str) -> Self {
        Self {
            pattern: pattern.to_string(),
            source: NO_SOURCE,
        }
    }
}

/// A regex rule ready to match.
#[derive(Debug)]
pub(super) struct CompiledRegex {
    pub(super) pattern: String,
    pub(super) source: u32,
    pub(super) regex: Regex,
    pub(super) hits: HitCount,
}

impl CompiledRegex {
    /// None for a rule that does not compile.
    fn new(rule: &RegexRule) -> Option<Self> {
        Some(Self {
            pattern: rule.pattern.clone(),
            source: rule.source,
            regex: compile_isolated(&rule.pattern)?,
            hits: HitCount::default(),
        })
    }
}

#[derive(Debug, Default)]
/// Regex bundles; patterns are split across several so no one bundle grows too large.
pub(super) struct RegexMatcher {
    chunks: Vec<(RegexSet, Vec<CompiledRegex>)>,
    /// Rules from bundles that exceeded the size limit, checked one by one.
    individual: Vec<CompiledRegex>,
}

impl RegexMatcher {
    pub(super) fn find(&self, text: &str) -> Option<&CompiledRegex> {
        for (set, members) in &self.chunks {
            if set.is_match(text) {
                if let Some(rule) = members.iter().find(|rule| rule.regex.is_match(text)) {
                    return Some(rule);
                }
            }
        }
        self.individual
            .iter()
            .find(|rule| rule.regex.is_match(text))
    }

    pub(super) fn rules(&self) -> impl Iterator<Item = &CompiledRegex> {
        let bundled = self.chunks.iter().flat_map(|(_, members)| members);
        bundled.chain(&self.individual)
    }
}

/// A failure does not affect the others.
pub(super) fn compile_isolated(pattern: &str) -> Option<Regex> {
    match Regex::new(pattern) {
        Ok(re) => Some(re),
        Err(error) => {
            onetdns_core::warn!(event = "filter.regex_rule_skipped", pattern, error = %error, "Excluded one problematic regex rule");
            None
        }
    }
}

pub(super) fn build_regexes(rules: &[RegexRule]) -> RegexMatcher {
    const SET_CHUNK: usize = 32;
    let mut compiled: Vec<CompiledRegex> = rules.iter().filter_map(CompiledRegex::new).collect();

    let mut matcher = RegexMatcher::default();
    while !compiled.is_empty() {
        let rest = compiled.split_off(SET_CHUNK.min(compiled.len()));
        let chunk = std::mem::replace(&mut compiled, rest);
        match RegexSet::new(chunk.iter().map(|rule| rule.pattern.as_str())) {
            Ok(set) => matcher.chunks.push((set, chunk)),
            Err(error) => {
                onetdns_core::warn!(event = "filter.regex_bundle_split", error = %error, "Combined regex exceeds its size limit; checking this rule bundle rule by rule");
                matcher.individual.extend(chunk);
            }
        }
    }
    matcher
}

/// Compiles rules kept with something else, such as the record types they cover or what they
/// rewrite to.
pub(super) fn compile_with<T: Clone>(rules: &[(T, RegexRule)]) -> Vec<(T, CompiledRegex)> {
    rules
        .iter()
        .filter_map(|(with, rule)| Some((with.clone(), CompiledRegex::new(rule)?)))
        .collect()
}
