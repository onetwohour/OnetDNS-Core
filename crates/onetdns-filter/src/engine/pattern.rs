//! Regex rules compiled in bundles.

use crate::regex::{Regex, RegexSet};

#[derive(Debug, Default)]
/// Regex bundles; patterns are split across several so no one bundle grows too large.
pub(super) struct RegexMatcher {
    chunks: Vec<(RegexSet, Vec<(String, Regex)>)>,
    /// Patterns from bundles that exceeded the size limit, checked one by one.
    individual: Vec<(String, Regex)>,
}

impl RegexMatcher {
    pub(super) fn find(&self, text: &str) -> Option<&str> {
        for (set, members) in &self.chunks {
            if set.is_match(text) {
                if let Some((pattern, _)) = members.iter().find(|(_, re)| re.is_match(text)) {
                    return Some(pattern);
                }
            }
        }
        self.individual
            .iter()
            .find(|(_, re)| re.is_match(text))
            .map(|(pattern, _)| pattern.as_str())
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

pub(super) fn build_regexes(patterns: &[String]) -> RegexMatcher {
    const SET_CHUNK: usize = 32;
    let mut compiled: Vec<(String, Regex)> = patterns
        .iter()
        .filter_map(|p| compile_isolated(p).map(|re| (p.clone(), re)))
        .collect();

    let mut matcher = RegexMatcher::default();
    while !compiled.is_empty() {
        let rest = compiled.split_off(SET_CHUNK.min(compiled.len()));
        let chunk = std::mem::replace(&mut compiled, rest);
        match RegexSet::new(chunk.iter().map(|(p, _)| p.as_str())) {
            Ok(set) => matcher.chunks.push((set, chunk)),
            Err(error) => {
                onetdns_core::warn!(event = "filter.regex_bundle_split", error = %error, "Combined regex exceeds its size limit; checking this rule bundle rule by rule");
                matcher.individual.extend(chunk);
            }
        }
    }
    matcher
}
