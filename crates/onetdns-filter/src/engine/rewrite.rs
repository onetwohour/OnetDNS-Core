//! Configured rewrites, and the values and exceptions of `$dnsrewrite` rules.

use std::collections::HashMap;

use onetdns_core::RewriteTarget;

use super::name::{normalize_str, suffixes};
use super::pattern::compile_isolated;
use crate::regex::Regex;

#[derive(Debug, Default)]
pub struct RewriteSet {
    pub(crate) exact: HashMap<Box<str>, RewriteTarget>,

    pub(crate) suffix: HashMap<Box<str>, RewriteTarget>,

    /// `$dnsrewrite` rules, in rule order. Each covers the name and every name under it.
    pub(crate) rules: HashMap<Box<str>, Vec<RewriteTarget>>,
}

impl RewriteSet {
    pub fn add_exact(&mut self, domain: &str, target: RewriteTarget) {
        self.exact
            .insert(normalize_str(domain).into_boxed_str(), target);
    }

    pub fn add_suffix(&mut self, domain: &str, target: RewriteTarget) {
        self.suffix
            .insert(normalize_str(domain).into_boxed_str(), target);
    }

    pub fn add_rule(&mut self, domain: &str, target: RewriteTarget) {
        self.rules
            .entry(normalize_str(domain).into_boxed_str())
            .or_default()
            .push(target);
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.suffix.is_empty() && self.rules.is_empty()
    }

    pub fn len(&self) -> usize {
        self.exact.len() + self.suffix.len() + self.rules.values().map(Vec::len).sum::<usize>()
    }

    /// Removes an exact entry only when it still holds `target`, and every `$dnsrewrite` rule
    /// with `target`.
    pub(crate) fn remove(&mut self, domain: &str, exact: bool, target: &RewriteTarget) {
        let key = normalize_str(domain);
        if exact {
            if self.exact.get(key.as_str()) == Some(target) {
                self.exact.remove(key.as_str());
            }
        } else if let Some(targets) = self.rules.get_mut(key.as_str()) {
            targets.retain(|t| t != target);
            if targets.is_empty() {
                self.rules.remove(key.as_str());
            }
        }
    }

    /// An exact match wins, then the longest suffix. On the same name a configured rewrite wins
    /// over `$dnsrewrite` rules, and of those the last one not `lifted` wins.
    pub(super) fn get(
        &self,
        normalized: &str,
        lifted: impl Fn(&RewriteTarget) -> bool,
    ) -> Option<&RewriteTarget> {
        if let Some(t) = self.exact.get(normalized) {
            return Some(t);
        }
        suffixes(normalized).find_map(|name| {
            self.suffix.get(name).or_else(|| {
                self.rules
                    .get(name)
                    .and_then(|targets| targets.iter().rev().find(|t| !lifted(t)))
            })
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
/// What a `$dnsrewrite` rule answers.
pub enum RewriteValue {
    NxDomain,
    Refused,
    NoData,
    NoResponse,
    Answer(RewriteTarget),
}

#[derive(Debug, Clone, PartialEq)]
/// An `@@` rule with `$dnsrewrite`. The `$dnsrewrite` rules with `value`, or all of them when it is
/// None, do not apply to the names it covers. Other rules still do.
pub struct RewriteException {
    /// A normalized name, covering it and every name under it, or a regex.
    pub pattern: String,
    pub regex: bool,
    pub value: Option<RewriteValue>,
}

/// [`RewriteException`]s by the name they cover, so a query looks up only its own name and its
/// parents.
#[derive(Debug, Default)]
pub(super) struct RewriteExceptions {
    names: HashMap<Box<str>, Vec<Option<RewriteValue>>>,
    regexes: Vec<(Regex, Option<RewriteValue>)>,
}

impl RewriteExceptions {
    /// Leaves out a regex that does not compile.
    pub(super) fn new(exceptions: &[RewriteException]) -> Self {
        let mut index = Self::default();
        for exception in exceptions {
            let value = exception.value.clone();
            if !exception.regex {
                index
                    .names
                    .entry(exception.pattern.as_str().into())
                    .or_default()
                    .push(value);
            } else if let Some(regex) = compile_isolated(&exception.pattern) {
                index.regexes.push((regex, value));
            }
        }
        index
    }

    /// Whether an exception covering `key` lifts the `$dnsrewrite` rules whose value passes
    /// `is_value`.
    pub(super) fn lift(&self, key: &str, is_value: impl Fn(&RewriteValue) -> bool) -> bool {
        let lifts = |value: &Option<RewriteValue>| value.as_ref().is_none_or(&is_value);
        let by_name = || {
            suffixes(key).any(|name| {
                self.names
                    .get(name)
                    .is_some_and(|values| values.iter().any(lifts))
            })
        };
        (!self.names.is_empty() && by_name())
            || self
                .regexes
                .iter()
                .any(|(regex, value)| lifts(value) && regex.is_match(key))
    }
}
