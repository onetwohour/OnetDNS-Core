use std::collections::HashMap;

use onetdns_core::RewriteTarget;

use super::domain_set::NO_SOURCE;
use super::hits::HitCount;
use super::name::{normalize_str, suffixes};
use super::pattern::compile_isolated;
use crate::regex::Regex;

#[derive(Debug)]
pub(crate) struct Rewrite {
    pub(crate) target: RewriteTarget,
    pub(crate) source: u32,
    pub(super) hits: HitCount,
}

impl Rewrite {
    pub(crate) fn new(target: RewriteTarget, source: u32) -> Self {
        Self {
            target,
            source,
            hits: HitCount::default(),
        }
    }
}

#[derive(Debug, Default)]
pub struct RewriteSet {
    pub(crate) exact: HashMap<Box<str>, Rewrite>,

    pub(crate) suffix: HashMap<Box<str>, Rewrite>,

    pub(crate) rules: HashMap<Box<str>, Vec<Rewrite>>,
}

impl RewriteSet {
    pub fn add_exact(&mut self, domain: &str, target: RewriteTarget) {
        self.add_exact_src(domain, target, NO_SOURCE);
    }

    pub fn add_exact_src(&mut self, domain: &str, target: RewriteTarget, source: u32) {
        let rewrite = Rewrite::new(target, source);
        self.exact
            .insert(normalize_str(domain).into_boxed_str(), rewrite);
    }

    pub fn add_suffix(&mut self, domain: &str, target: RewriteTarget) {
        let rewrite = Rewrite::new(target, NO_SOURCE);
        self.suffix
            .insert(normalize_str(domain).into_boxed_str(), rewrite);
    }

    pub fn add_rule(&mut self, domain: &str, target: RewriteTarget) {
        self.add_rule_src(domain, target, NO_SOURCE);
    }

    pub fn add_rule_src(&mut self, domain: &str, target: RewriteTarget, source: u32) {
        self.rules
            .entry(normalize_str(domain).into_boxed_str())
            .or_default()
            .push(Rewrite::new(target, source));
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.suffix.is_empty() && self.rules.is_empty()
    }

    pub fn len(&self) -> usize {
        self.exact.len() + self.suffix.len() + self.rules.values().map(Vec::len).sum::<usize>()
    }

    pub(crate) fn remove(&mut self, domain: &str, exact: bool, target: &RewriteTarget) {
        let key = normalize_str(domain);
        if exact {
            if self
                .exact
                .get(key.as_str())
                .is_some_and(|rewrite| rewrite.target == *target)
            {
                self.exact.remove(key.as_str());
            }
        } else if let Some(rules) = self.rules.get_mut(key.as_str()) {
            rules.retain(|rewrite| rewrite.target != *target);
            if rules.is_empty() {
                self.rules.remove(key.as_str());
            }
        }
    }

    pub(super) fn get(
        &self,
        normalized: &str,
        lifted: impl Fn(&RewriteTarget) -> bool,
    ) -> Option<(&str, &Rewrite)> {
        if let Some((name, rewrite)) = self.exact.get_key_value(normalized) {
            return Some((name, rewrite));
        }
        suffixes(normalized).find_map(|name| {
            if let Some((name, rewrite)) = self.suffix.get_key_value(name) {
                return Some((&**name, rewrite));
            }
            let (name, rules) = self.rules.get_key_value(name)?;
            let rewrite = rules
                .iter()
                .rev()
                .find(|rewrite| !lifted(&rewrite.target))?;
            Some((&**name, rewrite))
        })
    }

    pub(super) fn entries(&self) -> impl Iterator<Item = (&str, &Rewrite)> {
        let single = self.exact.iter().chain(&self.suffix);
        let single = single.map(|(name, rewrite)| (&**name, rewrite));
        let rules = self
            .rules
            .iter()
            .flat_map(|(name, rules)| rules.iter().map(move |rewrite| (&**name, rewrite)));
        single.chain(rules)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum RewriteValue {
    NxDomain,
    Refused,
    NoData,
    NoResponse,
    Answer(RewriteTarget),
}

#[derive(Debug, Clone, PartialEq)]
/// `None` lifts every `$dnsrewrite` rule for the names it covers.
pub struct RewriteException {
    pub pattern: String,
    pub regex: bool,
    pub value: Option<RewriteValue>,
}

#[derive(Debug, Default)]
pub(super) struct RewriteExceptions {
    names: HashMap<Box<str>, Vec<Option<RewriteValue>>>,
    regexes: Vec<(Regex, Option<RewriteValue>)>,
}

impl RewriteExceptions {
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
