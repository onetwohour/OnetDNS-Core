use std::collections::HashMap;
use std::sync::atomic::AtomicU64;

use onetdns_core::memory::{map_entry_bytes, queue_entry_bytes};
use onetdns_core::RewriteTarget;
use onetdns_proto::heap_block;

use super::domain_set::NO_SOURCE;
use crate::names::{normalize_str, suffixes};

#[derive(Debug)]
pub(crate) struct Rewrite {
    pub(crate) target: RewriteTarget,
    pub(crate) source: u32,
    pub(super) hits: AtomicU64,
}

impl Rewrite {
    pub(crate) fn new(target: RewriteTarget, source: u32) -> Self {
        Self {
            target,
            source,
            hits: AtomicU64::new(0),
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

    /// The most that one more rule takes.
    pub(crate) fn rule_bytes(domain: &str, target: &RewriteTarget) -> usize {
        map_entry_bytes::<(Box<str>, Vec<Rewrite>)>()
            + heap_block(queue_entry_bytes::<Rewrite>())
            + heap_block(domain.len())
            + target.heap_bytes()
    }

    pub(super) fn held(&self) -> usize {
        let rules = self.entries();
        let rules = rules.map(|(name, rewrite)| Self::rule_bytes(name, &rewrite.target));
        rules.sum()
    }

    pub(crate) fn retain(&mut self, keep: impl Fn(&str, bool, &RewriteTarget) -> bool) {
        self.exact
            .retain(|name, rewrite| keep(name, true, &rewrite.target));
        self.rules.retain(|name, rules| {
            rules.retain(|rewrite| keep(name, false, &rewrite.target));
            !rules.is_empty()
        });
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

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RewriteValue {
    NxDomain,
    Refused,
    NoData,
    NoResponse,
    Answer(RewriteTarget),
}

impl RewriteValue {
    pub(super) fn heap_bytes(&self) -> usize {
        match self {
            Self::Answer(target) => target.heap_bytes(),
            _ => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
/// `None` lifts every `$dnsrewrite` rule for the names it covers.
pub struct RewriteException {
    pub domain: String,
    pub value: Option<RewriteValue>,
}

impl RewriteException {
    /// The most that it takes, here and in the index.
    pub(crate) fn held(&self) -> usize {
        let value = self.value.as_ref().map_or(0, RewriteValue::heap_bytes);
        queue_entry_bytes::<Self>()
            + map_entry_bytes::<(Box<str>, Vec<Option<RewriteValue>>)>()
            + heap_block(queue_entry_bytes::<Option<RewriteValue>>())
            + 2 * (heap_block(self.domain.capacity()) + value)
    }
}

#[derive(Debug, Default)]
pub(super) struct RewriteExceptions(HashMap<Box<str>, Vec<Option<RewriteValue>>>);

impl RewriteExceptions {
    pub(super) fn new(exceptions: &[RewriteException]) -> Self {
        let mut index = Self::default();
        for exception in exceptions {
            let values = index.0.entry(exception.domain.as_str().into());
            values.or_default().push(exception.value.clone());
        }
        index
    }

    pub(super) fn any(&self, key: &str, lifts: impl Fn(&Option<RewriteValue>) -> bool) -> bool {
        !self.0.is_empty()
            && suffixes(key).any(|name| {
                let values = self.0.get(name);
                values.is_some_and(|values| values.iter().any(&lifts))
            })
    }
}
