//! The sets a rule lands in, and adding a rule to its set or removing one that `$badfilter`
//! cancels.

use onetdns_core::RewriteTarget;
use onetdns_proto::RecordType;

use crate::engine::{DomainSet, EngineParts, RegexRule, RewriteException};

#[derive(Default)]
pub(super) struct Accum {
    pub(super) parts: EngineParts,

    /// Placements of `$badfilter` rules, removed once every rule has been read.
    pub(super) cancels: Vec<Placement>,

    pub(super) cur_source: u32,

    pub(super) domains_held: usize,

    /// Set while one list is parsed for a `ParsedList`: only domain entries are placed, and a
    /// line with any other rule sets `deferred_line` so its text is kept instead.
    pub(super) defer_others: bool,
    pub(super) deferred_line: bool,
}

impl Accum {
    pub(super) fn new() -> Self {
        Accum {
            cur_source: crate::engine::NO_SOURCE,
            ..Default::default()
        }
    }

    pub(super) fn register_source(&mut self, name: String) {
        self.cur_source = self.parts.sources.len() as u32;
        self.parts.sources.push(name);
    }

    pub(super) fn emit(&mut self, placement: Placement, badfilter: bool) {
        if self.defer_others && (badfilter || !matches!(placement, Placement::Domain { .. })) {
            self.deferred_line = true;
        } else if badfilter {
            self.cancels.push(placement);
        } else {
            self.domains_held += place(&mut self.parts, placement, self.cur_source);
        }
    }
}

/// The plain sets, each kept once for domain rules and once for regex rules.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Kind {
    Block,
    BlockImportant,
    Allow,
    AllowImportant,
    Refuse,
    Nodata,
    NoResponse,
    NxDomain,
}

impl Kind {
    pub(crate) const ALL: [Kind; 8] = [
        Kind::Block,
        Kind::BlockImportant,
        Kind::Allow,
        Kind::AllowImportant,
        Kind::Refuse,
        Kind::Nodata,
        Kind::NoResponse,
        Kind::NxDomain,
    ];

    pub(super) fn of(allow: bool, important: bool) -> Self {
        match (allow, important) {
            (true, true) => Kind::AllowImportant,
            (true, false) => Kind::Allow,
            (false, true) => Kind::BlockImportant,
            (false, false) => Kind::Block,
        }
    }
}

#[derive(Clone, PartialEq)]
pub(crate) enum Slot {
    Plain(Kind),
    Typed(RecordType),
    /// Every type except these, sorted and deduplicated.
    TypedExcept(Vec<RecordType>),
    TypedAllow(RecordType),
    TypedAllowExcept(Vec<RecordType>),
}

/// Where one rule lands. A `$badfilter` rule computes its placement the same way and removes it,
/// so it cancels only the rule written the same way without `$badfilter`.
pub(super) enum Placement {
    Domain {
        slot: Slot,
        domain: String,
        exact: bool,
    },
    Rewrite {
        domain: String,
        exact: bool,
        target: RewriteTarget,
    },
    Regex {
        slot: Slot,
        pattern: String,
    },
    RegexRewrite {
        pattern: String,
        target: RewriteTarget,
    },
    Client(crate::engine::ClientRule),
    RewriteException(RewriteException),
}

pub(super) fn plain_set(parts: &mut EngineParts, kind: Kind) -> &mut DomainSet {
    match kind {
        Kind::Block => &mut parts.block,
        Kind::BlockImportant => &mut parts.block_important,
        Kind::Allow => &mut parts.allow,
        Kind::AllowImportant => &mut parts.allow_important,
        Kind::Refuse => &mut parts.rewrite_refuse,
        Kind::Nodata => &mut parts.rewrite_nodata,
        Kind::NoResponse => &mut parts.no_response,
        Kind::NxDomain => &mut parts.rewrite_nxdomain,
    }
}

fn regex_list(parts: &mut EngineParts, kind: Kind) -> &mut Vec<RegexRule> {
    match kind {
        Kind::Block => &mut parts.regex_block,
        Kind::BlockImportant => &mut parts.regex_block_important,
        Kind::Allow => &mut parts.regex_allow,
        Kind::AllowImportant => &mut parts.regex_allow_important,
        Kind::Refuse => &mut parts.regex_refuse,
        Kind::Nodata => &mut parts.regex_nodata,
        Kind::NoResponse => &mut parts.regex_no_response,
        Kind::NxDomain => &mut parts.regex_nxdomain,
    }
}

fn domain_set(parts: &mut EngineParts, slot: Slot) -> &mut DomainSet {
    fn typed<K: PartialEq>(sets: &mut Vec<(K, DomainSet)>, key: K) -> &mut DomainSet {
        let idx = match sets.iter().position(|(known, _)| *known == key) {
            Some(idx) => idx,
            None => {
                sets.push((key, DomainSet::default()));
                sets.len() - 1
            }
        };
        &mut sets[idx].1
    }
    match slot {
        Slot::Plain(kind) => plain_set(parts, kind),
        Slot::Typed(t) => typed(&mut parts.typed_block, t),
        Slot::TypedExcept(excluded) => typed(&mut parts.typed_block_except, excluded),
        Slot::TypedAllow(t) => typed(&mut parts.typed_allow, t),
        Slot::TypedAllowExcept(excluded) => typed(&mut parts.typed_allow_except, excluded),
    }
}

/// Unlike `domain_set`, does not create a typed set that no rule has used.
fn existing_domain_set<'a>(parts: &'a mut EngineParts, slot: &Slot) -> Option<&'a mut DomainSet> {
    fn typed<'a, K: PartialEq>(
        sets: &'a mut [(K, DomainSet)],
        key: &K,
    ) -> Option<&'a mut DomainSet> {
        sets.iter_mut()
            .find(|(known, _)| known == key)
            .map(|(_, set)| set)
    }
    match slot {
        Slot::Plain(kind) => Some(plain_set(parts, *kind)),
        Slot::Typed(t) => typed(&mut parts.typed_block, t),
        Slot::TypedExcept(excluded) => typed(&mut parts.typed_block_except, excluded),
        Slot::TypedAllow(t) => typed(&mut parts.typed_allow, t),
        Slot::TypedAllowExcept(excluded) => typed(&mut parts.typed_allow_except, excluded),
    }
}

fn place(parts: &mut EngineParts, placement: Placement, src: u32) -> usize {
    match placement {
        Placement::Domain {
            slot,
            domain,
            exact,
        } => {
            let set = domain_set(parts, slot);
            let held = if set.is_empty() { 0 } else { set.held() };
            if exact {
                set.add_exact_src(&domain, src);
            } else {
                set.add_suffix_src(&domain, src);
            }
            return set.held() - held;
        }
        Placement::Rewrite {
            domain,
            exact,
            target,
        } => {
            if exact {
                parts.rewrites.add_exact_src(&domain, target, src);
            } else {
                parts.rewrites.add_rule_src(&domain, target, src);
            }
        }
        Placement::Regex { slot, pattern } => {
            let rule = RegexRule {
                pattern,
                source: src,
            };
            match slot {
                Slot::Plain(kind) => regex_list(parts, kind).push(rule),
                Slot::Typed(t) => parts.regex_typed_block.push((t, rule)),
                Slot::TypedExcept(excluded) => {
                    parts.regex_typed_block_except.push((excluded, rule))
                }
                Slot::TypedAllow(t) => parts.regex_typed_allow.push((t, rule)),
                Slot::TypedAllowExcept(excluded) => {
                    parts.regex_typed_allow_except.push((excluded, rule))
                }
            }
        }
        Placement::RegexRewrite { pattern, target } => {
            let rule = RegexRule {
                pattern,
                source: src,
            };
            parts.regex_rewrites.push((target, rule));
        }
        Placement::Client(rule) => parts.client_rules.push(rule),
        Placement::RewriteException(exception) => parts.rewrite_exceptions.push(exception),
    }
    0
}

fn cancel(parts: &mut EngineParts, placement: &Placement) {
    match placement {
        Placement::Domain {
            slot,
            domain,
            exact,
        } => {
            if let Some(set) = existing_domain_set(parts, slot) {
                if *exact {
                    set.remove_exact(domain);
                } else {
                    set.remove_suffix(domain);
                }
            }
        }
        Placement::Rewrite {
            domain,
            exact,
            target,
        } => parts.rewrites.remove(domain, *exact, target),
        Placement::Regex { slot, pattern } => {
            let other = |rule: &RegexRule| rule.pattern != *pattern;
            match slot {
                Slot::Plain(kind) => regex_list(parts, *kind).retain(other),
                Slot::Typed(t) => parts
                    .regex_typed_block
                    .retain(|(rt, rule)| rt != t || other(rule)),
                Slot::TypedExcept(excluded) => parts
                    .regex_typed_block_except
                    .retain(|(e, rule)| e != excluded || other(rule)),
                Slot::TypedAllow(t) => parts
                    .regex_typed_allow
                    .retain(|(rt, rule)| rt != t || other(rule)),
                Slot::TypedAllowExcept(excluded) => parts
                    .regex_typed_allow_except
                    .retain(|(e, rule)| e != excluded || other(rule)),
            }
        }
        Placement::RegexRewrite { pattern, target } => parts
            .regex_rewrites
            .retain(|(t, rule)| t != target || rule.pattern != *pattern),
        Placement::Client(rule) => parts.client_rules.retain(|r| r != rule),
        Placement::RewriteException(exception) => {
            parts.rewrite_exceptions.retain(|e| e != exception)
        }
    }
}

/// Runs after every rule has been read, so a `$badfilter` rule cancels its rule wherever it is.
pub(super) fn apply_badfilter(acc: &mut Accum) {
    for placement in std::mem::take(&mut acc.cancels) {
        cancel(&mut acc.parts, &placement);
    }
}
