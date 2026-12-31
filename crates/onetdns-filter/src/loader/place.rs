use std::borrow::Cow;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashSet};
use std::io;

use onetdns_core::memory::{queue_entry_bytes, tree_bytes};
use onetdns_core::RewriteTarget;
use onetdns_proto::heap_block;

use crate::engine::{
    normalize_str, ClientRule, DomainSet, EngineParts, RegexAction, RegexRule, RewriteException,
    RewriteSet, SetEdits, TypeSet, TypedNames, NO_SOURCE,
};
use crate::names::{Edit, NameEdits};

#[derive(Default)]
pub(super) struct Accum {
    pub(super) parts: EngineParts,

    pub(super) sets: NameRules,

    pub(super) cancels: Vec<Placement>,

    pub(super) cur_source: u32,

    domains_held: usize,

    pub(super) rules_held: usize,

    pub(super) defer_others: bool,
    pub(super) deferred_line: bool,
}

impl Accum {
    pub(super) fn new() -> Self {
        Accum {
            cur_source: NO_SOURCE,
            ..Default::default()
        }
    }

    pub(super) fn held(&self) -> usize {
        self.domains_held + self.sets.table() + self.rules_held
    }

    pub(super) fn register_source(&mut self, name: String) {
        self.cur_source = self.parts.sources.len() as u32;
        self.parts.sources.push(name);
    }

    pub(super) fn emit(&mut self, placement: Placement, badfilter: bool) {
        if self.defer_others && (badfilter || !placement.is_name()) {
            self.deferred_line = true;
        } else if badfilter {
            self.rules_held += queue_entry_bytes::<Placement>() + placement.held();
            self.cancels.push(placement);
        } else {
            self.place(placement);
        }
    }

    fn place(&mut self, placement: Placement) {
        let source = self.cur_source;
        let parts = &mut self.parts;
        if !placement.is_name() {
            self.rules_held += placement.held();
        }
        match placement {
            Placement::Domain {
                kind,
                domain,
                exact,
            } => {
                let set = &mut self.sets.plain[kind as usize];
                let held = set.held();
                set.push(Edit::Add(source), &domain, exact);
                self.domains_held += set.held() - held;
            }
            Placement::Typed {
                allow,
                types,
                domain,
            } => {
                let names = self.sets.typed(allow, types);
                let held = names.held();
                names.push(Edit::Add(source), &normalize_str(&domain));
                self.domains_held += names.held() - held;
            }
            Placement::Rewrite {
                domain,
                exact,
                target,
            } => {
                if exact {
                    parts.rewrites.add_exact_src(&domain, target, source);
                } else {
                    parts.rewrites.add_rule_src(&domain, target, source);
                }
            }
            Placement::Regex { pattern, action } => parts.regexes.push(RegexRule {
                pattern,
                action,
                source,
            }),
            Placement::Client(rule) => parts.client_rules.push(rule),
            Placement::RewriteException(exception) => parts.rewrite_exceptions.push(exception),
        }
    }

    pub(super) fn apply_badfilter(&mut self) {
        let cancels = std::mem::take(&mut self.cancels);
        let (mut rewrites, mut regexes) = (HashSet::new(), HashSet::new());
        let (mut clients, mut exceptions) = (HashSet::new(), HashSet::new());
        for placement in &cancels {
            match placement {
                Placement::Domain {
                    kind,
                    domain,
                    exact,
                } => {
                    let set = &mut self.sets.plain[*kind as usize];
                    set.push(Edit::Remove, domain, *exact);
                }
                Placement::Typed {
                    allow,
                    types,
                    domain,
                } => {
                    let names = self.sets.typed(*allow, types.clone());
                    names.push(Edit::Remove, &normalize_str(domain));
                }
                Placement::Rewrite {
                    domain,
                    exact,
                    target,
                } => {
                    rewrites.insert((Cow::from(normalize_str(domain)), *exact, target));
                }
                Placement::Regex { pattern, action } => {
                    regexes.insert((pattern.as_str(), action));
                }
                Placement::Client(rule) => {
                    clients.insert(rule);
                }
                Placement::RewriteException(exception) => {
                    exceptions.insert(exception);
                }
            }
        }
        let parts = &mut self.parts;
        parts
            .rewrites
            .retain(|name, exact, target| !rewrites.contains(&(Cow::from(name), exact, target)));
        parts
            .regexes
            .retain(|rule| !regexes.contains(&(rule.pattern.as_str(), &rule.action)));
        parts.client_rules.retain(|rule| !clients.contains(rule));
        parts
            .rewrite_exceptions
            .retain(|exception| !exceptions.contains(exception));
    }

    pub(super) fn into_parts(mut self) -> EngineParts {
        self.apply_badfilter();
        let built = self.sets.build(&mut self.parts, usize::MAX, || Ok(()));
        assert!(matches!(built, Ok(Some(_))), "nothing limits these sets");
        self.parts
    }
}

#[derive(Default)]
pub(super) struct NameRules {
    pub(super) plain: [SetEdits; Kind::ALL.len()],
    /// Block rules, then allow rules.
    pub(super) typed: [BTreeMap<TypeSet, NameEdits>; 2],
    types_held: usize,
}

impl NameRules {
    pub(super) fn typed(&mut self, allow: bool, types: TypeSet) -> &mut NameEdits {
        match self.typed[usize::from(allow)].entry(types) {
            Entry::Occupied(known) => known.into_mut(),
            Entry::Vacant(new) => {
                self.types_held += new.key().heap_bytes();
                new.insert(NameEdits::default())
            }
        }
    }

    pub(super) fn append(&mut self, later: Self) {
        for (edits, later) in self.plain.iter_mut().zip(later.plain) {
            edits.append(later);
        }
        for (allow, later) in [false, true].into_iter().zip(later.typed) {
            for (types, later) in later {
                self.typed(allow, types).append(later);
            }
        }
    }

    pub(super) fn held(&self) -> usize {
        let plain = self.plain.iter().map(SetEdits::held);
        let typed = self.typed.iter().flat_map(BTreeMap::values);
        plain.chain(typed.map(NameEdits::held)).sum::<usize>() + self.table()
    }

    fn table(&self) -> usize {
        let (first, each) = tree_bytes::<TypeSet, NameEdits>();
        let trees = self.typed.iter().filter(|rules| !rules.is_empty());
        let trees = trees.map(|rules| first + rules.len() * each);
        trees.sum::<usize>() + self.types_held
    }

    /// What the names take, or `None` when it is more than `room`.
    pub(super) fn build(
        self,
        parts: &mut EngineParts,
        room: usize,
        checkpoint: impl Fn() -> io::Result<()>,
    ) -> io::Result<Option<usize>> {
        let mut held = self.held();
        let table = self.table();
        let plain = Kind::ALL.into_iter().zip(self.plain);
        for (kind, edits) in plain.filter(|(_, edits)| edits.held() > 0) {
            checkpoint()?;
            held -= edits.held();
            let Some(set) = edits.build(room.saturating_sub(held)) else {
                return Ok(None);
            };
            held += set.storage_bytes();
            *kind.set(parts) = set;
        }
        let typed = [&mut parts.typed_block, &mut parts.typed_allow];
        let typed = typed.into_iter().zip(self.typed);
        for (names, rules) in typed.filter(|(_, rules)| !rules.is_empty()) {
            checkpoint()?;
            held -= rules.values().map(NameEdits::held).sum::<usize>();
            let Some(built) = TypedNames::build(rules, room.saturating_sub(held)) else {
                return Ok(None);
            };
            held += built.storage_bytes();
            *names = built;
        }
        held -= table;
        Ok((held <= room).then_some(held))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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

    fn set(self, parts: &mut EngineParts) -> &mut DomainSet {
        match self {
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
}

/// A `$badfilter` rule finds the same place, so it cancels only the rule written alike.
pub(super) enum Placement {
    Domain {
        kind: Kind,
        domain: String,
        exact: bool,
    },
    Typed {
        allow: bool,
        types: TypeSet,
        domain: String,
    },
    Rewrite {
        domain: String,
        exact: bool,
        target: RewriteTarget,
    },
    Regex {
        pattern: String,
        action: RegexAction,
    },
    Client(ClientRule),
    RewriteException(RewriteException),
}

impl Placement {
    fn is_name(&self) -> bool {
        matches!(self, Self::Domain { .. } | Self::Typed { .. })
    }

    fn held(&self) -> usize {
        match self {
            Self::Domain { domain, .. } => heap_block(domain.capacity()),
            Self::Typed { types, domain, .. } => heap_block(domain.capacity()) + types.heap_bytes(),
            Self::Rewrite { domain, target, .. } => RewriteSet::rule_bytes(domain, target),
            Self::Regex { pattern, action } => RegexRule::rule_bytes(pattern, action),
            Self::Client(rule) => rule.held(),
            Self::RewriteException(exception) => exception.held(),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/loader/place.rs"]
mod tests;
