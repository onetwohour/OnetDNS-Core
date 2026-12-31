use std::borrow::Cow;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashSet};

use onetdns_core::memory::{queue_entry_bytes, tree_bytes};
use onetdns_core::RewriteTarget;
use onetdns_proto::{heap_block, RecordType};

use crate::engine::{
    normalize_str, ClientRule, DomainSet, EngineParts, RegexAction, RegexRule, RewriteException,
    RewriteSet, SetEdits, NO_SOURCE,
};
use crate::names::Edit;

#[derive(Default)]
pub(super) struct Accum {
    pub(super) parts: EngineParts,

    pub(super) sets: SlotEdits,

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
        if self.defer_others && (badfilter || !matches!(placement, Placement::Domain { .. })) {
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
        if !matches!(placement, Placement::Domain { .. }) {
            self.rules_held += placement.held();
        }
        match placement {
            Placement::Domain {
                slot,
                domain,
                exact,
            } => {
                let set = self.sets.of(slot);
                let held = set.held();
                set.push(Edit::Add(source), &domain, exact);
                self.domains_held += set.held() - held;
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
                    slot,
                    domain,
                    exact,
                } => {
                    let set = self.sets.of(slot.clone());
                    set.push(Edit::Remove, domain, *exact);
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
        for (slot, edits) in self.sets.into_filled() {
            let set = edits.build(usize::MAX);
            put(&mut self.parts, slot, set.expect("nothing limits this set"));
        }
        self.parts
    }
}

#[derive(Default)]
pub(super) struct SlotEdits {
    plain: [SetEdits; Kind::ALL.len()],
    typed: BTreeMap<Slot, SetEdits>,
    types_held: usize,
}

impl SlotEdits {
    pub(super) fn of(&mut self, slot: Slot) -> &mut SetEdits {
        if let Slot::Plain(kind) = slot {
            return &mut self.plain[kind as usize];
        }
        match self.typed.entry(slot) {
            Entry::Occupied(known) => known.into_mut(),
            Entry::Vacant(new) => {
                self.types_held += new.key().heap_bytes();
                new.insert(SetEdits::default())
            }
        }
    }

    pub(super) fn held(&self) -> usize {
        let edits = self.plain.iter().chain(self.typed.values());
        edits.map(SetEdits::held).sum::<usize>() + self.table()
    }

    fn table(&self) -> usize {
        let (first, each) = tree_bytes::<Slot, SetEdits>();
        match self.typed.len() {
            0 => 0,
            sets => first + sets * each + self.types_held,
        }
    }

    pub(super) fn into_filled(self) -> impl Iterator<Item = (Slot, SetEdits)> {
        let plain = Kind::ALL.map(Slot::Plain).into_iter().zip(self.plain);
        let sets = plain.chain(self.typed);
        sets.filter(|(_, edits)| edits.held() != 0)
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
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Slot {
    Plain(Kind),
    Typed(RecordType),
    TypedExcept(Vec<RecordType>),
    TypedAllow(RecordType),
    TypedAllowExcept(Vec<RecordType>),
}

impl Slot {
    pub(super) fn heap_bytes(&self) -> usize {
        match self {
            Self::TypedExcept(types) | Self::TypedAllowExcept(types) => {
                heap_block(size_of_val(&**types))
            }
            _ => 0,
        }
    }
}

/// A `$badfilter` rule finds the same place, so it cancels only the rule written alike.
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
        pattern: String,
        action: RegexAction,
    },
    Client(ClientRule),
    RewriteException(RewriteException),
}

impl Placement {
    fn held(&self) -> usize {
        match self {
            Self::Domain { slot, domain, .. } => heap_block(domain.capacity()) + slot.heap_bytes(),
            Self::Rewrite { domain, target, .. } => RewriteSet::rule_bytes(domain, target),
            Self::Regex { pattern, action } => RegexRule::rule_bytes(pattern, action),
            Self::Client(rule) => rule.held(),
            Self::RewriteException(exception) => exception.held(),
        }
    }
}

pub(super) fn put(parts: &mut EngineParts, slot: Slot, set: DomainSet) {
    if set.is_empty() {
        return;
    }
    match slot {
        Slot::Plain(Kind::Block) => parts.block = set,
        Slot::Plain(Kind::BlockImportant) => parts.block_important = set,
        Slot::Plain(Kind::Allow) => parts.allow = set,
        Slot::Plain(Kind::AllowImportant) => parts.allow_important = set,
        Slot::Plain(Kind::Refuse) => parts.rewrite_refuse = set,
        Slot::Plain(Kind::Nodata) => parts.rewrite_nodata = set,
        Slot::Plain(Kind::NoResponse) => parts.no_response = set,
        Slot::Plain(Kind::NxDomain) => parts.rewrite_nxdomain = set,
        Slot::Typed(rtype) => parts.typed_block.push((rtype, set)),
        Slot::TypedExcept(types) => parts.typed_block_except.push((types, set)),
        Slot::TypedAllow(rtype) => parts.typed_allow.push((rtype, set)),
        Slot::TypedAllowExcept(types) => parts.typed_allow_except.push((types, set)),
    }
}
