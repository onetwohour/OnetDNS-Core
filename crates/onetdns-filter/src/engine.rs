mod client;
mod client_rule;
mod domain_set;
mod local_zone;
mod name;
mod parts;
mod pattern;
mod report;
mod rewrite;
mod rpz;
#[cfg(test)]
#[path = "../tests/unit/engine/testing.rs"]
pub(crate) mod testing;
mod typed;
mod verdict;

pub use client::{ClientPolicy, FilterClient};
pub use client_rule::{ClientAction, ClientCond, ClientRule};
pub(crate) use domain_set::SetEdits;
pub use domain_set::{DomainSet, NO_SOURCE};
pub use local_zone::{LocalZoneAction, LocalZoneSet, StaticAnswer, StaticZone};
pub use name::{normalize_str, NameKey};
pub(crate) use name::{separates, KEY_MAX};
pub use parts::EngineParts;
pub use pattern::{RegexAction, RegexRule};
pub use report::{FilterLoadReport, RuleHits, RuleKind, SourceStat};
pub(crate) use rewrite::Rewrite;
pub use rewrite::{RewriteException, RewriteSet, RewriteValue};
pub use rpz::{RpzAction, RpzIpRule, RpzNames};
pub(crate) use typed::TypeSources;
pub use typed::{TypeSet, TypedNames};

use std::sync::atomic::{AtomicU64, Ordering};

use onetdns_core::memory::Share;
use onetdns_core::{BlockResponse, NetIndex};

use client::ClientPolicies;
use client_rule::ClientRuleIndex;
use pattern::Regexes;
use rewrite::RewriteExceptions;

#[derive(Debug)]
pub struct BlockEngine {
    /// An address can be reused; this cannot.
    id: u64,

    parts: EngineParts,

    has_verdict_rules: bool,

    regexes: Regexes,
    rewrite_exceptions: RewriteExceptions,
    client_rule_index: ClientRuleIndex,

    rpz_client_ip_nets: NetIndex,
    rpz_ip_nets: NetIndex,
    rpz_nsip_nets: NetIndex,

    default_block: BlockResponse,
    clients: ClientPolicies,

    track_hits: bool,

    paid: Option<Share>,
}

impl BlockEngine {
    pub fn new(parts: EngineParts, default_block: BlockResponse) -> Self {
        Self::build(parts, default_block, usize::MAX)
    }

    pub fn within(
        room: Share,
        parts: EngineParts,
        clients: Vec<ClientPolicy>,
        track_hits: bool,
        default_block: BlockResponse,
    ) -> Self {
        let policies: usize = clients.iter().map(ClientPolicy::held).sum();
        let left = room.held().saturating_sub(parts.held() + policies);
        let mut engine = Self::build(parts, default_block, left).with_clients(clients);
        let counters = (engine.parts.names() + engine.clients.names()) * size_of::<AtomicU64>();
        if track_hits && counters > left.saturating_sub(engine.regexes.held()) {
            onetdns_core::warn!(
                event = "filter.hits_not_counted",
                bytes = counters,
                "Not enough memory is left to count the hits of each rule"
            );
        } else {
            engine = engine.with_hit_tracking(track_hits);
        }
        room.resize(room.held(), engine.held());
        engine.paid = Some(room);
        engine
    }

    fn held(&self) -> usize {
        self.parts.held() + self.clients.held() + self.regexes.held()
    }

    pub fn paid(&self) -> usize {
        self.paid.as_ref().map_or(0, Share::held)
    }

    fn build(mut parts: EngineParts, default_block: BlockResponse, regex_memory: usize) -> Self {
        parts.client_rules.sort_by_key(ClientRule::rank);
        let has_verdict_rules = parts.has_names()
            || !parts.regexes.is_empty()
            || !parts.rewrites.is_empty()
            || !parts.local_zones.is_empty()
            || !parts.client_rules.is_empty()
            || !parts.rpz_qnames.is_empty()
            || !parts.rpz_client_ip.is_empty();
        let regexes = Regexes::new(&parts.regexes, &parts.client_rules, regex_memory);
        parts.report.rules_skipped += regexes.refused();
        parts.report.invalid_regex += regexes.refused();
        let rewrite_exceptions = RewriteExceptions::new(&parts.rewrite_exceptions);
        let client_rule_index = ClientRuleIndex::new(&parts.client_rules);
        let rpz_client_ip_nets = rpz::net_index(&parts.rpz_client_ip);
        let rpz_ip_nets = rpz::net_index(&parts.rpz_ip);
        let rpz_nsip_nets = rpz::net_index(&parts.rpz_nsip);
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            parts,
            has_verdict_rules,
            regexes,
            rewrite_exceptions,
            client_rule_index,
            rpz_client_ip_nets,
            rpz_ip_nets,
            rpz_nsip_nets,
            default_block,
            clients: ClientPolicies::default(),
            track_hits: false,
            paid: None,
        }
    }

    pub fn with_clients(mut self, clients: Vec<ClientPolicy>) -> Self {
        self.has_verdict_rules |= clients
            .iter()
            .any(|client| !client.block.is_empty() || !client.allow.is_empty());
        self.clients = ClientPolicies::new(clients);
        self
    }

    pub fn with_hit_tracking(mut self, on: bool) -> Self {
        self.track_hits = on;
        if on {
            self.parts.enable_hits();
            self.clients.enable_hits();
        }
        self
    }

    pub fn hits_enabled(&self) -> bool {
        self.track_hits
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn empty(default_block: BlockResponse) -> Self {
        Self::new(EngineParts::default(), default_block)
    }

    pub fn default_block(&self) -> BlockResponse {
        self.default_block
    }

    pub fn has_client_specific_rules(&self) -> bool {
        !self.parts.client_rules.is_empty()
            || !self.parts.rpz_client_ip.is_empty()
            || self.clients.affects_verdict()
    }

    /// A wrong true lets the wire path skip every block.
    pub fn is_trivially_allow(&self) -> bool {
        !self.has_verdict_rules && self.clients.is_empty()
    }
}

#[cfg(test)]
#[path = "../tests/unit/engine.rs"]
mod tests;
