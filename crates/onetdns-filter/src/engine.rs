//! Block verdict engine. Each query walks several sets in a fixed priority order, from client
//! policy to per-type rules.
//!
//! The order is the meaning: important rules beat plain allow rules, and allow rules beat plain
//! block rules. Reordering changes what the operator's rules mean.

mod client;
mod domain_set;
mod hits;
mod local_zone;
mod name;
mod parts;
mod pattern;
mod report;
mod rewrite;
mod rpz;
mod shared;
#[cfg(test)]
#[path = "../tests/unit/engine/testing.rs"]
mod testing;
mod verdict;

pub use client::{ClientCond, ClientPolicy, ClientRule, FilterClient};
pub use domain_set::{DomainSet, NO_SOURCE};
pub use local_zone::{LocalZoneAction, LocalZoneSet, StaticAnswer, StaticZone};
pub(crate) use name::separates;
pub use name::{normalize_str, NameKey};
pub use parts::EngineParts;
pub use pattern::RegexRule;
pub use report::{FilterLoadReport, RuleHits, RuleKind, SourceStat};
pub(crate) use rewrite::Rewrite;
pub use rewrite::{RewriteException, RewriteSet, RewriteValue};
pub use rpz::{RpzIpRule, RpzNameRule, RpzQnames};
pub use shared::SharedFilter;

use std::sync::atomic::{AtomicU64, Ordering};

use onetdns_core::{BlockResponse, NetIndex, RewriteTarget};
use onetdns_proto::RecordType;

use crate::regex::Regex;
use client::{ClientPolicies, ClientRuleIndex};
use pattern::{build_regexes, compile_isolated, compile_with, CompiledRegex, RegexMatcher};
use rewrite::RewriteExceptions;
use rpz::NsdnameIndex;

#[derive(Debug)]
/// Immutable once built. Replacing lists builds a new engine and swaps it whole, which is why the
/// query path takes no locks.
pub struct BlockEngine {
    /// Unique among the engines this process builds; an address can be reused, this cannot.
    id: u64,

    parts: EngineParts,

    has_verdict_rules: bool,

    regex_block: RegexMatcher,
    regex_allow: RegexMatcher,
    regex_block_important: RegexMatcher,
    regex_allow_important: RegexMatcher,
    regex_refuse: RegexMatcher,
    regex_nodata: RegexMatcher,
    regex_no_response: RegexMatcher,
    regex_nxdomain: RegexMatcher,

    regex_rewrites: Vec<(RewriteTarget, CompiledRegex)>,
    regex_typed: Vec<(RecordType, CompiledRegex)>,
    regex_typed_except: Vec<(Vec<RecordType>, CompiledRegex)>,
    regex_typed_allow: Vec<(RecordType, CompiledRegex)>,
    regex_typed_allow_except: Vec<(Vec<RecordType>, CompiledRegex)>,

    rewrite_exceptions: RewriteExceptions,

    /// Precompiled per client rule.
    client_rule_regex: Vec<Option<Regex>>,
    client_rule_index: ClientRuleIndex,

    rpz_client_ip_nets: NetIndex,
    rpz_ip_nets: NetIndex,
    rpz_nsip_nets: NetIndex,
    rpz_nsdname: NsdnameIndex,

    default_block: BlockResponse,
    clients: ClientPolicies,

    track_hits: bool,
}

impl BlockEngine {
    /// Freezes the sets and compiles the regexes.
    pub fn new(mut parts: EngineParts, default_block: BlockResponse) -> Self {
        parts.finalize_domain_sets();
        let has_verdict_rules = parts.domain_sets().iter().any(|set| !set.is_empty())
            || !parts.regex_block.is_empty()
            || !parts.regex_allow.is_empty()
            || !parts.regex_block_important.is_empty()
            || !parts.regex_allow_important.is_empty()
            || !parts.regex_refuse.is_empty()
            || !parts.regex_nodata.is_empty()
            || !parts.regex_no_response.is_empty()
            || !parts.regex_nxdomain.is_empty()
            || !parts.regex_rewrites.is_empty()
            || !parts.regex_typed_block.is_empty()
            || !parts.regex_typed_block_except.is_empty()
            || !parts.rewrites.is_empty()
            || !parts.local_zones.is_empty()
            || !parts.client_rules.is_empty()
            || !parts.rpz_qnames.is_empty()
            || !parts.rpz_client_ip.is_empty();
        let regex_block = build_regexes(&parts.regex_block);
        let regex_allow = build_regexes(&parts.regex_allow);
        let regex_block_important = build_regexes(&parts.regex_block_important);
        let regex_allow_important = build_regexes(&parts.regex_allow_important);
        let regex_refuse = build_regexes(&parts.regex_refuse);
        let regex_nodata = build_regexes(&parts.regex_nodata);
        let regex_no_response = build_regexes(&parts.regex_no_response);
        let regex_nxdomain = build_regexes(&parts.regex_nxdomain);
        let regex_rewrites = compile_with(&parts.regex_rewrites);
        let regex_typed = compile_with(&parts.regex_typed_block);
        let regex_typed_except = compile_with(&parts.regex_typed_block_except);
        let regex_typed_allow = compile_with(&parts.regex_typed_allow);
        let regex_typed_allow_except = compile_with(&parts.regex_typed_allow_except);
        let rewrite_exceptions = RewriteExceptions::new(&parts.rewrite_exceptions);
        let client_rule_regex = parts
            .client_rules
            .iter()
            .map(|r| r.regex.as_deref().and_then(compile_isolated))
            .collect();
        let client_rule_index = ClientRuleIndex::new(&parts.client_rules);
        let rpz_client_ip_nets = rpz::net_index(&parts.rpz_client_ip);
        let rpz_ip_nets = rpz::net_index(&parts.rpz_ip);
        let rpz_nsip_nets = rpz::net_index(&parts.rpz_nsip);
        let rpz_nsdname = NsdnameIndex::new(&parts.rpz_nsdname);
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            parts,
            has_verdict_rules,
            regex_block,
            regex_allow,
            regex_block_important,
            regex_allow_important,
            regex_refuse,
            regex_nodata,
            regex_no_response,
            regex_nxdomain,
            regex_rewrites,
            regex_typed,
            regex_typed_except,
            regex_typed_allow,
            regex_typed_allow_except,
            rewrite_exceptions,
            client_rule_regex,
            client_rule_index,
            rpz_client_ip_nets,
            rpz_ip_nets,
            rpz_nsip_nets,
            rpz_nsdname,
            default_block,
            clients: ClientPolicies::default(),
            track_hits: false,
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
            for set in self.parts.domain_sets_mut() {
                set.enable_hits();
            }
            self.parts.rpz_qnames.enable_hits();
            self.clients.enable_hits();
        }
        self
    }

    pub fn hits_enabled(&self) -> bool {
        self.track_hits
    }

    /// Tells this engine apart from every other one the process builds, for caches that keep what
    /// it decided.
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn empty(default_block: BlockResponse) -> Self {
        Self::new(EngineParts::default(), default_block)
    }

    /// The configured `block_response`, for blocks that do not come from a rule.
    pub fn default_block(&self) -> BlockResponse {
        self.default_block
    }

    /// Without any, the fast path opens.
    pub fn has_client_specific_rules(&self) -> bool {
        !self.parts.client_rules.is_empty()
            || !self.parts.rpz_client_ip.is_empty()
            || self.clients.affects_verdict()
    }

    /// The wire fast path trusts this and skips the filter; a wrong true bypasses every block.
    pub fn is_trivially_allow(&self) -> bool {
        !self.has_verdict_rules && self.clients.is_empty()
    }
}

#[cfg(test)]
#[path = "../tests/unit/engine.rs"]
mod tests;
