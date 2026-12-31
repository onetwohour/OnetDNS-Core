use onetdns_proto::heap_block;

use super::client_rule::{list_bytes, ClientRule};
use super::domain_set::DomainSet;
use super::local_zone::LocalZoneSet;
use super::pattern::RegexRule;
use super::report::FilterLoadReport;
use super::rewrite::{RewriteException, RewriteSet};
use super::rpz::{RpzIpRule, RpzNames};
use super::typed::TypedNames;

#[derive(Default)]
pub struct EngineParts {
    pub block: DomainSet,
    pub allow: DomainSet,

    pub block_important: DomainSet,
    pub allow_important: DomainSet,

    pub refuse: DomainSet,

    /// Apart from `refuse`, so `rewrite_exceptions` lifts these and nothing else.
    pub no_response: DomainSet,
    pub rewrite_refuse: DomainSet,
    pub rewrite_nodata: DomainSet,
    pub rewrite_nxdomain: DomainSet,

    pub typed_block: TypedNames,
    pub typed_allow: TypedNames,

    pub regexes: Vec<RegexRule>,

    pub rewrites: RewriteSet,

    pub rewrite_exceptions: Vec<RewriteException>,

    pub local_zones: LocalZoneSet,

    pub client_rules: Vec<ClientRule>,

    pub rpz_qnames: RpzNames,

    pub rpz_nsdnames: RpzNames,

    pub rpz_client_ip: Vec<RpzIpRule>,

    pub rpz_ip: Vec<RpzIpRule>,

    pub rpz_nsip: Vec<RpzIpRule>,

    pub report: FilterLoadReport,

    pub sources: Vec<String>,
}

impl EngineParts {
    pub(super) fn block_sets(&self) -> [&DomainSet; 8] {
        [
            &self.block,
            &self.block_important,
            &self.refuse,
            &self.no_response,
            &self.rewrite_refuse,
            &self.rewrite_nodata,
            &self.rewrite_nxdomain,
            self.typed_block.names(),
        ]
    }

    pub(super) fn allow_sets(&self) -> [&DomainSet; 3] {
        [&self.allow, &self.allow_important, self.typed_allow.names()]
    }

    pub(super) fn listed(&self) -> impl Iterator<Item = (u32, u64)> + '_ {
        let [block @ .., _] = self.block_sets();
        let [allow @ .., _] = self.allow_sets();
        let plain = block.into_iter().chain(allow);
        let typed = [&self.typed_block, &self.typed_allow];
        plain
            .flat_map(DomainSet::source_entries)
            .chain(typed.into_iter().flat_map(TypedNames::source_entries))
    }

    pub(super) fn has_names(&self) -> bool {
        let mut sets = self.block_sets().into_iter().chain(self.allow_sets());
        sets.any(|set| !set.is_empty())
    }

    pub fn held(&self) -> usize {
        let [block @ .., _] = self.block_sets();
        let [allow @ .., _] = self.allow_sets();
        let plain = block.into_iter().chain(allow).map(DomainSet::storage_bytes);
        let typed = [&self.typed_block, &self.typed_allow].map(TypedNames::storage_bytes);
        let triggers = [&self.rpz_qnames, &self.rpz_nsdnames].map(RpzNames::storage_bytes);
        let nets = [&self.rpz_client_ip, &self.rpz_ip, &self.rpz_nsip];
        let rules = nets.map(|nets| list_bytes(nets, RpzIpRule::heap_bytes));
        let rules = rules.into_iter();
        let rules = rules.chain(self.regexes.iter().map(RegexRule::held));
        let rules = rules.chain(self.client_rules.iter().map(ClientRule::held));
        let rules = rules.chain(self.rewrite_exceptions.iter().map(RewriteException::held));
        let others = [
            self.rewrites.held(),
            self.local_zones.held(),
            self.report.held(),
            list_bytes(&self.sources, |name| heap_block(name.capacity())),
        ];
        let names = plain.chain(typed).chain(triggers);
        names.chain(rules).chain(others).sum()
    }

    pub(super) fn names(&self) -> usize {
        let sets = self.block_sets().into_iter().chain(self.allow_sets());
        sets.map(DomainSet::len).sum::<usize>() + self.rpz_qnames.names().len()
    }

    pub(super) fn enable_hits(&mut self) {
        for set in [
            &mut self.block,
            &mut self.allow,
            &mut self.block_important,
            &mut self.allow_important,
            &mut self.refuse,
            &mut self.no_response,
            &mut self.rewrite_refuse,
            &mut self.rewrite_nodata,
            &mut self.rewrite_nxdomain,
        ] {
            set.enable_hits();
        }
        self.typed_block.enable_hits();
        self.typed_allow.enable_hits();
        self.rpz_qnames.enable_hits();
    }
}

impl std::fmt::Debug for EngineParts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineParts")
            .field("block", &self.block.len())
            .field("allow", &self.allow.len())
            .field("block_important", &self.block_important.len())
            .field("allow_important", &self.allow_important.len())
            .field("refuse", &self.refuse.len())
            .field("no_response", &self.no_response.len())
            .field("typed_block", &self.typed_block.names().len())
            .field("regexes", &self.regexes.len())
            .field("rewrites", &self.rewrites.len())
            .field("rewrite_exceptions", &self.rewrite_exceptions.len())
            .field("local_zones", &self.local_zones.len())
            .field("rpz_qnames", &self.rpz_qnames.len())
            .field("rules_total", &self.report.rules_total)
            .field("rules_skipped", &self.report.rules_skipped)
            .finish()
    }
}
