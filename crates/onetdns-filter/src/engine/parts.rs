//! Every set and rule an engine is built from.

use onetdns_core::RewriteTarget;
use onetdns_proto::RecordType;

use super::client::ClientRule;
use super::domain_set::DomainSet;
use super::local_zone::LocalZoneSet;
use super::pattern::RegexRule;
use super::report::FilterLoadReport;
use super::rewrite::{RewriteException, RewriteSet};
use super::rpz::{RpzIpRule, RpzNameRule, RpzQnames};

#[derive(Default)]
/// Every set and rule that makes up an engine: the result of loading, and what the cache stores.
pub struct EngineParts {
    pub block: DomainSet,
    pub allow: DomainSet,

    pub block_important: DomainSet,
    pub allow_important: DomainSet,

    /// The config's refused names.
    pub refuse: DomainSet,

    /// `$dnsrewrite` rules that answer with a response code. They have sets of their own so
    /// `rewrite_exceptions` lifts them and nothing else.
    pub no_response: DomainSet,
    pub rewrite_refuse: DomainSet,
    pub rewrite_nodata: DomainSet,
    pub rewrite_nxdomain: DomainSet,

    pub typed_block: Vec<(RecordType, DomainSet)>,

    pub typed_block_except: Vec<(Vec<RecordType>, DomainSet)>,

    pub typed_allow: Vec<(RecordType, DomainSet)>,

    pub typed_allow_except: Vec<(Vec<RecordType>, DomainSet)>,

    pub regex_block: Vec<RegexRule>,
    pub regex_allow: Vec<RegexRule>,

    pub regex_block_important: Vec<RegexRule>,
    pub regex_allow_important: Vec<RegexRule>,

    /// `$dnsrewrite` rules, like the code sets above.
    pub regex_refuse: Vec<RegexRule>,
    pub regex_nodata: Vec<RegexRule>,
    pub regex_no_response: Vec<RegexRule>,
    pub regex_nxdomain: Vec<RegexRule>,

    pub regex_rewrites: Vec<(RewriteTarget, RegexRule)>,

    pub regex_typed_block: Vec<(RecordType, RegexRule)>,
    pub regex_typed_block_except: Vec<(Vec<RecordType>, RegexRule)>,

    pub regex_typed_allow: Vec<(RecordType, RegexRule)>,
    pub regex_typed_allow_except: Vec<(Vec<RecordType>, RegexRule)>,

    pub rewrites: RewriteSet,

    pub rewrite_exceptions: Vec<RewriteException>,

    pub local_zones: LocalZoneSet,

    pub client_rules: Vec<ClientRule>,

    /// Matched on the query name.
    pub rpz_qnames: RpzQnames,

    /// Matched on the client's address.
    pub rpz_client_ip: Vec<RpzIpRule>,

    /// Matched on addresses in the answer.
    pub rpz_ip: Vec<RpzIpRule>,

    /// Matched on nameserver names in the answer.
    pub rpz_nsdname: Vec<RpzNameRule>,

    /// Matched on those nameservers' addresses.
    pub rpz_nsip: Vec<RpzIpRule>,

    /// RPZ zones read so far. Each rule keeps the number of its zone, and of the rules that match,
    /// RPZ takes those of the zone read first.
    pub(crate) rpz_zones: u32,

    pub report: FilterLoadReport,

    /// The lists this engine was built from.
    pub sources: Vec<String>,
}

impl EngineParts {
    pub(super) fn block_sets(&self) -> Vec<&DomainSet> {
        let mut sets = vec![
            &self.block,
            &self.block_important,
            &self.refuse,
            &self.no_response,
            &self.rewrite_refuse,
            &self.rewrite_nodata,
            &self.rewrite_nxdomain,
        ];
        sets.extend(self.typed_block.iter().map(|(_, set)| set));
        sets.extend(self.typed_block_except.iter().map(|(_, set)| set));
        sets
    }

    pub(super) fn allow_sets(&self) -> Vec<&DomainSet> {
        let mut sets = vec![&self.allow, &self.allow_important];
        sets.extend(self.typed_allow.iter().map(|(_, set)| set));
        sets.extend(self.typed_allow_except.iter().map(|(_, set)| set));
        sets
    }

    pub(super) fn domain_sets(&self) -> Vec<&DomainSet> {
        let mut sets = self.block_sets();
        sets.extend(self.allow_sets());
        sets
    }

    pub(super) fn domain_sets_mut(&mut self) -> Vec<&mut DomainSet> {
        let mut sets: Vec<&mut DomainSet> = vec![
            &mut self.block,
            &mut self.allow,
            &mut self.block_important,
            &mut self.allow_important,
            &mut self.refuse,
            &mut self.no_response,
            &mut self.rewrite_refuse,
            &mut self.rewrite_nodata,
            &mut self.rewrite_nxdomain,
        ];
        sets.extend(self.typed_block.iter_mut().map(|(_, s)| s));
        sets.extend(self.typed_block_except.iter_mut().map(|(_, s)| s));
        sets.extend(self.typed_allow.iter_mut().map(|(_, s)| s));
        sets.extend(self.typed_allow_except.iter_mut().map(|(_, s)| s));
        sets
    }

    pub(crate) fn finalize_domain_sets(&mut self) {
        for set in self.domain_sets_mut() {
            set.finalize();
        }
        self.rpz_qnames.finalize();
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
            .field("typed_block", &self.typed_block.len())
            .field("regex_block", &self.regex_block.len())
            .field("regex_allow", &self.regex_allow.len())
            .field("rewrites", &self.rewrites.len())
            .field("rewrite_exceptions", &self.rewrite_exceptions.len())
            .field("local_zones", &self.local_zones.len())
            .field("rpz_qnames", &self.rpz_qnames.len())
            .field("rules_total", &self.report.rules_total)
            .field("rules_skipped", &self.report.rules_skipped)
            .finish()
    }
}
