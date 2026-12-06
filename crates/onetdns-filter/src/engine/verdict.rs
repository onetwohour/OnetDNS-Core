//! The priority ladder one query walks, and the verdict it ends on.

use onetdns_core::{
    BlockResponse, ClientInfo, FilterEngine, FilterExplanation, FilterVerdict, MatchStage,
    RewriteTarget,
};
use onetdns_proto::{Name, RecordType};

use super::client::{rule_key, ClientRule};
use super::domain_set::{DomainSet, NO_SOURCE};
use super::local_zone::{LocalZoneAction, StaticAnswer};
use super::name::{covers, normalize_into, MAX_NAME};
use super::rewrite::RewriteValue;
use super::BlockEngine;

impl FilterEngine for BlockEngine {
    fn verdict(&self, name: &Name, qtype: RecordType, client: &ClientInfo) -> FilterVerdict {
        self.verdict_counting(name, qtype, client, self.track_hits)
    }

    /// Also tells which stage matched and on what.
    fn explain(&self, name: &Name, qtype: RecordType, client: &ClientInfo) -> FilterExplanation {
        let mut buf = [0u8; MAX_NAME];
        let key = match normalize_into(name, &mut buf) {
            Some(k) => k,
            None => {
                return FilterExplanation {
                    verdict: FilterVerdict::Allow,
                    stage: MatchStage::DefaultAllow,
                    matched: None,
                    source: None,
                }
            }
        };

        let (verdict, stage, matched) = self.classify(&key, qtype, client, false);
        let source = matched.and_then(|_| self.source_name(stage, &key));
        FilterExplanation {
            verdict,
            stage,
            matched: matched.map(String::from),
            source,
        }
    }
}

impl BlockEngine {
    /// `verdict` without counting a rule hit, for a check after which the query may still go to
    /// the path that applies the verdict and counts it.
    pub fn verdict_uncounted(
        &self,
        name: &Name,
        qtype: RecordType,
        client: &ClientInfo,
    ) -> FilterVerdict {
        self.verdict_counting(name, qtype, client, false)
    }

    fn verdict_counting(
        &self,
        name: &Name,
        qtype: RecordType,
        client: &ClientInfo,
        count: bool,
    ) -> FilterVerdict {
        if !self.has_verdict_rules {
            return FilterVerdict::Allow;
        }
        let mut buf = [0u8; MAX_NAME];
        let Some(key) = normalize_into(name, &mut buf) else {
            return FilterVerdict::Allow;
        };
        self.classify(&key, qtype, client, count).0
    }

    /// `verdict` with the stage, rule, and list behind it from the same lookup. The rule and list
    /// are filled in only for a verdict other than Allow, so allowed queries still do not allocate.
    pub fn verdict_with_rule(
        &self,
        name: &Name,
        qtype: RecordType,
        client: &ClientInfo,
    ) -> FilterExplanation {
        self.explain_counting(name, qtype, client, self.track_hits)
    }

    /// `verdict_with_rule` without counting the hit, like `verdict_uncounted`.
    pub fn verdict_with_rule_uncounted(
        &self,
        name: &Name,
        qtype: RecordType,
        client: &ClientInfo,
    ) -> FilterExplanation {
        self.explain_counting(name, qtype, client, false)
    }

    fn explain_counting(
        &self,
        name: &Name,
        qtype: RecordType,
        client: &ClientInfo,
        count: bool,
    ) -> FilterExplanation {
        let allow = FilterExplanation {
            verdict: FilterVerdict::Allow,
            stage: MatchStage::DefaultAllow,
            matched: None,
            source: None,
        };
        if !self.has_verdict_rules {
            return allow;
        }
        let mut buf = [0u8; MAX_NAME];
        let Some(key) = normalize_into(name, &mut buf) else {
            return allow;
        };
        let (verdict, stage, matched) = self.classify(&key, qtype, client, count);
        if matches!(verdict, FilterVerdict::Allow) {
            return FilterExplanation { stage, ..allow };
        }
        FilterExplanation {
            verdict,
            stage,
            matched: matched.map(String::from),
            source: matched.and_then(|_| self.source_name(stage, &key)),
        }
    }

    /// The list that held the rule behind the verdict, looked up in the set that stage checks.
    /// Stages without list sources, such as regexes, local zones, and client rules, answer None.
    /// Diagnostic path only.
    fn source_name(&self, stage: MatchStage, key: &str) -> Option<String> {
        let p = &self.parts;
        let (set, rewrite_set) = match stage {
            MatchStage::Block => (&p.block, Some(&p.rewrite_nxdomain)),
            MatchStage::ImportantBlock => (&p.block_important, None),
            MatchStage::Allow => (&p.allow, None),
            MatchStage::ImportantAllow => (&p.allow_important, None),
            MatchStage::NoResponse => (&p.no_response, None),
            MatchStage::Refuse => (&p.refuse, Some(&p.rewrite_refuse)),
            MatchStage::NoData => (&p.nodata, Some(&p.rewrite_nodata)),
            _ => return None,
        };
        let id = set
            .source_of(key)
            .or_else(|| rewrite_set.and_then(|set| set.source_of(key)))?;
        if id == NO_SOURCE {
            return None;
        }
        p.sources.get(id as usize).cloned()
    }

    /// Walks the priority ladder; the core of the engine. The order is client policy, RPZ, client
    /// rules, important allow, no response, important block, refuse, nodata, rewrite, allow, regex,
    /// block, and per-type rules.
    ///
    /// No response comes before every block: if a block won, one rule in another list would make
    /// the server answer a name it was meant to hide, and the block rule's intent is kept without
    /// answering.
    ///
    /// Only the most specific local zone is looked up, and its action is used at the refuse,
    /// rewrite, or block stage that fits. A transparent zone leaves no local zone action.
    ///
    /// This order is what the rules mean; changing it changes what the operator expects.
    fn classify<'a>(
        &'a self,
        key: &'a str,
        qtype: RecordType,
        client: &ClientInfo,
        count: bool,
    ) -> (FilterVerdict, MatchStage, Option<&'a str>) {
        let p = &self.parts;
        // Only the most specific local zone applies to a name, so it is looked up once whichever
        // stage uses it.
        let mut local_zone = None;
        let mut local_zone_looked = false;
        let mut local_zone_of = |key: &'a str| {
            if !local_zone_looked {
                local_zone_looked = true;
                if !p.local_zones.is_empty() {
                    local_zone = p.local_zones.lookup(key);
                }
            }
            local_zone
        };
        let local_zone_hit = |zone: &str| {
            if count {
                p.local_zones.record_hit(zone);
            }
        };

        let cpol = self.clients.iter().find(|pol| pol.matches(client));
        if let Some(pol) = cpol {
            if pol.disable_filtering {
                return (FilterVerdict::Allow, MatchStage::ClientPolicyDisable, None);
            }
            if let Some(m) = self.lookup(&pol.allow, key, count) {
                return (FilterVerdict::Allow, MatchStage::ClientPolicyAllow, Some(m));
            }
            if let Some(m) = self.lookup(&pol.block, key, count) {
                return (
                    FilterVerdict::Block(self.default_block),
                    MatchStage::ClientPolicyBlock,
                    Some(m),
                );
            }
        }

        if let Some((_, at)) = self.rpz_client_ip_nets.longest(&client.source_ip) {
            let rule = &p.rpz_client_ip[at];
            return (
                rule.verdict.clone(),
                MatchStage::RpzClientIp,
                Some(&rule.display),
            );
        }

        if !p.client_rules.is_empty() {
            let tags: &[String] = cpol.map(|pol| pol.tags()).unwrap_or(&[]);

            let applies = |i: usize, r: &ClientRule| {
                if r.regex.is_some() {
                    match self.client_rule_regex.get(i).and_then(|o| o.as_ref()) {
                        Some(re) if re.is_match(key) => {}
                        _ => return false,
                    }
                }
                r.applies(key, client, tags)
            };
            // The first allowing rule in list order wins, then the first blocking one.
            let (mut allow, mut block) = (None, None);
            for i in self.client_rule_index.candidates(key) {
                let r = &p.client_rules[i];
                let first = if r.allow { &mut allow } else { &mut block };
                if first.is_none_or(|first| i < first) && applies(i, r) {
                    *first = Some(i);
                }
            }
            if let Some(i) = allow {
                return (
                    FilterVerdict::Allow,
                    MatchStage::ClientRuleAllow,
                    rule_key(&p.client_rules[i]),
                );
            }
            if let Some(i) = block {
                return (
                    FilterVerdict::Block(self.default_block),
                    MatchStage::ClientRuleBlock,
                    rule_key(&p.client_rules[i]),
                );
            }
        }

        if let Some(m) = self.lookup(&p.allow_important, key, count) {
            return (FilterVerdict::Allow, MatchStage::ImportantAllow, Some(m));
        }
        if let Some(m) = self.regex_allow_important.find(key) {
            return (FilterVerdict::Allow, MatchStage::ImportantAllow, Some(m));
        }

        if !self.rewrite_lifted(key, |v| *v == RewriteValue::NoResponse) {
            if let Some(m) = self.lookup(&p.no_response, key, count) {
                return (FilterVerdict::Drop, MatchStage::NoResponse, Some(m));
            }
            if let Some(m) = self.regex_no_response.find(key) {
                return (FilterVerdict::Drop, MatchStage::NoResponse, Some(m));
            }
        }

        if let Some(m) = self.lookup(&p.block_important, key, count) {
            return (
                FilterVerdict::Block(self.default_block),
                MatchStage::ImportantBlock,
                Some(m),
            );
        }
        if let Some(m) = self.regex_block_important.find(key) {
            return (
                FilterVerdict::Block(self.default_block),
                MatchStage::ImportantBlock,
                Some(m),
            );
        }

        if let Some(m) = self.lookup(&p.refuse, key, count) {
            return (
                FilterVerdict::Block(BlockResponse::Refused),
                MatchStage::Refuse,
                Some(m),
            );
        }
        if !self.rewrite_lifted(key, |v| *v == RewriteValue::Refused) {
            if let Some(m) = self.lookup(&p.rewrite_refuse, key, count) {
                return (
                    FilterVerdict::Block(BlockResponse::Refused),
                    MatchStage::Refuse,
                    Some(m),
                );
            }
            if let Some(m) = self.regex_refuse.find(key) {
                return (
                    FilterVerdict::Block(BlockResponse::Refused),
                    MatchStage::Refuse,
                    Some(m),
                );
            }
        }
        if let Some((zone, LocalZoneAction::Refuse)) = local_zone_of(key) {
            local_zone_hit(zone);
            return (
                FilterVerdict::Block(BlockResponse::Refused),
                MatchStage::Refuse,
                Some(zone),
            );
        }

        if let Some(m) = self.lookup(&p.nodata, key, count) {
            return (
                FilterVerdict::Block(BlockResponse::NoData),
                MatchStage::NoData,
                Some(m),
            );
        }
        if !self.rewrite_lifted(key, |v| *v == RewriteValue::NoData) {
            if let Some(m) = self.lookup(&p.rewrite_nodata, key, count) {
                return (
                    FilterVerdict::Block(BlockResponse::NoData),
                    MatchStage::NoData,
                    Some(m),
                );
            }
            if let Some(m) = self.regex_nodata.find(key) {
                return (
                    FilterVerdict::Block(BlockResponse::NoData),
                    MatchStage::NoData,
                    Some(m),
                );
            }
        }

        let answer_lifted = |t: &RewriteTarget| {
            self.rewrite_lifted(key, |v| matches!(v, RewriteValue::Answer(a) if a == t))
        };
        if let Some(t) = p.rewrites.get(key, answer_lifted) {
            return (FilterVerdict::Rewrite(t.clone()), MatchStage::Rewrite, None);
        }
        if let Some((zone, LocalZoneAction::Rewrite(t))) = local_zone_of(key) {
            local_zone_hit(zone);
            return (
                FilterVerdict::Rewrite(t.clone()),
                MatchStage::Rewrite,
                Some(zone),
            );
        }
        if let Some((zone, LocalZoneAction::Static(data))) = local_zone_of(key) {
            local_zone_hit(zone);
            let verdict = match data.answer(key) {
                StaticAnswer::Data(t) => FilterVerdict::Rewrite(t.clone()),
                StaticAnswer::NoData => FilterVerdict::Block(BlockResponse::NoData),
                StaticAnswer::NxDomain => FilterVerdict::Block(BlockResponse::NxDomain),
            };
            return (verdict, MatchStage::Rewrite, Some(zone));
        }
        if let Some((pattern, _, t)) = self
            .regex_rewrites
            .iter()
            .find(|(_, re, t)| re.is_match(key) && !answer_lifted(t))
        {
            return (
                FilterVerdict::Rewrite(t.clone()),
                MatchStage::Rewrite,
                Some(pattern),
            );
        }

        if let Some(m) = self.lookup(&p.allow, key, count) {
            return (FilterVerdict::Allow, MatchStage::Allow, Some(m));
        }
        if let Some(m) = self.regex_allow.find(key) {
            return (FilterVerdict::Allow, MatchStage::RegexAllow, Some(m));
        }
        for (excluded, set) in &p.typed_allow_except {
            if !excluded.contains(&qtype) {
                if let Some(m) = self.lookup(set, key, count) {
                    return (FilterVerdict::Allow, MatchStage::Allow, Some(m));
                }
            }
        }
        for (t, set) in &p.typed_allow {
            if *t == qtype {
                if let Some(m) = self.lookup(set, key, count) {
                    return (FilterVerdict::Allow, MatchStage::Allow, Some(m));
                }
            }
        }
        for (excluded, pattern, re) in &self.regex_typed_allow_except {
            if !excluded.contains(&qtype) && re.is_match(key) {
                return (FilterVerdict::Allow, MatchStage::RegexAllow, Some(pattern));
            }
        }
        for (t, pattern, re) in &self.regex_typed_allow {
            if *t == qtype && re.is_match(key) {
                return (FilterVerdict::Allow, MatchStage::RegexAllow, Some(pattern));
            }
        }

        let nxdomain_lifted = self.rewrite_lifted(key, |v| *v == RewriteValue::NxDomain);
        if let Some(m) = self.lookup(&p.block, key, count) {
            return (
                FilterVerdict::Block(self.default_block),
                MatchStage::Block,
                Some(m),
            );
        }
        if !nxdomain_lifted {
            if let Some(m) = self.lookup(&p.rewrite_nxdomain, key, count) {
                return (
                    FilterVerdict::Block(self.default_block),
                    MatchStage::Block,
                    Some(m),
                );
            }
        }
        if let Some((zone, LocalZoneAction::Deny)) = local_zone_of(key) {
            local_zone_hit(zone);
            return (
                FilterVerdict::Block(self.default_block),
                MatchStage::Block,
                Some(zone),
            );
        }
        if let Some(m) = self.regex_block.find(key) {
            return (
                FilterVerdict::Block(self.default_block),
                MatchStage::RegexBlock,
                Some(m),
            );
        }
        if !nxdomain_lifted {
            if let Some(m) = self.regex_nxdomain.find(key) {
                return (
                    FilterVerdict::Block(self.default_block),
                    MatchStage::RegexBlock,
                    Some(m),
                );
            }
        }
        for (excluded, set) in &p.typed_block_except {
            if !excluded.contains(&qtype) {
                if let Some(m) = self.lookup(set, key, count) {
                    return (
                        FilterVerdict::Block(self.default_block),
                        MatchStage::TypedBlock,
                        Some(m),
                    );
                }
            }
        }
        for (t, set) in &p.typed_block {
            if *t == qtype {
                if let Some(m) = self.lookup(set, key, count) {
                    return (
                        FilterVerdict::Block(self.default_block),
                        MatchStage::TypedBlock,
                        Some(m),
                    );
                }
            }
        }
        for (excluded, pattern, re) in &self.regex_typed_except {
            if !excluded.contains(&qtype) && re.is_match(key) {
                return (
                    FilterVerdict::Block(self.default_block),
                    MatchStage::TypedBlock,
                    Some(pattern),
                );
            }
        }
        for (t, pattern, re) in &self.regex_typed {
            if *t == qtype && re.is_match(key) {
                return (
                    FilterVerdict::Block(self.default_block),
                    MatchStage::TypedBlock,
                    Some(pattern),
                );
            }
        }
        (FilterVerdict::Allow, MatchStage::DefaultAllow, None)
    }

    /// Whether an `@@` rule with `$dnsrewrite` covering `key` lifts the `$dnsrewrite` rules whose
    /// value passes `is_value`.
    fn rewrite_lifted(&self, key: &str, is_value: impl Fn(&RewriteValue) -> bool) -> bool {
        self.rewrite_exceptions.iter().any(|(regex, exception)| {
            exception.value.as_ref().is_none_or(&is_value)
                && match regex {
                    Some(re) => re.is_match(key),
                    None => covers(&exception.pattern, key),
                }
        })
    }

    #[inline]
    /// Counts the hit when `count` is set.
    fn lookup<'a>(&'a self, set: &'a DomainSet, key: &'a str, count: bool) -> Option<&'a str> {
        if count {
            set.hit(key)
        } else {
            set.matched(key)
        }
    }
}

#[cfg(test)]
mod tests;
