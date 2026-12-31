use std::borrow::Cow;
use std::cell::OnceCell;
use std::sync::atomic::AtomicU64;

use onetdns_core::{
    BlockResponse, ClientInfo, FilterExplanation, FilterVerdict, MatchStage, RewriteTarget,
};
use onetdns_proto::{Labels, Name, RecordType};

use super::client::{rule_key, ClientPolicy, ClientRule, FilterClient};
use super::domain_set::{DomainSet, Matched, NO_SOURCE};
use super::local_zone::{LocalZoneAction, LocalZoneEntry, StaticAnswer};
use super::name::NameKey;
use super::pattern::{RegexAction, RegexRule};
use super::rewrite::RewriteValue;
use super::rpz::RpzTrigger;
use super::BlockEngine;

impl BlockEngine {
    pub fn verdict(&self, name: &Name, qtype: RecordType, client: &ClientInfo) -> FilterVerdict {
        self.client(*client).verdict(name, qtype)
    }

    pub fn explain(
        &self,
        name: &Name,
        qtype: RecordType,
        client: &ClientInfo,
    ) -> FilterExplanation<'_> {
        self.client(*client).explain(name, qtype)
    }
}

fn allowed<'a>() -> FilterExplanation<'a> {
    FilterExplanation {
        verdict: FilterVerdict::Allow,
        stage: MatchStage::DefaultAllow,
        matched: None,
        source: None,
        hits: None,
    }
}

fn unlisted<'a>(rule: &'a str, hits: Option<&'a AtomicU64>) -> Matched<'a> {
    Matched {
        rule,
        source: NO_SOURCE,
        hits,
    }
}

type Classified<'a> = (FilterVerdict, MatchStage, Option<Matched<'a>>);

struct Query<'a, 'c> {
    key: &'a str,
    qtype: RecordType,
    client: &'c ClientInfo<'c>,
    policy: Option<&'a ClientPolicy>,
    local_zone: OnceCell<Option<(&'a str, &'a LocalZoneEntry)>>,
    regexes: OnceCell<Vec<u32>>,
}

impl<'e> FilterClient<'e, '_> {
    pub fn verdict<'n>(&self, name: impl Into<Labels<'n>>, qtype: RecordType) -> FilterVerdict {
        let mut key = NameKey::default();
        self.verdict_with_rule(name, qtype, &mut key).verdict
    }

    pub fn verdict_with_rule<'k, 'n>(
        &self,
        name: impl Into<Labels<'n>>,
        qtype: RecordType,
        key: &'k mut NameKey,
    ) -> FilterExplanation<'k>
    where
        'e: 'k,
    {
        if !self.engine.has_verdict_rules {
            return allowed();
        }
        let Some(key) = key.normalize(name.into()) else {
            return allowed();
        };
        let (verdict, stage, matched) = self.engine.classify(key, qtype, self, self.policy());
        FilterExplanation {
            verdict,
            stage,
            matched: matched.map(|m| Cow::Borrowed(m.rule)),
            source: matched.and_then(|m| self.engine.source_name(m.source)),
            hits: matched.and_then(|m| m.hits.filter(|_| self.engine.track_hits)),
        }
    }

    pub fn explain<'n>(
        &self,
        name: impl Into<Labels<'n>>,
        qtype: RecordType,
    ) -> FilterExplanation<'e> {
        let mut key = NameKey::default();
        let Some(key) = key.normalize(name.into()) else {
            return allowed();
        };
        let (verdict, stage, matched) = self.engine.classify(key, qtype, self, self.policy());
        FilterExplanation {
            verdict,
            stage,
            matched: matched.map(|m| Cow::Owned(m.rule.to_string())),
            source: matched.and_then(|m| self.engine.source_name(m.source)),
            hits: None,
        }
    }
}

impl BlockEngine {
    fn source_name(&self, source: u32) -> Option<&str> {
        if source == NO_SOURCE {
            return None;
        }
        self.parts.sources.get(source as usize).map(String::as_str)
    }

    /// No response comes before a block, or a block would make the server answer the name.
    fn classify<'a>(
        &'a self,
        key: &'a str,
        qtype: RecordType,
        client: &ClientInfo<'_>,
        policy: Option<&'a ClientPolicy>,
    ) -> Classified<'a> {
        let q = Query {
            key,
            qtype,
            client,
            policy,
            local_zone: OnceCell::new(),
            regexes: OnceCell::new(),
        };
        let early = self
            .client_policy(&q)
            .or_else(|| self.rpz_client_ip(&q))
            .or_else(|| self.client_rules(&q))
            .or_else(|| self.important_allow(&q));
        if let Some(found) = early {
            return found;
        }
        let rpz = self.parts.rpz_qnames.lookup(key);
        let rpz = rpz.as_ref();
        self.no_response(&q, rpz)
            .or_else(|| self.important_block(&q))
            .or_else(|| self.refuse(&q, rpz))
            .or_else(|| self.nodata(&q, rpz))
            .or_else(|| self.rewrite(&q, rpz))
            .or_else(|| self.allow(&q, rpz))
            .or_else(|| self.typed_allow(&q))
            .or_else(|| self.block(&q, rpz))
            .or_else(|| self.typed_block(&q))
            .unwrap_or((FilterVerdict::Allow, MatchStage::DefaultAllow, None))
    }

    fn client_policy<'a>(&'a self, q: &Query<'a, '_>) -> Option<Classified<'a>> {
        let policy = q.policy?;
        if policy.disable_filtering {
            return Some((FilterVerdict::Allow, MatchStage::ClientPolicyDisable, None));
        }
        if let Some(m) = policy.allow.find(q.key) {
            return Some((FilterVerdict::Allow, MatchStage::ClientPolicyAllow, Some(m)));
        }
        let m = policy.block.find(q.key)?;
        Some((
            FilterVerdict::Block(self.default_block),
            MatchStage::ClientPolicyBlock,
            Some(m),
        ))
    }

    fn rpz_client_ip<'a>(&'a self, q: &Query<'a, '_>) -> Option<Classified<'a>> {
        let at = self.rpz_client_ip_nets.find(&q.client.source_ip)?;
        let rule = &self.parts.rpz_client_ip[at];
        Some((
            rule.verdict.clone(),
            MatchStage::RpzClientIp,
            Some(unlisted(&rule.display, None)),
        ))
    }

    fn client_rules<'a>(&'a self, q: &Query<'a, '_>) -> Option<Classified<'a>> {
        let rules = &self.parts.client_rules;
        if rules.is_empty() {
            return None;
        }
        let key = q.key;
        let tags: &[String] = q.policy.map(|pol| pol.tags()).unwrap_or(&[]);
        let first_client_rule = self.parts.regexes.len();
        let by_regex = self.regex_matches(q).iter();
        let by_regex = by_regex.filter_map(|&at| (at as usize).checked_sub(first_client_rule));
        // The first allowing rule in list order wins, then the first blocking one.
        let (mut allow, mut block) = (None, None);
        for i in self.client_rule_index.candidates(key).chain(by_regex) {
            let r: &ClientRule = &rules[i];
            let first = if r.allow { &mut allow } else { &mut block };
            if first.is_none_or(|first| i < first) && r.applies(key, q.client, tags) {
                *first = Some(i);
            }
        }
        if let Some(i) = allow {
            return Some((
                FilterVerdict::Allow,
                MatchStage::ClientRuleAllow,
                rule_key(&rules[i]).map(|rule| unlisted(rule, None)),
            ));
        }
        let i = block?;
        Some((
            FilterVerdict::Block(self.default_block),
            MatchStage::ClientRuleBlock,
            rule_key(&rules[i]).map(|rule| unlisted(rule, None)),
        ))
    }

    fn important_allow<'a>(&'a self, q: &Query<'a, '_>) -> Option<Classified<'a>> {
        let m = self
            .parts
            .allow_important
            .find(q.key)
            .or_else(|| self.regex(q, |action| *action == RegexAction::AllowImportant))?;
        Some((FilterVerdict::Allow, MatchStage::ImportantAllow, Some(m)))
    }

    fn no_response<'a>(
        &'a self,
        q: &Query<'a, '_>,
        rpz: Option<&RpzTrigger<'a>>,
    ) -> Option<Classified<'a>> {
        if let Some(found) = self.rpz_at(rpz, MatchStage::NoResponse) {
            return Some(found);
        }
        let m = self
            .coded(&self.parts.no_response, q, RewriteValue::NoResponse)
            .or_else(|| self.coded_regex(q, RewriteValue::NoResponse))?;
        Some((FilterVerdict::Drop, MatchStage::NoResponse, Some(m)))
    }

    fn important_block<'a>(&'a self, q: &Query<'a, '_>) -> Option<Classified<'a>> {
        let m = self
            .parts
            .block_important
            .find(q.key)
            .or_else(|| self.regex(q, |action| *action == RegexAction::BlockImportant))?;
        Some((
            FilterVerdict::Block(self.default_block),
            MatchStage::ImportantBlock,
            Some(m),
        ))
    }

    fn refuse<'a>(
        &'a self,
        q: &Query<'a, '_>,
        rpz: Option<&RpzTrigger<'a>>,
    ) -> Option<Classified<'a>> {
        let refused = |m| {
            Some((
                FilterVerdict::Block(BlockResponse::Refused),
                MatchStage::Refuse,
                Some(m),
            ))
        };
        if let Some(m) = self.parts.refuse.find(q.key) {
            return refused(m);
        }
        if let Some(found) = self.rpz_at(rpz, MatchStage::Refuse) {
            return Some(found);
        }
        if let Some(m) = self
            .coded(&self.parts.rewrite_refuse, q, RewriteValue::Refused)
            .or_else(|| self.coded_regex(q, RewriteValue::Refused))
        {
            return refused(m);
        }
        let (zone, LocalZoneAction::Refuse) = self.local_zone(q)? else {
            return None;
        };
        refused(zone)
    }

    fn nodata<'a>(
        &'a self,
        q: &Query<'a, '_>,
        rpz: Option<&RpzTrigger<'a>>,
    ) -> Option<Classified<'a>> {
        if let Some(found) = self.rpz_at(rpz, MatchStage::NoData) {
            return Some(found);
        }
        let m = self
            .coded(&self.parts.rewrite_nodata, q, RewriteValue::NoData)
            .or_else(|| self.coded_regex(q, RewriteValue::NoData))?;
        Some((
            FilterVerdict::Block(BlockResponse::NoData),
            MatchStage::NoData,
            Some(m),
        ))
    }

    fn rewrite<'a>(
        &'a self,
        q: &Query<'a, '_>,
        rpz: Option<&RpzTrigger<'a>>,
    ) -> Option<Classified<'a>> {
        let key = q.key;
        let answer_lifted =
            |t: &RewriteTarget| self.lifted(q, |v| matches!(v, RewriteValue::Answer(a) if a == t));
        if let Some((name, rewrite)) = self.parts.rewrites.get(key, answer_lifted) {
            let m = Matched {
                rule: name,
                source: rewrite.source,
                hits: Some(&rewrite.hits),
            };
            let verdict = FilterVerdict::Rewrite(rewrite.target.clone());
            return Some((verdict, MatchStage::Rewrite, Some(m)));
        }
        if let Some(found) = self.rpz_at(rpz, MatchStage::Rewrite) {
            return Some(found);
        }
        match self.local_zone(q) {
            Some((zone, LocalZoneAction::Rewrite(t))) => {
                let verdict = FilterVerdict::Rewrite(t.clone());
                return Some((verdict, MatchStage::Rewrite, Some(zone)));
            }
            Some((zone, LocalZoneAction::Static(data))) => {
                let verdict = match data.answer(key) {
                    StaticAnswer::Data(t) => FilterVerdict::Rewrite(t.clone()),
                    StaticAnswer::NoData => FilterVerdict::Block(BlockResponse::NoData),
                    StaticAnswer::NxDomain => FilterVerdict::Block(BlockResponse::NxDomain),
                };
                return Some((verdict, MatchStage::Rewrite, Some(zone)));
            }
            _ => {}
        }
        let mut target = None;
        let m = self.regex(q, |action| match action {
            RegexAction::Rewrite(RewriteValue::Answer(t)) if !answer_lifted(t) => {
                target = Some(t.clone());
                true
            }
            _ => false,
        })?;
        Some((
            FilterVerdict::Rewrite(target?),
            MatchStage::Rewrite,
            Some(m),
        ))
    }

    fn allow<'a>(
        &'a self,
        q: &Query<'a, '_>,
        rpz: Option<&RpzTrigger<'a>>,
    ) -> Option<Classified<'a>> {
        if let Some(m) = self.parts.allow.find(q.key) {
            return Some((FilterVerdict::Allow, MatchStage::Allow, Some(m)));
        }
        if let Some(found) = self.rpz_at(rpz, MatchStage::Allow) {
            return Some(found);
        }
        let m = self.regex(q, |action| *action == RegexAction::Allow)?;
        Some((FilterVerdict::Allow, MatchStage::RegexAllow, Some(m)))
    }

    fn typed_allow<'a>(&'a self, q: &Query<'a, '_>) -> Option<Classified<'a>> {
        let qtype = q.qtype;
        let allowed = |stage, m| Some((FilterVerdict::Allow, stage, Some(m)));
        for (excluded, set) in &self.parts.typed_allow_except {
            if !excluded.contains(&qtype) {
                if let Some(m) = set.find(q.key) {
                    return allowed(MatchStage::Allow, m);
                }
            }
        }
        for (t, set) in &self.parts.typed_allow {
            if *t == qtype {
                if let Some(m) = set.find(q.key) {
                    return allowed(MatchStage::Allow, m);
                }
            }
        }
        let applies = |action: &RegexAction| matches!(action, RegexAction::AllowTyped(types) if types.contains(qtype));
        allowed(MatchStage::RegexAllow, self.regex(q, applies)?)
    }

    fn block<'a>(
        &'a self,
        q: &Query<'a, '_>,
        rpz: Option<&RpzTrigger<'a>>,
    ) -> Option<Classified<'a>> {
        let blocked = |stage, m| Some((FilterVerdict::Block(self.default_block), stage, Some(m)));
        if let Some(m) = self.parts.block.find(q.key) {
            return blocked(MatchStage::Block, m);
        }
        if let Some(found) = self.rpz_at(rpz, MatchStage::Block) {
            return Some(found);
        }
        if let Some(m) = self.coded(&self.parts.rewrite_nxdomain, q, RewriteValue::NxDomain) {
            return blocked(MatchStage::Block, m);
        }
        if let Some((zone, LocalZoneAction::Deny)) = self.local_zone(q) {
            return blocked(MatchStage::Block, zone);
        }
        let m = self
            .regex(q, |action| *action == RegexAction::Block)
            .or_else(|| self.coded_regex(q, RewriteValue::NxDomain))?;
        blocked(MatchStage::RegexBlock, m)
    }

    fn typed_block<'a>(&'a self, q: &Query<'a, '_>) -> Option<Classified<'a>> {
        let qtype = q.qtype;
        let blocked = |m| {
            Some((
                FilterVerdict::Block(self.default_block),
                MatchStage::TypedBlock,
                Some(m),
            ))
        };
        for (excluded, set) in &self.parts.typed_block_except {
            if !excluded.contains(&qtype) {
                if let Some(m) = set.find(q.key) {
                    return blocked(m);
                }
            }
        }
        for (t, set) in &self.parts.typed_block {
            if *t == qtype {
                if let Some(m) = set.find(q.key) {
                    return blocked(m);
                }
            }
        }
        let applies = |action: &RegexAction| matches!(action, RegexAction::BlockTyped(types) if types.contains(qtype));
        blocked(self.regex(q, applies)?)
    }

    fn local_zone<'a>(&'a self, q: &Query<'a, '_>) -> Option<(Matched<'a>, &'a LocalZoneAction)> {
        let zones = &self.parts.local_zones;
        if zones.is_empty() {
            return None;
        }
        let (zone, entry) = (*q.local_zone.get_or_init(|| zones.lookup(q.key)))?;
        Some((unlisted(zone, Some(&entry.hits)), &entry.action))
    }

    fn rpz_at<'a>(
        &self,
        rpz: Option<&RpzTrigger<'a>>,
        stage: MatchStage,
    ) -> Option<Classified<'a>> {
        let trigger = rpz.filter(|trigger| trigger.stage == stage)?;
        Some(self.rpz_answer(trigger))
    }

    /// Cold, so the stages after it do not slow down.
    #[cold]
    fn rpz_answer<'a>(&self, trigger: &RpzTrigger<'a>) -> Classified<'a> {
        let verdict = match trigger.stage {
            MatchStage::Block => FilterVerdict::Block(self.default_block),
            _ => trigger.verdict.clone(),
        };
        let matched = unlisted(trigger.owner, trigger.hits);
        (verdict, trigger.stage, Some(matched))
    }

    fn coded<'a>(
        &'a self,
        set: &'a DomainSet,
        q: &Query<'a, '_>,
        code: RewriteValue,
    ) -> Option<Matched<'a>> {
        let found = set.find(q.key)?;
        (!self.lifted(q, |v| *v == code)).then_some(found)
    }

    fn coded_regex(&self, q: &Query, code: RewriteValue) -> Option<Matched<'_>> {
        self.regex(q, |action| match action {
            RegexAction::Rewrite(value) => *value == code && !self.lifted(q, |v| *v == code),
            _ => false,
        })
    }

    fn lifted(&self, q: &Query, is_value: impl Fn(&RewriteValue) -> bool) -> bool {
        let lifts = |value: &Option<RewriteValue>| value.as_ref().is_none_or(&is_value);
        self.rewrite_exceptions.any(q.key, lifts)
            || self.matched(q).any(|(_, rule)| match &rule.action {
                RegexAction::LiftRewrite(value) => lifts(value),
                _ => false,
            })
    }

    #[inline]
    fn regex_matches<'q>(&self, q: &'q Query) -> &'q [u32] {
        if self.regexes.is_empty() {
            return &[];
        }
        q.regexes.get_or_init(|| self.regexes.matches(q.key))
    }

    fn matched<'a>(&'a self, q: &'a Query) -> impl Iterator<Item = (usize, &'a RegexRule)> {
        let numbers = self.regex_matches(q).iter().map(|&at| at as usize);
        numbers.map_while(|at| Some((at, self.parts.regexes.get(at)?)))
    }

    fn regex(
        &self,
        q: &Query,
        mut applies: impl FnMut(&RegexAction) -> bool,
    ) -> Option<Matched<'_>> {
        let (at, _) = self.matched(q).find(|(_, rule)| applies(&rule.action))?;
        let rule = &self.parts.regexes[at];
        Some(Matched {
            rule: &rule.pattern,
            source: rule.source,
            hits: Some(self.regexes.hits(at)),
        })
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/verdict.rs"]
mod tests;
