//! The priority ladder one query walks, and the verdict it ends on.

use std::borrow::Cow;
use std::cell::OnceCell;

use onetdns_core::{
    BlockResponse, ClientInfo, FilterEngine, FilterExplanation, FilterVerdict, MatchStage,
    RewriteTarget,
};
use onetdns_proto::{Labels, Name, RecordType};

use super::client::{rule_key, ClientPolicy, ClientRule, FilterClient};
use super::domain_set::{DomainSet, NO_SOURCE};
use super::local_zone::{LocalZoneAction, StaticAnswer};
use super::name::NameKey;
use super::pattern::{CompiledRegex, RegexMatcher};
use super::rewrite::RewriteValue;
use super::rpz::RpzTrigger;
use super::BlockEngine;

impl FilterEngine for BlockEngine {
    fn verdict(&self, name: &Name, qtype: RecordType, client: &ClientInfo) -> FilterVerdict {
        self.client(*client).verdict(name, qtype)
    }

    fn explain(
        &self,
        name: &Name,
        qtype: RecordType,
        client: &ClientInfo,
    ) -> FilterExplanation<'_> {
        self.client(*client).explain(name, qtype)
    }
}

/// Allow by default, for a name with nothing to match.
fn allowed<'a>() -> FilterExplanation<'a> {
    FilterExplanation {
        verdict: FilterVerdict::Allow,
        stage: MatchStage::DefaultAllow,
        matched: None,
        source: None,
    }
}

/// The rule behind a verdict and the list it came from.
#[derive(Clone, Copy)]
struct Matched<'a> {
    rule: &'a str,
    /// NO_SOURCE for a rule from no list.
    source: u32,
}

impl<'a> Matched<'a> {
    /// A rule whose list is not kept, such as a local zone or an RPZ trigger.
    fn unlisted(rule: &'a str) -> Self {
        Self {
            rule,
            source: NO_SOURCE,
        }
    }
}

/// The regex rule that applied to the query; the hit counts when the query counts.
fn applied<'a>(rule: &'a CompiledRegex, q: &Query) -> Matched<'a> {
    if q.count {
        rule.hits.record();
    }
    Matched {
        rule: &rule.pattern,
        source: rule.source,
    }
}

/// The rule in `regexes` that matches the query, counted as in `applied`.
fn regex<'a>(regexes: &'a RegexMatcher, q: &Query) -> Option<Matched<'a>> {
    regexes.find(q.key).map(|rule| applied(rule, q))
}

/// A verdict, the stage that gave it, and the rule behind it.
type Classified<'a> = (FilterVerdict, MatchStage, Option<Matched<'a>>);

/// A name on its way down the ladder.
struct Query<'a, 'c> {
    key: &'a str,
    qtype: RecordType,
    client: &'c ClientInfo<'c>,
    policy: Option<&'a ClientPolicy>,
    count: bool,
    /// Looked up when a stage first needs it.
    local_zone: OnceCell<Option<(&'a str, &'a LocalZoneAction)>>,
}

impl<'e> FilterClient<'e, '_> {
    pub fn verdict<'n>(&self, name: impl Into<Labels<'n>>, qtype: RecordType) -> FilterVerdict {
        self.verdict_counting(name.into(), qtype, self.engine.track_hits)
    }

    /// `verdict` without counting a rule hit, for a check after which the query may still go to
    /// the path that applies the verdict and counts it.
    pub fn verdict_uncounted<'n>(
        &self,
        name: impl Into<Labels<'n>>,
        qtype: RecordType,
    ) -> FilterVerdict {
        self.verdict_counting(name.into(), qtype, false)
    }

    fn verdict_counting(&self, name: Labels<'_>, qtype: RecordType, count: bool) -> FilterVerdict {
        if !self.engine.has_verdict_rules {
            return FilterVerdict::Allow;
        }
        let mut key = NameKey::default();
        let Some(key) = key.normalize(name) else {
            return FilterVerdict::Allow;
        };
        self.engine
            .classify(key, qtype, self, self.policy(), count)
            .0
    }

    /// `verdict` with the stage, rule, and list behind it from the same lookup. A rule matched by
    /// name is the part of the name, normalized into `key`, that it matched.
    pub fn verdict_with_rule<'k, 'n>(
        &self,
        name: impl Into<Labels<'n>>,
        qtype: RecordType,
        key: &'k mut NameKey,
    ) -> FilterExplanation<'k>
    where
        'e: 'k,
    {
        self.explain_counting(name.into(), qtype, key, self.engine.track_hits)
    }

    /// `verdict_with_rule` without counting the hit, like `verdict_uncounted`.
    pub fn verdict_with_rule_uncounted<'k, 'n>(
        &self,
        name: impl Into<Labels<'n>>,
        qtype: RecordType,
        key: &'k mut NameKey,
    ) -> FilterExplanation<'k>
    where
        'e: 'k,
    {
        self.explain_counting(name.into(), qtype, key, false)
    }

    fn explain_counting<'k>(
        &self,
        name: Labels<'_>,
        qtype: RecordType,
        key: &'k mut NameKey,
        count: bool,
    ) -> FilterExplanation<'k>
    where
        'e: 'k,
    {
        if !self.engine.has_verdict_rules {
            return allowed();
        }
        let Some(key) = key.normalize(name) else {
            return allowed();
        };
        let (verdict, stage, matched) =
            self.engine.classify(key, qtype, self, self.policy(), count);
        FilterExplanation {
            verdict,
            stage,
            matched: matched.map(|m| Cow::Borrowed(m.rule)),
            source: matched.and_then(|m| self.engine.source_name(m.source)),
        }
    }

    /// For diagnostics: walks the ladder even when there are no verdict rules, so a client policy
    /// still shows. Counts no hit, and keeps a copy of the rule.
    pub fn explain<'n>(
        &self,
        name: impl Into<Labels<'n>>,
        qtype: RecordType,
    ) -> FilterExplanation<'e> {
        let mut key = NameKey::default();
        let Some(key) = key.normalize(name.into()) else {
            return allowed();
        };
        let (verdict, stage, matched) =
            self.engine.classify(key, qtype, self, self.policy(), false);
        FilterExplanation {
            verdict,
            stage,
            matched: matched.map(|m| Cow::Owned(m.rule.to_string())),
            source: matched.and_then(|m| self.engine.source_name(m.source)),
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

    /// Walks the priority ladder; the core of the engine.
    ///
    /// No response comes before every block: if a block won, one rule in another list would make
    /// the server answer a name it was meant to hide, and the block rule's intent is kept without
    /// answering.
    ///
    /// Only the most specific local zone is looked up, and its action is used at the refuse,
    /// rewrite, or block stage that fits. A transparent zone leaves no local zone action.
    ///
    /// RPZ gives a name one QNAME trigger, also looked up once; its action is used in the stage
    /// that gives the same answer.
    ///
    /// This order is what the rules mean; changing it changes what the operator expects.
    fn classify<'a>(
        &'a self,
        key: &'a str,
        qtype: RecordType,
        client: &ClientInfo<'_>,
        policy: Option<&'a ClientPolicy>,
        count: bool,
    ) -> Classified<'a> {
        let q = Query {
            key,
            qtype,
            client,
            policy,
            count,
            local_zone: OnceCell::new(),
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
        if let Some(m) = self.lookup(&policy.allow, q) {
            return Some((FilterVerdict::Allow, MatchStage::ClientPolicyAllow, Some(m)));
        }
        let m = self.lookup(&policy.block, q)?;
        Some((
            FilterVerdict::Block(self.default_block),
            MatchStage::ClientPolicyBlock,
            Some(m),
        ))
    }

    fn rpz_client_ip<'a>(&'a self, q: &Query<'a, '_>) -> Option<Classified<'a>> {
        let (_, at) = self.rpz_client_ip_nets.longest(&q.client.source_ip)?;
        let rule = &self.parts.rpz_client_ip[at];
        Some((
            rule.verdict.clone(),
            MatchStage::RpzClientIp,
            Some(Matched::unlisted(&rule.display)),
        ))
    }

    fn client_rules<'a>(&'a self, q: &Query<'a, '_>) -> Option<Classified<'a>> {
        let rules = &self.parts.client_rules;
        if rules.is_empty() {
            return None;
        }
        let key = q.key;
        let tags: &[String] = q.policy.map(|pol| pol.tags()).unwrap_or(&[]);
        let applies = |i: usize, r: &ClientRule| {
            if r.regex.is_some() {
                match self.client_rule_regex.get(i).and_then(|o| o.as_ref()) {
                    Some(re) if re.is_match(key) => {}
                    _ => return false,
                }
            }
            r.applies(key, q.client, tags)
        };
        // The first allowing rule in list order wins, then the first blocking one.
        let (mut allow, mut block) = (None, None);
        for i in self.client_rule_index.candidates(key) {
            let r = &rules[i];
            let first = if r.allow { &mut allow } else { &mut block };
            if first.is_none_or(|first| i < first) && applies(i, r) {
                *first = Some(i);
            }
        }
        if let Some(i) = allow {
            return Some((
                FilterVerdict::Allow,
                MatchStage::ClientRuleAllow,
                rule_key(&rules[i]).map(Matched::unlisted),
            ));
        }
        let i = block?;
        Some((
            FilterVerdict::Block(self.default_block),
            MatchStage::ClientRuleBlock,
            rule_key(&rules[i]).map(Matched::unlisted),
        ))
    }

    fn important_allow<'a>(&'a self, q: &Query<'a, '_>) -> Option<Classified<'a>> {
        let m = self
            .lookup(&self.parts.allow_important, q)
            .or_else(|| regex(&self.regex_allow_important, q))?;
        Some((FilterVerdict::Allow, MatchStage::ImportantAllow, Some(m)))
    }

    fn no_response<'a>(
        &'a self,
        q: &Query<'a, '_>,
        rpz: Option<&RpzTrigger<'a>>,
    ) -> Option<Classified<'a>> {
        if let Some(found) = self.rpz_at(q, rpz, MatchStage::NoResponse) {
            return Some(found);
        }
        let m = self
            .coded(&self.parts.no_response, q, RewriteValue::NoResponse)
            .or_else(|| self.coded_regex(&self.regex_no_response, q, RewriteValue::NoResponse))?;
        Some((FilterVerdict::Drop, MatchStage::NoResponse, Some(m)))
    }

    fn important_block<'a>(&'a self, q: &Query<'a, '_>) -> Option<Classified<'a>> {
        let m = self
            .lookup(&self.parts.block_important, q)
            .or_else(|| regex(&self.regex_block_important, q))?;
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
        if let Some(m) = self.lookup(&self.parts.refuse, q) {
            return refused(m);
        }
        if let Some(found) = self.rpz_at(q, rpz, MatchStage::Refuse) {
            return Some(found);
        }
        if let Some(m) = self
            .coded(&self.parts.rewrite_refuse, q, RewriteValue::Refused)
            .or_else(|| self.coded_regex(&self.regex_refuse, q, RewriteValue::Refused))
        {
            return refused(m);
        }
        if let Some((zone, LocalZoneAction::Refuse)) = self.local_zone(q) {
            self.local_zone_hit(q, zone);
            return refused(Matched::unlisted(zone));
        }
        None
    }

    fn nodata<'a>(
        &'a self,
        q: &Query<'a, '_>,
        rpz: Option<&RpzTrigger<'a>>,
    ) -> Option<Classified<'a>> {
        if let Some(found) = self.rpz_at(q, rpz, MatchStage::NoData) {
            return Some(found);
        }
        let m = self
            .coded(&self.parts.rewrite_nodata, q, RewriteValue::NoData)
            .or_else(|| self.coded_regex(&self.regex_nodata, q, RewriteValue::NoData))?;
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
        let answer_lifted = |t: &RewriteTarget| {
            self.rewrite_exceptions
                .lift(key, |v| matches!(v, RewriteValue::Answer(a) if a == t))
        };
        if let Some((name, rewrite)) = self.parts.rewrites.get(key, answer_lifted) {
            if q.count {
                rewrite.hits.record();
            }
            let m = Matched {
                rule: name,
                source: rewrite.source,
            };
            let verdict = FilterVerdict::Rewrite(rewrite.target.clone());
            return Some((verdict, MatchStage::Rewrite, Some(m)));
        }
        if let Some(found) = self.rpz_at(q, rpz, MatchStage::Rewrite) {
            return Some(found);
        }
        match self.local_zone(q) {
            Some((zone, LocalZoneAction::Rewrite(t))) => {
                self.local_zone_hit(q, zone);
                return Some((
                    FilterVerdict::Rewrite(t.clone()),
                    MatchStage::Rewrite,
                    Some(Matched::unlisted(zone)),
                ));
            }
            Some((zone, LocalZoneAction::Static(data))) => {
                self.local_zone_hit(q, zone);
                let verdict = match data.answer(key) {
                    StaticAnswer::Data(t) => FilterVerdict::Rewrite(t.clone()),
                    StaticAnswer::NoData => FilterVerdict::Block(BlockResponse::NoData),
                    StaticAnswer::NxDomain => FilterVerdict::Block(BlockResponse::NxDomain),
                };
                return Some((verdict, MatchStage::Rewrite, Some(Matched::unlisted(zone))));
            }
            _ => {}
        }
        let (t, rule) = self
            .regex_rewrites
            .iter()
            .find(|(t, rule)| rule.regex.is_match(key) && !answer_lifted(t))?;
        Some((
            FilterVerdict::Rewrite(t.clone()),
            MatchStage::Rewrite,
            Some(applied(rule, q)),
        ))
    }

    fn allow<'a>(
        &'a self,
        q: &Query<'a, '_>,
        rpz: Option<&RpzTrigger<'a>>,
    ) -> Option<Classified<'a>> {
        if let Some(m) = self.lookup(&self.parts.allow, q) {
            return Some((FilterVerdict::Allow, MatchStage::Allow, Some(m)));
        }
        if let Some(found) = self.rpz_at(q, rpz, MatchStage::Allow) {
            return Some(found);
        }
        let m = regex(&self.regex_allow, q)?;
        Some((FilterVerdict::Allow, MatchStage::RegexAllow, Some(m)))
    }

    fn typed_allow<'a>(&'a self, q: &Query<'a, '_>) -> Option<Classified<'a>> {
        let (key, qtype) = (q.key, q.qtype);
        let allowed = |stage, m| Some((FilterVerdict::Allow, stage, Some(m)));
        for (excluded, set) in &self.parts.typed_allow_except {
            if !excluded.contains(&qtype) {
                if let Some(m) = self.lookup(set, q) {
                    return allowed(MatchStage::Allow, m);
                }
            }
        }
        for (t, set) in &self.parts.typed_allow {
            if *t == qtype {
                if let Some(m) = self.lookup(set, q) {
                    return allowed(MatchStage::Allow, m);
                }
            }
        }
        for (excluded, rule) in &self.regex_typed_allow_except {
            if !excluded.contains(&qtype) && rule.regex.is_match(key) {
                return allowed(MatchStage::RegexAllow, applied(rule, q));
            }
        }
        for (t, rule) in &self.regex_typed_allow {
            if *t == qtype && rule.regex.is_match(key) {
                return allowed(MatchStage::RegexAllow, applied(rule, q));
            }
        }
        None
    }

    fn block<'a>(
        &'a self,
        q: &Query<'a, '_>,
        rpz: Option<&RpzTrigger<'a>>,
    ) -> Option<Classified<'a>> {
        let blocked = |stage, m| Some((FilterVerdict::Block(self.default_block), stage, Some(m)));
        if let Some(m) = self.lookup(&self.parts.block, q) {
            return blocked(MatchStage::Block, m);
        }
        if let Some(found) = self.rpz_at(q, rpz, MatchStage::Block) {
            return Some(found);
        }
        if let Some(m) = self.coded(&self.parts.rewrite_nxdomain, q, RewriteValue::NxDomain) {
            return blocked(MatchStage::Block, m);
        }
        if let Some((zone, LocalZoneAction::Deny)) = self.local_zone(q) {
            self.local_zone_hit(q, zone);
            return blocked(MatchStage::Block, Matched::unlisted(zone));
        }
        if let Some(m) = regex(&self.regex_block, q) {
            return blocked(MatchStage::RegexBlock, m);
        }
        let m = self.coded_regex(&self.regex_nxdomain, q, RewriteValue::NxDomain)?;
        blocked(MatchStage::RegexBlock, m)
    }

    fn typed_block<'a>(&'a self, q: &Query<'a, '_>) -> Option<Classified<'a>> {
        let (key, qtype) = (q.key, q.qtype);
        let blocked = |m| {
            Some((
                FilterVerdict::Block(self.default_block),
                MatchStage::TypedBlock,
                Some(m),
            ))
        };
        for (excluded, set) in &self.parts.typed_block_except {
            if !excluded.contains(&qtype) {
                if let Some(m) = self.lookup(set, q) {
                    return blocked(m);
                }
            }
        }
        for (t, set) in &self.parts.typed_block {
            if *t == qtype {
                if let Some(m) = self.lookup(set, q) {
                    return blocked(m);
                }
            }
        }
        for (excluded, rule) in &self.regex_typed_except {
            if !excluded.contains(&qtype) && rule.regex.is_match(key) {
                return blocked(applied(rule, q));
            }
        }
        for (t, rule) in &self.regex_typed {
            if *t == qtype && rule.regex.is_match(key) {
                return blocked(applied(rule, q));
            }
        }
        None
    }

    fn local_zone<'a>(&'a self, q: &Query<'a, '_>) -> Option<(&'a str, &'a LocalZoneAction)> {
        let zones = &self.parts.local_zones;
        if zones.is_empty() {
            return None;
        }
        *q.local_zone.get_or_init(|| zones.lookup(q.key))
    }

    /// Counts the hit on a local zone whose action was used.
    fn local_zone_hit(&self, q: &Query, zone: &str) {
        if q.count {
            self.parts.local_zones.record_hit(zone);
        }
    }

    /// The answer of the name's RPZ trigger if its action belongs to `stage`.
    fn rpz_at<'a>(
        &self,
        q: &Query,
        rpz: Option<&RpzTrigger<'a>>,
        stage: MatchStage,
    ) -> Option<Classified<'a>> {
        let trigger = rpz.filter(|trigger| trigger.stage == stage)?;
        Some(self.rpz_answer(trigger, q.count))
    }

    /// The answer of an RPZ trigger at the stage that takes its action. Cold, so that the checks
    /// for a trigger do not slow the stages after them.
    #[cold]
    fn rpz_answer<'a>(&self, trigger: &RpzTrigger<'a>, count: bool) -> Classified<'a> {
        if count {
            self.parts.rpz_qnames.record_hit(trigger);
        }
        let verdict = match trigger.stage {
            MatchStage::Block => FilterVerdict::Block(self.default_block),
            _ => trigger.verdict.clone(),
        };
        (
            verdict,
            trigger.stage,
            Some(Matched::unlisted(trigger.owner)),
        )
    }

    /// What the name matches in `set`, a set of `$dnsrewrite` rules answering `code`, unless an
    /// exception lifts them. The hit counts only when the match applies.
    fn coded<'a>(
        &'a self,
        set: &'a DomainSet,
        q: &Query<'a, '_>,
        code: RewriteValue,
    ) -> Option<Matched<'a>> {
        let (rule, source) = set.find(q.key, false)?;
        if self.rewrite_exceptions.lift(q.key, |v| *v == code) {
            return None;
        }
        if q.count {
            set.hit(q.key);
        }
        Some(Matched { rule, source })
    }

    /// The same for the regexes of such rules.
    fn coded_regex<'a>(
        &'a self,
        regexes: &'a RegexMatcher,
        q: &Query,
        code: RewriteValue,
    ) -> Option<Matched<'a>> {
        let rule = regexes.find(q.key)?;
        if self.rewrite_exceptions.lift(q.key, |v| *v == code) {
            return None;
        }
        Some(applied(rule, q))
    }

    /// What the name matches in `set`; the hit counts when the query counts.
    #[inline]
    fn lookup<'a>(&'a self, set: &'a DomainSet, q: &Query<'a, '_>) -> Option<Matched<'a>> {
        let (rule, source) = set.find(q.key, q.count)?;
        Some(Matched { rule, source })
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/verdict.rs"]
mod tests;
