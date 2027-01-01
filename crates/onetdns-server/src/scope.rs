use std::ops::ControlFlow;
use std::sync::Arc;

use onetdns_control::Action;
use onetdns_core::{BlockResponse, FilterExplanation, FilterVerdict, RateLimiter, RewriteTarget};
use onetdns_filter::{FilterClient, NameKey};
use onetdns_proto::{ede_code, Edns, Message, Name, RecordType, ResponseCode};
use onetdns_resolver::answer::error_resp;
use onetdns_resolver::cache::CacheHandle;
use onetdns_resolver::chain::Chain;
use onetdns_resolver::outcome::{ResolveFailure, ResolveOutcome, Ticket};

use crate::edns::{finalize, with_ede, BLOCKED};
use crate::observe::{QueryLog, RuleMatch};
use crate::response::block_resp;
use crate::EdnsBuffer;

pub(super) type Stage<T> = ControlFlow<Option<Message>, T>;

pub(super) type Kept<'r> = (&'r CacheHandle, Ticket);

pub(super) struct QueryScope<'r, 'c> {
    pub(super) request: &'r Message,
    pub(super) limiters: &'r [Arc<dyn RateLimiter>],
    pub(super) edns_buffer: EdnsBuffer,
    pub(super) block_ttl: u32,
    pub(super) client: FilterClient<'c, 'c>,
    pub(super) chain: &'r Chain,
    pub(super) resp_edns: Option<Edns>,
    pub(super) qname: &'r Name,
    pub(super) qtype: RecordType,
    /// The filter let it pass, and the rule that did counts once an answer is sure.
    pub(super) uncounted: bool,
}

impl QueryScope<'_, '_> {
    pub(super) fn count(&mut self) {
        if std::mem::take(&mut self.uncounted) {
            let mut key = NameKey::default();
            let explained = self
                .client
                .verdict_with_rule(self.qname, self.qtype, &mut key);
            explained.count_hit();
        }
    }

    /// Breaks without a response when the lane is full: the query then comes again.
    pub(super) fn unless_full(&self, outcome: ResolveOutcome) -> Stage<ResolveOutcome> {
        if let ResolveOutcome::Failure(ResolveFailure::Full) = outcome {
            self.limiters.refund(&self.client);
            return ControlFlow::Break(None);
        }
        ControlFlow::Continue(outcome)
    }

    /// Takes the response OPT, so call it once per query.
    pub(super) fn reply(&mut self, message: Message, ede: Option<(u16, &str)>) -> Option<Message> {
        let edns = self.resp_edns.take();
        let edns = match ede {
            Some((code, text)) => with_ede(edns, self.request, self.edns_buffer, code, text),
            None => edns,
        };
        Some(finalize(message, edns))
    }

    pub(super) fn block<T>(
        &mut self,
        log: &QueryLog,
        with: BlockResponse,
        rule: RuleMatch<'_>,
        ede: Option<(u16, &str)>,
    ) -> Stage<T> {
        let (name, qtype) = (self.qname, self.qtype);
        log.rec_rule(&self.client, Action::Blocked, name, Some(qtype), rule);
        let response = block_resp(self.request, name, qtype, with, self.block_ttl);
        ControlFlow::Break(self.reply(response, ede))
    }

    pub(super) fn refuse<T>(&mut self, log: &QueryLog, rule: &str, why: &str) -> Stage<T> {
        let (name, qtype) = (self.qname, Some(self.qtype));
        log.rec_rule(&self.client, Action::Refused, name, qtype, rule);
        let response = error_resp(self.request, ResponseCode::Refused);
        ControlFlow::Break(self.reply(response, Some((ede_code::PROHIBITED, why))))
    }

    pub(super) fn enforce(
        &mut self,
        log: &QueryLog,
        explained: FilterExplanation<'_>,
    ) -> Stage<Option<Rewrite>> {
        let matched = explained.matched.as_deref();
        let rule = RuleMatch::filter(explained.stage, matched, explained.source);
        match explained.verdict {
            FilterVerdict::Allow => ControlFlow::Continue(None),
            FilterVerdict::Block(with) => self.block(log, with, rule, Some(BLOCKED)),
            FilterVerdict::Drop => {
                let (name, qtype) = (self.qname, Some(self.qtype));
                log.rec_rule(&self.client, Action::Blocked, name, qtype, rule);
                ControlFlow::Break(None)
            }
            FilterVerdict::Rewrite(target) => {
                ControlFlow::Continue(Some(Rewrite::new(target, rule)))
            }
        }
    }
}

pub(super) struct Rewrite {
    pub(super) target: RewriteTarget,
    pub(super) rule: String,
    pub(super) list: String,
}

impl Rewrite {
    pub(super) fn new<'a>(target: RewriteTarget, rule: impl Into<RuleMatch<'a>>) -> Self {
        let RuleMatch { rule, list } = rule.into();
        Rewrite {
            target,
            rule: rule.into(),
            list: list.into(),
        }
    }
}
