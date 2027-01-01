use std::borrow::Cow;
use std::ops::ControlFlow;
use std::sync::atomic::Ordering;

use onetdns_core::{BlockResponse, FilterVerdict, MatchStage, RewriteTarget};
use onetdns_filter::NameKey;
use onetdns_proto::{Message, Name, RData, Record, RecordType, ResponseCode};
use onetdns_resolver::answer::{error_resp, policy_negative_resp};

use crate::edns::for_resolver;
use crate::observe::RuleMatch;
use crate::response::records_resp;
use crate::scope::{QueryScope, Rewrite, Stage};
use crate::{Cx, NativeServer};

impl NativeServer {
    pub(super) async fn rewrite<T>(
        &self,
        cx: &Cx<'_, '_>,
        scope: &mut QueryScope<'_, '_>,
        rewrite: Rewrite,
    ) -> Stage<T> {
        let Rewrite { target, rule, list } = &rewrite;
        let response = self.rewrite_resp(cx, scope, target).await?;
        scope.count();
        let question = (scope.qname, scope.qtype);
        cx.log.rewrite(
            &scope.client,
            question,
            target,
            &response,
            RuleMatch { rule, list },
        );
        ControlFlow::Break(scope.reply(response, None))
    }

    /// A loop ends in SERVFAIL once the chain is longer than any answer may hold.
    async fn rewrite_resp(
        &self,
        cx: &Cx<'_, '_>,
        scope: &QueryScope<'_, '_>,
        target: &RewriteTarget,
    ) -> Stage<Message> {
        let (request, qtype) = (scope.request, scope.qtype);
        let ttl = self.local_ttl.load(Ordering::Acquire);
        let mut answers = Vec::new();
        let mut name = scope.qname.clone();
        let mut target = Cow::Borrowed(target);
        let mut key = NameKey::default();
        for _ in 0..=onetdns_proto::alias::MAX_ALIASES {
            match &*target {
                RewriteTarget::Records(rdatas) => {
                    answers.extend(
                        rdatas
                            .iter()
                            .filter(|rd| qtype == RecordType::ANY || rd.record_type() == qtype)
                            .map(|rd| Record::new(name.clone(), ttl, rd.clone())),
                    );
                    return ControlFlow::Continue(records_resp(request, answers));
                }
                RewriteTarget::Cname(alias) => {
                    let Some(next) = alias.for_query(&name) else {
                        let refused = error_resp(request, ResponseCode::YXDomain);
                        return ControlFlow::Continue(refused);
                    };
                    answers.push(Record::new(name, ttl, RData::Cname(next.clone())));
                    if qtype == RecordType::CNAME {
                        return ControlFlow::Continue(records_resp(request, answers));
                    }
                    name = next;
                }
            }
            let local = scope.client.verdict_with_rule(&name, qtype, &mut key);
            let denial = match (local.stage, local.verdict) {
                (
                    MatchStage::Rewrite | MatchStage::ClientRuleRewrite,
                    FilterVerdict::Rewrite(next),
                ) => {
                    target = Cow::Owned(next);
                    continue;
                }
                (MatchStage::Rewrite, FilterVerdict::Block(BlockResponse::NoData)) => {
                    ResponseCode::NoError
                }
                (MatchStage::Rewrite, FilterVerdict::Block(BlockResponse::NxDomain)) => {
                    ResponseCode::NXDomain
                }
                _ => return self.resolve_alias(cx, scope, name, answers).await,
            };
            let mut response = policy_negative_resp(request, &name, denial, ttl);
            response.answers = answers;
            return ControlFlow::Continue(response);
        }
        ControlFlow::Continue(error_resp(request, ResponseCode::ServFail))
    }

    /// RFC 6604: a denial of the last name stands.
    async fn resolve_alias(
        &self,
        cx: &Cx<'_, '_>,
        scope: &QueryScope<'_, '_>,
        end: Name,
        mut answers: Vec<Record>,
    ) -> Stage<Message> {
        let request = scope.request;
        let failed = || ControlFlow::Continue(error_resp(request, ResponseCode::ServFail));
        let sub = for_resolver(request, &end);
        let resolved = scope.chain.resolve(&cx.resolving(), &sub).await;
        let resolved = scope.unless_full(resolved)?;
        let Some(ans) = resolved.into_response() else {
            return failed();
        };
        let rcode = ans.header.rcode;
        if rcode != ResponseCode::NoError.0 && rcode != ResponseCode::NXDomain.0
            || onetdns_proto::alias::chain_end(&sub, &ans.answers).is_none()
        {
            return failed();
        }
        let answered = onetdns_proto::alias::answers_question(&sub, &ans.answers);
        answers.extend(ans.answers);
        let mut response = records_resp(request, answers);
        response.header.rcode = rcode;
        if !answered {
            response.authorities = ans.authorities;
        }
        ControlFlow::Continue(response)
    }
}
