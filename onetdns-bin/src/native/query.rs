use std::borrow::Cow;
use std::net::IpAddr;
use std::ops::ControlFlow;
use std::sync::atomic::Ordering;
use std::time::SystemTime;

use onetdns_control::{Action, Rcode};
use onetdns_core::mac::MacText;
use onetdns_core::{
    AclDecision, ClientId, ClientInfo, FilterExplanation, FilterVerdict, MatchStage, RateDecision,
    RateLimiter, RewriteTarget, Transport,
};
use onetdns_filter::{FilterClient, NameKey};
use onetdns_proto::{
    DnsClass, Edns, Message, Name as ApName, RData as ApRData, Record as ApRecord,
    RecordType as ApRt, ResponseCode,
};
use onetdns_runtime::{RequestCtx, Transport as RtTransport};

use crate::native::observe::{note_dropped, note_rejection};
use crate::native::response::{
    answer_ips, base_response, block_rcode, block_resp, dns64_negative_ttl, ede_text,
    edns_error_resp, error_resp, finalize, finalize_answer, has_alias_answer, has_negative_soa,
    is_delegation_referral, normalize_recursive_response, policy_negative_resp, rdata_in_nets,
    rdata_ip, records_resp, share_aaaa_ttl, strip_private_records, synthesize_dns64, with_ede,
    CloakedBlock,
};
use crate::native::{
    aside, failure_diagnosis, normalized_text_name, policy_transport, Cx, EdnsBuffer,
    InflightGuard, NativeFeatures, NativeServer, ResolveFailure, ResolveOutcome,
    MAX_LARGE_QUERY_BYTES, OPT_COOKIE, OPT_NSID,
};
use crate::resolver::chain::Chain;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayAdmission {
    Allow,
    Deny,
    Drop,
    Throttle,
}

impl NativeServer {
    fn view_local_answer(
        &self,
        client: &ClientInfo,
        qname: &ApName,
        qtype: ApRt,
    ) -> Option<Vec<ApRecord>> {
        if !matches!(qtype, ApRt::A | ApRt::AAAA) {
            return None;
        }
        let views = self.views.load_present()?;
        let mut key = [0u8; 255];
        let key = qname.canonical_key_into(&mut key)?;
        let rdata = if qtype == ApRt::A {
            ApRData::A(views.a(key, client)?)
        } else {
            ApRData::Aaaa(views.aaaa(key, client)?)
        };
        let ttl = self.local_ttl.load(Ordering::Acquire);
        Some(vec![ApRecord::new(qname.clone(), ttl, rdata)])
    }

    fn handle_chaos(
        &self,
        request: &Message,
        qname: &ApName,
        f: &NativeFeatures,
    ) -> Option<(Message, Action)> {
        let name = qname.to_ascii_lower();
        let (hidden, txt): (bool, &[u8]) = match name.as_str() {
            "id.server" | "hostname.bind" => (f.hide_identity, &f.server_identity),
            "version.server" | "version.bind" => (f.hide_version, &f.server_version),
            _ => return None,
        };
        if hidden {
            return Some((error_resp(request, ResponseCode::Refused), Action::Refused));
        }
        let mut m = base_response(request);
        m.header.authoritative = true;
        m.answers.push(ApRecord {
            name: qname.clone(),
            rtype: ApRt::TXT,
            class: DnsClass(3),
            ttl: 0,
            rdata: ApRData::Txt(vec![txt.to_vec()]),
        });
        Some((m, Action::Resolved))
    }

    /// A dual-stack socket sees IPv4 clients as mapped IPv6, which IPv4 rules do not match.
    pub(crate) fn identify<'a>(
        &self,
        ctx: &RequestCtx<'a>,
        query: Option<&Message>,
    ) -> ClientInfo<'a> {
        let source_ip = ctx.src.ip().to_canonical();
        ClientInfo {
            source_ip,
            client_id: ctx.auth_identity.map(ClientId::from).or_else(|| {
                self.mac_cache
                    .lookup(source_ip, query.and_then(relayed_mac))
            }),
            transport: ctx.transport.into(),
            authenticated: ctx.auth_identity.is_some(),
        }
    }

    /// Before reading anything: one FORMERR or TLS alert would reveal a server.
    pub fn drops_source(&self, source: IpAddr) -> bool {
        let source = source.to_canonical();
        match self.acl.drops(source) {
            Some(reason) => {
                note_dropped(source, reason);
                true
            }
            None => false,
        }
    }

    /// With ID rules the ID decides, which the address check could not know.
    pub(crate) fn access<'a>(
        &self,
        ctx: &RequestCtx<'a>,
        request: &Message,
    ) -> Option<(ClientInfo<'a>, AclDecision)> {
        let client = self.identify(ctx, Some(request));
        match self.acl.check(&client) {
            AclDecision::Drop(reason) => {
                note_dropped(client.source_ip, reason);
                None
            }
            decision => Some((client, decision)),
        }
    }

    /// The query inside is sealed, so nothing else applies.
    pub(crate) fn admit_relay(&self, ctx: &RequestCtx) -> RelayAdmission {
        let client = self.identify(ctx, None);
        match self.acl.check(&client) {
            AclDecision::Drop(reason) => {
                note_dropped(client.source_ip, reason);
                return RelayAdmission::Drop;
            }
            AclDecision::Deny => {
                note_rejection(Action::Denied, &client);
                return RelayAdmission::Deny;
            }
            AclDecision::Allow => {}
        }
        if self.rate_limiters.check(&client) == RateDecision::Throttle {
            note_rejection(Action::Throttled, &client);
            return RelayAdmission::Throttle;
        }
        RelayAdmission::Allow
    }

    pub(super) async fn handle_inner(
        &self,
        cx: &Cx<'_, '_>,
        scope: &mut QueryScope<'_>,
        ctx: &RequestCtx<'_>,
        f: &NativeFeatures,
    ) -> Stage<Option<Message>> {
        let policy = self.policy.load_present();
        let policy = policy.as_deref();
        if let Some(rewrite) = self.apply_request_policy(cx, scope, ctx, f, policy)? {
            return aside(|| self.rewrite(cx, scope, rewrite)).await;
        }
        let _permit = self.acquire_inflight(cx, scope, f)?;
        let asked = self.request_to_resolve(scope);
        let outcome = if f.minimal_any(scope.request) {
            ResolveOutcome::Response(self.minimal_any_answer(&asked))
        } else {
            self.unless_full(scope, scope.chain.resolve(cx, &asked).await)?
        };
        let resolved = self.take_answer(cx, scope, asked, outcome)?;
        let resolved = match &f.dns64_prefix {
            Some(prefix) if scope.qtype == ApRt::AAAA => {
                aside(|| self.add_dns64(cx, scope, f, prefix, resolved)).await?
            }
            _ => resolved,
        };
        let resolved = self.pass_errors_on(cx, scope, resolved)?;
        let rewrite = match self.apply_response_policy(cx, scope, f, policy, resolved)? {
            Ok(response) => {
                cx.log.final_answer(&scope.client, scope.request, &response);
                let edns = scope.resp_edns.take();
                return ControlFlow::Continue(Some(finalize_answer(response, edns)));
            }
            Err(rewrite) => rewrite,
        };
        aside(|| self.rewrite(cx, scope, rewrite)).await
    }

    async fn rewrite(
        &self,
        cx: &Cx<'_, '_>,
        scope: &mut QueryScope<'_>,
        rewrite: Rewrite,
    ) -> Stage<Option<Message>> {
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

    /// Breaks without a response when the lane is full: the query then comes again.
    pub(super) fn unless_full(
        &self,
        scope: &QueryScope<'_>,
        outcome: ResolveOutcome,
    ) -> Stage<ResolveOutcome> {
        if let ResolveOutcome::Failure(ResolveFailure::Full) = outcome {
            self.rate_limiters.refund(&scope.client);
            return ControlFlow::Break(None);
        }
        ControlFlow::Continue(outcome)
    }

    fn fail(
        &self,
        cx: &Cx<'_, '_>,
        scope: &mut QueryScope<'_>,
        failure: &ResolveFailure,
    ) -> Option<Message> {
        let (reason, class, ede) = failure_diagnosis(failure);
        let question = Some((scope.qname, scope.qtype));
        cx.log.failure(&scope.client, question, reason, "resolver", || {
            let mode = self.resolver_mode(&scope.client);
            format!("The DNS query was handled but no response was produced. backend={mode}, query class={class}")
        });
        scope.reply(
            error_resp(scope.request, ResponseCode::ServFail),
            ede.map(|code| (code, ede_text(code))),
        )
    }

    /// A query that passes has exactly one question.
    #[expect(clippy::too_many_lines)]
    pub(super) fn admit<'r>(
        &'r self,
        cx: &Cx<'_, '_>,
        request: &'r Message,
        ctx: &RequestCtx,
        f: &'r NativeFeatures,
        client: FilterClient<'r, 'r>,
        acl: AclDecision,
    ) -> Stage<QueryScope<'r>> {
        if request.header.response {
            return ControlFlow::Break(None);
        }

        if request.header.opcode == 4 || request.header.opcode == 5 {
            // A wrong ZCLASS on UPDATE is NOTAUTH, not a format error (RFC 2136).
            let valid_zone_question = request.questions.len() == 1
                && request.questions[0].qtype == ApRt::SOA
                && (request.header.opcode == 5 || request.questions[0].qclass == DnsClass::IN);
            if !valid_zone_question {
                return ControlFlow::Break(Some(edns_error_resp(
                    request,
                    ResponseCode::FormErr,
                    f.edns_buffer,
                )));
            }
        }

        if request.header.opcode == 4 || request.header.opcode == 5 {
            if acl == AclDecision::Deny {
                let zone = &request.questions[0];
                cx.log
                    .rec(&client, Action::Denied, Some(&zone.name), Some(zone.qtype));
                let edns = with_ede(
                    None,
                    request,
                    f.edns_buffer,
                    onetdns_proto::ede_code::PROHIBITED,
                    "access denied by ACL",
                );
                return ControlFlow::Break(Some(finalize(
                    error_resp(request, ResponseCode::Refused),
                    edns,
                )));
            }
            if self.rate_limiters.check(&client) == RateDecision::Throttle {
                cx.log.rec_rc(
                    &client,
                    Action::Throttled,
                    request.questions.first().map(|question| &question.name),
                    request.questions.first().map(|question| question.qtype),
                    ResponseCode::ServFail,
                );
                let edns = with_ede(
                    None,
                    request,
                    f.edns_buffer,
                    onetdns_proto::ede_code::PROHIBITED,
                    "query rate limit exceeded",
                );
                return ControlFlow::Break(Some(finalize(
                    error_resp(request, ResponseCode::ServFail),
                    edns,
                )));
            }
        }

        if request.header.opcode == 5 {
            return ControlFlow::Break(self.handle_update(cx.log, request, ctx, &client));
        }

        if request.header.opcode == 4 {
            return ControlFlow::Break(self.handle_notify(request, ctx));
        }
        if request.header.opcode != 0 {
            return ControlFlow::Break(Some(edns_error_resp(
                request,
                ResponseCode::NotImp,
                f.edns_buffer,
            )));
        }
        if request.questions.len() != 1 {
            // RFC 9619 forbids QDCOUNT above 1, in this response too.
            let mut response = edns_error_resp(request, ResponseCode::FormErr, f.edns_buffer);
            response.questions.clear();
            return ControlFlow::Break(Some(response));
        }

        let question = &request.questions[0];
        let route = self.client_upstreams.find(&client);
        let mut scope = QueryScope {
            request,
            edns_buffer: f.edns_buffer,
            block_ttl: self.block_ttl.load(Ordering::Acquire),
            client,
            chain: route.unwrap_or(&f.chain),
            resp_edns: None,
            qname: &question.name,
            qtype: question.qtype,
            uncounted: false,
        };
        if acl == AclDecision::Deny {
            cx.log.rec(
                &scope.client,
                Action::Denied,
                Some(scope.qname),
                Some(scope.qtype),
            );
            return ControlFlow::Break(scope.reply(
                error_resp(request, ResponseCode::Refused),
                Some((onetdns_proto::ede_code::PROHIBITED, "access denied by ACL")),
            ));
        }

        match answer_edns(f, request, &scope.client) {
            Ok(edns) => scope.resp_edns = edns,
            Err(refusal) => return ControlFlow::Break(Some(refusal)),
        }

        if self.rate_limiters.check(&scope.client) == RateDecision::Throttle {
            cx.log.rec_rc(
                &scope.client,
                Action::Throttled,
                Some(scope.qname),
                Some(scope.qtype),
                ResponseCode::ServFail,
            );
            return ControlFlow::Break(scope.reply(
                error_resp(request, ResponseCode::ServFail),
                Some((
                    onetdns_proto::ede_code::PROHIBITED,
                    "query rate limit exceeded",
                )),
            ));
        }

        ControlFlow::Continue(scope)
    }

    #[expect(clippy::too_many_lines)]
    fn apply_request_policy(
        &self,
        cx: &Cx<'_, '_>,
        scope: &mut QueryScope<'_>,
        ctx: &RequestCtx<'_>,
        f: &NativeFeatures,
        policy: Option<&onetdns_policy::PolicyEngine>,
    ) -> Stage<Option<Rewrite>> {
        let request = scope.request;
        let qname = scope.qname;
        let qtype = scope.qtype;

        if f.harden_large_queries && ctx.raw.is_some_and(|raw| raw.len() > MAX_LARGE_QUERY_BYTES) {
            cx.log
                .rec(&scope.client, Action::Denied, Some(qname), Some(qtype));
            return ControlFlow::Break(None);
        }

        if qtype == ApRt(252) || qtype == ApRt(251) {
            let mut first = None;
            let _ = self.handle_axfr(
                cx.log,
                request,
                ctx,
                &scope.client,
                scope.resp_edns.take(),
                &mut |message| {
                    first = Some(message);
                    false
                },
            );
            return ControlFlow::Break(first);
        }

        let qclass = request.questions[0].qclass;
        if qclass.0 == 3 && qtype == ApRt::TXT {
            if let Some((resp, action)) = self.handle_chaos(request, qname, f) {
                cx.log.rec(&scope.client, action, Some(qname), Some(qtype));
                return ControlFlow::Break(scope.reply(resp, None));
            }
        }

        if qclass != DnsClass::IN {
            cx.log
                .rec(&scope.client, Action::Refused, Some(qname), Some(qtype));
            return ControlFlow::Break(
                scope.reply(error_resp(request, ResponseCode::Refused), None),
            );
        }

        // Inside the zones, NOERROR would claim that a nonexistent name exists.
        if f.minimal_any(request) && !self.serves_zone_for(qname) {
            cx.log
                .rec(&scope.client, Action::Resolved, Some(qname), Some(qtype));
            return ControlFlow::Break(scope.reply(
                records_resp(request, vec![ApRecord::rfc8482_hinfo(qname.clone())]),
                None,
            ));
        }

        if let Some(recs) = self.view_local_answer(&scope.client, qname, qtype) {
            cx.log
                .rec(&scope.client, Action::Resolved, Some(qname), Some(qtype));
            return ControlFlow::Break(scope.reply(records_resp(request, recs), None));
        }

        if f.block_aaaa && qtype == ApRt::AAAA {
            cx.log.rec_rc(
                &scope.client,
                Action::Blocked,
                Some(qname),
                Some(qtype),
                ResponseCode::NoError,
            );
            return ControlFlow::Break(scope.reply(
                policy_negative_resp(request, qname, ResponseCode::NoError, scope.block_ttl),
                Some((onetdns_proto::ede_code::FILTERED, "IPv6 disabled")),
            ));
        }

        let mut policy_allow = false;
        if let Some(policy) = policy.filter(|policy| !policy.is_empty()) {
            let now = SystemTime::now();
            let pin = onetdns_policy::PolicyInput {
                client: scope.client.source_ip,
                qname,
                qtype: qtype.0,
                unix_time: crate::os::localtime::unix_seconds(now),
                local_minute_of_week: crate::os::localtime::local_minute_of_week(now),
                transport: policy_transport(scope.client.transport),
                client_id: scope.client.client_id.as_deref(),
                authenticated: scope.client.authenticated,
            };
            match policy.evaluate(&pin) {
                onetdns_policy::Action::Continue => {}
                onetdns_policy::Action::Allow => policy_allow = true,
                onetdns_policy::Action::Block => {
                    let br = scope.client.engine().default_block();
                    cx.log.rec_rc(
                        &scope.client,
                        Action::Blocked,
                        Some(qname),
                        Some(qtype),
                        block_rcode(&br, qtype),
                    );
                    return ControlFlow::Break(scope.reply(
                        block_resp(request, qname, qtype, br, scope.block_ttl),
                        Some((onetdns_proto::ede_code::BLOCKED, "blocked by policy")),
                    ));
                }
                onetdns_policy::Action::Refuse => {
                    cx.log
                        .rec(&scope.client, Action::Refused, Some(qname), Some(qtype));
                    return ControlFlow::Break(scope.reply(
                        error_resp(request, ResponseCode::Refused),
                        Some((onetdns_proto::ede_code::PROHIBITED, "refused by policy")),
                    ));
                }
                onetdns_policy::Action::Rewrite(ip) => {
                    let target = RewriteTarget::ip(ip.into());
                    return ControlFlow::Continue(Some(Rewrite::new(target, "policy")));
                }
            }
        }

        if !policy_allow {
            let mut key = NameKey::default();
            let FilterExplanation {
                verdict,
                stage,
                matched,
                source,
            } = scope
                .client
                .verdict_with_rule_uncounted(qname, qtype, &mut key);
            let rule = RuleMatch::filter(stage, matched.as_deref(), source);
            match verdict {
                FilterVerdict::Allow => scope.uncounted = true,
                FilterVerdict::Block(br) => {
                    Self::count_fast_answer(&scope.client, qname, qtype);
                    cx.log.rec_rule(
                        &scope.client,
                        Action::Blocked,
                        qname,
                        Some(qtype),
                        Rcode::Code(block_rcode(&br, qtype).0),
                        rule,
                    );
                    return ControlFlow::Break(scope.reply(
                        block_resp(request, qname, qtype, br, scope.block_ttl),
                        Some((onetdns_proto::ede_code::BLOCKED, "blocked by filter")),
                    ));
                }
                FilterVerdict::Drop => {
                    Self::count_fast_answer(&scope.client, qname, qtype);
                    cx.log.dropped(&scope.client, qname, qtype, rule);
                    return ControlFlow::Break(None);
                }
                FilterVerdict::Rewrite(target) => {
                    scope.uncounted = true;
                    return ControlFlow::Continue(Some(Rewrite::new(target, rule)));
                }
            }
        }

        ControlFlow::Continue(None)
    }

    fn acquire_inflight(
        &self,
        cx: &Cx<'_, '_>,
        scope: &mut QueryScope<'_>,
        f: &NativeFeatures,
    ) -> Stage<InflightGuard<'_>> {
        if let Some(guard) = InflightGuard::take(&self.inflight, f.inflight_max) {
            return ControlFlow::Continue(guard);
        }
        cx.log.overloaded(&scope.client, scope.qname, scope.qtype);
        ControlFlow::Break(scope.reply(error_resp(scope.request, ResponseCode::ServFail), None))
    }

    fn request_to_resolve<'r>(&self, scope: &QueryScope<'r>) -> Cow<'r, Message> {
        let ss = scope
            .client
            .safe_search()
            .unwrap_or_else(|| self.safe_search.load(Ordering::Relaxed));
        match ss.then(|| safe_name(scope.qname)).flatten() {
            Some(safe) => for_resolver(scope.request, &safe),
            None => for_resolver(scope.request, scope.qname),
        }
    }

    fn take_answer<'r>(
        &self,
        cx: &Cx<'_, '_>,
        scope: &mut QueryScope<'_>,
        request: Cow<'r, Message>,
        outcome: ResolveOutcome,
    ) -> Stage<Resolved<'r>> {
        scope.count();
        let (mut response, nameserver) = match outcome.into_answer() {
            Ok(answer) => answer,
            Err(failure) => return ControlFlow::Break(self.fail(cx, scope, &failure)),
        };
        normalize_recursive_response(&mut response, scope.request);
        ControlFlow::Continue(Resolved {
            response,
            request,
            nameserver,
        })
    }

    fn pass_errors_on<'r>(
        &self,
        cx: &Cx<'_, '_>,
        scope: &mut QueryScope<'_>,
        resolved: Resolved<'r>,
    ) -> Stage<Resolved<'r>> {
        let qname = scope.qname;
        let qtype = scope.qtype;
        let resp = &resolved.response;

        // RFC 2308 counts this as NODATA, and RFC 4074 warns that SERVFAIL stops IPv4 too.
        if resp.header.rcode == ResponseCode::NoError.0
            && !onetdns_proto::alias::answers_question(&resolved.request, &resp.answers)
            && !has_negative_soa(resp)
            && !is_delegation_referral(resp)
            && !has_alias_answer(resp)
        {
            onetdns_core::debug!(
                event = "dns.unproven_nodata",
                qname = %qname.to_ascii_lower(),
                qtype = qtype.0,
                "Passing through an empty NOERROR without a negative SOA; not caching it"
            );
        }

        if resp.header.rcode == ResponseCode::ServFail.0 {
            let question = Some((qname, qtype));
            cx.log.failure(
                &scope.client,
                question,
                "UPSTREAM_SERVFAIL",
                "upstream",
                || {
                    let mode = self.resolver_mode(&scope.client);
                    format!(
                        "The DNS handling path returned a server error response. backend={mode}"
                    )
                },
            );
            let edns = scope.resp_edns.take();
            return ControlFlow::Break(Some(finalize_answer(resolved.response, edns)));
        }
        if resp.header.rcode == ResponseCode::Refused.0 {
            cx.log
                .rec(&scope.client, Action::Refused, Some(qname), Some(qtype));
            let edns = scope.resp_edns.take();
            return ControlFlow::Break(Some(finalize_answer(resolved.response, edns)));
        }

        ControlFlow::Continue(resolved)
    }

    async fn add_dns64<'r>(
        &self,
        cx: &Cx<'_, '_>,
        scope: &QueryScope<'_>,
        f: &NativeFeatures,
        prefix: &[u8; 16],
        mut resolved: Resolved<'r>,
    ) -> Stage<Resolved<'r>> {
        let resp = &mut resolved.response;
        let is_aaaa = |record: &&ApRecord| matches!(record.rdata, ApRData::Aaaa(_));
        // NOERROR only, or an upstream failure would turn into an answer.
        if resp.header.rcode != ResponseCode::NoError.0
            || (!f.dns64_synthall && resp.answers.iter().any(|record| is_aaaa(&record)))
        {
            return ControlFlow::Continue(resolved);
        }
        let mut a_request = Message::clone(&resolved.request);
        if let Some(question) = a_request.questions.first_mut() {
            question.qtype = ApRt::A;
        }
        let outcome = scope.chain.resolve(cx, &a_request).await;
        let outcome = self.unless_full(scope, outcome)?;
        let Ok((mut a_response, rule)) = outcome.into_answer() else {
            return ControlFlow::Continue(resolved);
        };
        normalize_recursive_response(&mut a_response, &a_request);
        if a_response.header.rcode != ResponseCode::NoError.0 {
            return ControlFlow::Continue(resolved);
        }
        let synthesized = synthesize_dns64(&a_response.answers, prefix, dns64_negative_ttl(resp));
        if synthesized.is_empty() {
            return ControlFlow::Continue(resolved);
        }

        let mut merged: Vec<ApRecord> = Vec::new();
        for record in resp.answers.iter().chain(&a_response.answers) {
            let alias = matches!(record.rdata, ApRData::Cname(_) | ApRData::Dname(_));
            let known = |other: &ApRecord| {
                other.name.eq_ignore_case(&record.name)
                    && other.rtype == record.rtype
                    && other.rdata == record.rdata
            };
            if alias && !merged.iter().any(known) {
                merged.push(record.clone());
            }
        }
        merged.extend(resp.answers.iter().filter(is_aaaa).cloned());
        merged.extend(synthesized);
        share_aaaa_ttl(&mut merged);
        resp.answers = merged;
        resp.authorities.clear();
        clear_dnssec_assertion(resp);
        if let Some(rule) = rule {
            resolved.nameserver.get_or_insert(rule);
        }
        ControlFlow::Continue(resolved)
    }

    #[expect(clippy::too_many_lines)]
    fn apply_response_policy(
        &self,
        cx: &Cx<'_, '_>,
        scope: &mut QueryScope<'_>,
        f: &NativeFeatures,
        policy: Option<&onetdns_policy::PolicyEngine>,
        resolved: Resolved<'_>,
    ) -> Stage<Result<Message, Rewrite>> {
        let request = scope.request;
        let qname = scope.qname;
        let qtype = scope.qtype;
        let Resolved {
            response: mut resp,
            request: resolve_req,
            nameserver,
        } = resolved;

        if f.rebind_protection {
            let exempt = f
                .rebind_allow
                .iter()
                .any(|suffix| qname.ends_with_ignore_case(suffix));
            if !exempt {
                let before = resp.answers.len();
                let removed = strip_private_records(&mut resp);
                if removed {
                    clear_dnssec_assertion(&mut resp);
                }
                if resp.answers.len() != before
                    && !onetdns_proto::alias::answers_question(&resolve_req, &resp.answers)
                {
                    cx.log
                        .rec(&scope.client, Action::Blocked, Some(qname), Some(qtype));
                    return ControlFlow::Break(scope.reply(
                        policy_negative_resp(
                            request,
                            qname,
                            ResponseCode::NXDomain,
                            scope.block_ttl,
                        ),
                        Some((
                            onetdns_proto::ede_code::FILTERED,
                            "private answer blocked by rebind protection",
                        )),
                    ));
                }
            }
        }

        if !f.bogus_nxdomain.is_empty()
            && resp
                .answers
                .iter()
                .any(|r| rdata_in_nets(&r.rdata, &f.bogus_nxdomain))
        {
            cx.log
                .rec(&scope.client, Action::Blocked, Some(qname), Some(qtype));
            return ControlFlow::Break(scope.reply(
                policy_negative_resp(request, qname, ResponseCode::NXDomain, scope.block_ttl),
                None,
            ));
        }

        let denied_answer = resp.answers.iter().any(|record| {
            rdata_ip(&record.rdata).is_some_and(|ip| {
                f.recurse_deny_answers.iter().any(|net| net.contains(&ip))
                    && !f.recurse_allow_answers.iter().any(|net| net.contains(&ip))
            })
        });
        if denied_answer {
            cx.log
                .rec(&scope.client, Action::Blocked, Some(qname), Some(qtype));
            return ControlFlow::Break(scope.reply(
                policy_negative_resp(request, qname, ResponseCode::NXDomain, scope.block_ttl),
                Some((onetdns_proto::ede_code::FILTERED, "answer address denied")),
            ));
        }

        if f.rrset_roundrobin && resp.answers.len() > 1 {
            let n = self.rotor.fetch_add(1, Ordering::Relaxed) % resp.answers.len();
            resp.answers.rotate_left(n);
        }

        let asked = &resolve_req.questions[0].name;
        if !asked.eq_ignore_case(qname) {
            let ttl = self.local_ttl.load(Ordering::Acquire);
            let alias = ApRecord::new(qname.clone(), ttl, ApRData::Cname(asked.clone()));
            resp.answers.insert(0, alias);
            clear_dnssec_assertion(&mut resp);
        }

        match Self::cname_uncloak(&scope.client, &resp.answers) {
            Some(CloakedBlock::Respond(br)) => {
                cx.log.rec_rc(
                    &scope.client,
                    Action::Blocked,
                    Some(qname),
                    Some(qtype),
                    block_rcode(&br, qtype),
                );
                return ControlFlow::Break(
                    scope.reply(block_resp(request, qname, qtype, br, scope.block_ttl), None),
                );
            }
            Some(CloakedBlock::Drop) => {
                cx.log.dropped(&scope.client, qname, qtype, "");
                return ControlFlow::Break(None);
            }
            None => {}
        }

        // RPZ ranks rules on the answer's addresses above those on its name servers.
        let answer_rule = Self::rpz_ip_check(&scope.client, qname, &resp.answers)
            .map(|rule| (rule, "rpz-ip"))
            .or_else(|| {
                let rule = scope
                    .client
                    .rpz_nameserver_verdict(qname, nameserver.as_ref()?)?;
                Some((rule.clone(), "rpz-ns"))
            });
        if let Some((v, trigger)) = answer_rule {
            match v {
                FilterVerdict::Allow => {}
                FilterVerdict::Block(br) => {
                    cx.log.rec_rc(
                        &scope.client,
                        Action::Blocked,
                        Some(qname),
                        Some(qtype),
                        block_rcode(&br, qtype),
                    );
                    return ControlFlow::Break(scope.reply(
                        block_resp(request, qname, qtype, br, scope.block_ttl),
                        Some((onetdns_proto::ede_code::BLOCKED, "blocked by filter")),
                    ));
                }
                FilterVerdict::Drop => {
                    cx.log.dropped(&scope.client, qname, qtype, trigger);
                    return ControlFlow::Break(None);
                }
                FilterVerdict::Rewrite(target) => {
                    return ControlFlow::Continue(Err(Rewrite::new(target, trigger)));
                }
            }
        }

        if resp.header.rcode == ResponseCode::NoError.0
            && !onetdns_proto::alias::answers_question(request, &resp.answers)
            && !has_negative_soa(&resp)
            && !is_delegation_referral(&resp)
            && !has_alias_answer(&resp)
        {
            onetdns_core::debug!(
                event = "dns.unproven_nodata_after_postprocess",
                qname = %qname.to_ascii_lower(),
                qtype = qtype.0,
                "Answer is still empty without proof after post-processing; passing it through"
            );
        }

        if let Some(policy) = policy.filter(|policy| policy.has_response_hook()) {
            let rin = onetdns_policy::ResponseInput {
                qname,
                qtype: qtype.0,
                rcode: resp.header.rcode,
                addrs: answer_ips(&resp.answers),
            };
            match policy.evaluate_response(&rin) {
                onetdns_policy::ResponseVerdict::Pass => {}
                onetdns_policy::ResponseVerdict::Block => {
                    let br = scope.client.engine().default_block();
                    cx.log.rec_rc(
                        &scope.client,
                        Action::Blocked,
                        Some(qname),
                        Some(qtype),
                        block_rcode(&br, qtype),
                    );
                    return ControlFlow::Break(scope.reply(
                        block_resp(request, qname, qtype, br, scope.block_ttl),
                        Some((
                            onetdns_proto::ede_code::FILTERED,
                            "blocked by response policy",
                        )),
                    ));
                }
                onetdns_policy::ResponseVerdict::Refuse => {
                    cx.log
                        .rec(&scope.client, Action::Refused, Some(qname), Some(qtype));
                    return ControlFlow::Break(scope.reply(
                        error_resp(request, ResponseCode::Refused),
                        Some((
                            onetdns_proto::ede_code::PROHIBITED,
                            "refused by response policy",
                        )),
                    ));
                }
            }
        }

        ControlFlow::Continue(Ok(resp))
    }
}

pub(super) type Stage<T> = ControlFlow<Option<Message>, T>;

pub(super) struct QueryScope<'r> {
    pub(super) request: &'r Message,
    edns_buffer: EdnsBuffer,
    block_ttl: u32,
    pub(super) client: FilterClient<'r, 'r>,
    pub(super) chain: &'r Chain,
    resp_edns: Option<Edns>,
    pub(super) qname: &'r ApName,
    pub(super) qtype: ApRt,
    /// The filter let it pass, and the rule that did counts once an answer is sure.
    uncounted: bool,
}

impl QueryScope<'_> {
    fn count(&mut self) {
        if std::mem::take(&mut self.uncounted) {
            NativeServer::count_fast_answer(&self.client, self.qname, self.qtype);
        }
    }

    /// Takes the response OPT, so call it once per query.
    fn reply(&mut self, message: Message, ede: Option<(u16, &str)>) -> Option<Message> {
        let edns = self.resp_edns.take();
        let edns = match ede {
            Some((code, text)) => with_ede(edns, self.request, self.edns_buffer, code, text),
            None => edns,
        };
        Some(finalize(message, edns))
    }
}

struct Resolved<'r> {
    response: Message,
    request: Cow<'r, Message>,
    nameserver: Option<FilterVerdict>,
}

struct Rewrite {
    target: RewriteTarget,
    rule: String,
    list: String,
}

impl Rewrite {
    fn new<'a>(target: RewriteTarget, rule: impl Into<RuleMatch<'a>>) -> Self {
        let RuleMatch { rule, list } = rule.into();
        Rewrite {
            target,
            rule: rule.into(),
            list: list.into(),
        }
    }
}

#[derive(Default, Clone, Copy)]
pub(crate) struct RuleMatch<'a> {
    pub(crate) rule: &'a str,
    pub(crate) list: &'a str,
}

impl<'a> RuleMatch<'a> {
    pub(crate) fn filter(stage: MatchStage, rule: Option<&'a str>, list: Option<&'a str>) -> Self {
        RuleMatch {
            rule: rule.unwrap_or(stage.as_str()),
            list: list.unwrap_or(""),
        }
    }
}

impl<'a> From<&'a str> for RuleMatch<'a> {
    fn from(rule: &'a str) -> Self {
        RuleMatch { rule, list: "" }
    }
}

pub(crate) fn dnstap_proto(t: RtTransport) -> onetdns_control::DnstapProtocol {
    match t {
        RtTransport::Do53Udp => onetdns_control::DnstapProtocol::Udp,
        RtTransport::Do53Tcp => onetdns_control::DnstapProtocol::Tcp,
        RtTransport::DoT => onetdns_control::DnstapProtocol::Dot,
        RtTransport::DoH => onetdns_control::DnstapProtocol::Doh,
        RtTransport::DoH3 => onetdns_control::DnstapProtocol::Doh3,
        RtTransport::DoQ => onetdns_control::DnstapProtocol::Doq,
        RtTransport::DnsCryptUdp => onetdns_control::DnstapProtocol::DnscryptUdp,
        RtTransport::DnsCryptTcp => onetdns_control::DnstapProtocol::DnscryptTcp,
    }
}

fn relayed_mac(query: &Message) -> Option<MacText> {
    let (_, mac) =
        Edns::options_in(query.opt()?).find(|&(code, _)| code == onetdns_proto::EDNS_CLIENT_MAC)?;
    Some(MacText::new(mac.try_into().ok()?))
}

/// Whether an option means something only between the client and this server.
pub(crate) fn is_client_hop_option(code: u16) -> bool {
    matches!(
        code,
        OPT_COOKIE
            | OPT_NSID
            | onetdns_proto::EDNS_TCP_KEEPALIVE
            | onetdns_proto::EDNS_PADDING
            | onetdns_proto::EDNS_CLIENT_MAC
    )
}

/// Upstream they would leak client information and split the cache key.
fn safe_name(qname: &ApName) -> Option<ApName> {
    let name = normalized_text_name(qname)?;
    let safe = onetdns_filter::safesearch::safe_target(&name)?;
    ApName::from_str(safe).ok()
}

/// The same question about `name`, without what only this server should read.
pub(super) fn for_resolver<'r>(request: &'r Message, name: &ApName) -> Cow<'r, Message> {
    // Meaningless in a query; left in, they would split the cache key.
    let plain_header = !request.header.recursion_available && request.header.rcode == 0;
    if plain_header
        && request.questions.iter().all(|asked| asked.name == *name)
        && !request.additionals.iter().any(ends_here)
    {
        return Cow::Borrowed(request);
    }
    let mut asked = request.clone();
    for question in &mut asked.questions {
        question.name.clone_from(name);
    }
    strip_client_hop_edns(&mut asked);
    asked.header.recursion_available = false;
    asked.header.rcode = 0;
    Cow::Owned(asked)
}

fn ends_here(record: &ApRecord) -> bool {
    record.rtype == ApRt(250)
        || Edns::options_in(record).any(|(code, _)| is_client_hop_option(code))
}

fn strip_client_hop_edns(request: &mut Message) {
    request
        .additionals
        .retain(|record| record.rtype != ApRt(250));
    for record in &mut request.additionals {
        if !Edns::options_in(record).any(|(code, _)| is_client_hop_option(code)) {
            continue;
        }
        let Some(mut edns) = Edns::from_record(record) else {
            continue;
        };
        edns.options
            .retain(|(code, _)| !is_client_hop_option(*code));
        *record = edns
            .try_to_record()
            .expect("A record with EDNS options removed cannot be larger than the original");
    }
}

/// RFC 6891. `Err` is the BADVERS response.
pub(crate) fn negotiate_edns(
    request: &Message,
    buffer: EdnsBuffer,
) -> Result<Option<Edns>, Message> {
    let Some(mut edns) = request.opt().and_then(Edns::from_record) else {
        return Ok(None);
    };
    let version = edns.version;
    edns.udp_payload = buffer.0;
    edns.extended_rcode = 0;
    edns.version = 0;
    edns.options.clear();
    if version != 0 {
        return Err(finalize(
            error_resp(request, ResponseCode::BadVers),
            Some(edns),
        ));
    }
    Ok(Some(edns))
}

pub(crate) fn base_edns(request: &Message, buffer: EdnsBuffer) -> Edns {
    let mut edns = request
        .opt()
        .and_then(Edns::from_record)
        .unwrap_or_default();
    edns.udp_payload = buffer.0;
    edns.extended_rcode = 0;
    edns.version = 0;
    edns.options.clear();
    edns
}

pub(crate) fn answer_edns(
    f: &NativeFeatures,
    request: &Message,
    client: &ClientInfo,
) -> Result<Option<Edns>, Message> {
    let mut edns = negotiate_edns(request, f.edns_buffer)?;
    let sent = |code| {
        Edns::options_in(request.opt()?)
            .find(|&(sent, _)| sent == code)
            .map(|(_, data)| data)
    };
    let kept_open = matches!(client.transport, Transport::Do53Tcp | Transport::DoT);
    if let (true, Some(edns), Some(timeout)) = (kept_open, &mut edns, f.tcp_keepalive_100ms) {
        if sent(onetdns_proto::EDNS_TCP_KEEPALIVE).is_some() {
            edns.set_tcp_keepalive(timeout);
        }
    }
    if let Some(keeper) = &f.cookies.keeper {
        let strict = f.cookies.strict && client.transport == Transport::Do53Udp;
        match sent(OPT_COOKIE) {
            Some(cookie) => {
                let Some(check) = keeper.parse_and_validate(cookie, client.source_ip) else {
                    return Err(finalize(error_resp(request, ResponseCode::FormErr), edns));
                };
                let cookie = keeper.response_cookie(&check.client, client.source_ip);
                if let Some(edns) = &mut edns {
                    edns.options.push((OPT_COOKIE, cookie));
                }
                if strict && !check.valid {
                    return Err(finalize(error_resp(request, ResponseCode::BadCookie), edns));
                }
            }
            None if strict => {
                // BADCOOKIE says nothing to a client that sent none; TC sends it to TCP.
                let mut truncated = error_resp(request, ResponseCode::NoError);
                truncated.header.truncated = true;
                return Err(finalize(truncated, edns));
            }
            None => {}
        }
    }
    if let (Some(edns), Some(nsid)) = (&mut edns, &f.nsid) {
        if sent(OPT_NSID).is_some() {
            edns.options.push((OPT_NSID, nsid.clone()));
        }
    }
    Ok(edns)
}

/// This server must not claim validation it did not do.
fn clear_dnssec_assertion(message: &mut Message) {
    message.header.authentic_data = false;
    let is_proof =
        |record: &ApRecord| matches!(record.rtype, ApRt::RRSIG | ApRt::NSEC | ApRt::NSEC3);
    message.answers.retain(|record| !is_proof(record));
    message.authorities.retain(|record| !is_proof(record));
    message.additionals.retain(|record| !is_proof(record));
}

#[cfg(test)]
#[path = "../../tests/unit/native/query.rs"]
mod tests;
