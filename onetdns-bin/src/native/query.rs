//! Normal query handling: access control, cookies, policy, resolution, and response
//! post-processing, in that order.

use std::borrow::Cow;
use std::net::IpAddr;
use std::ops::ControlFlow;
use std::sync::atomic::Ordering;
use std::time::SystemTime;

use onetdns_control::Action;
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
    base_response, block_rcode, block_resp, dns64_negative_ttl, ede_text, edns_error_resp,
    error_resp, finalize, finalize_answer, has_alias_answer, has_negative_soa,
    is_delegation_referral, normalize_recursive_response, policy_negative_resp, rdata_in_nets,
    rdata_ip, records_resp, share_aaaa_ttl, strip_private_records, synthesize_dns64, with_ede,
    CloakedBlock,
};
use crate::native::{
    failure_diagnosis, normalized_text_name, policy_transport, EdnsBuffer, InflightGuard,
    NativeFeatures, NativeServer, ResolveFailure, ResolveOutcome, MAX_LARGE_QUERY_BYTES,
    OPT_COOKIE, OPT_NSID,
};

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

    /// Answers CHAOS name and version queries, and refuses them when they are configured hidden.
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

    /// The ID is the identity the transport verified, else the hardware address of the device: the
    /// one a trusted relay puts in `query`, else the source's. Paths that read only the wire pass
    /// no `query`, and they take no query with an option other than padding. A dual-stack socket
    /// sees IPv4 clients as IPv4-mapped IPv6, which IPv4 rules would not match.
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
            transport: core_transport(ctx.transport),
            authenticated: ctx.auth_identity.is_some(),
        }
    }

    /// Logs when it drops. Transports call this before reading a query or handshaking: a single
    /// FORMERR or TLS alert would reveal a server at that address.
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

    /// The query's client and access decision, made once; None when the client is dropped. Unlike
    /// drops_source, this also checks the client ID. With ID rules, the ID decides whether a client
    /// is listed, so clients the address check could not drop reach this point. Called after the
    /// query is read and before any response goes out.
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

    /// The ACL and rate limits for a message an Oblivious DoH proxy relays. The query inside is
    /// sealed, so nothing else applies, and the query log has nothing to record.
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

    /// Admission, request policy, resolution, answer completion, then response policy. Once a stage
    /// settles the response, the rest are skipped and the result is Break.
    pub(crate) fn handle_inner(
        &self,
        request: &Message,
        ctx: &RequestCtx,
        f: &NativeFeatures,
        access: (FilterClient, AclDecision),
    ) -> Stage<Option<Message>> {
        let policy = self.policy.load_present();
        let block_ttl = self.block_ttl.load(Ordering::Acquire);
        self.run_pipeline(request, ctx, f, policy.as_deref(), block_ttl, access)
    }

    fn run_pipeline(
        &self,
        request: &Message,
        ctx: &RequestCtx,
        f: &NativeFeatures,
        policy: Option<&onetdns_policy::PolicyEngine>,
        block_ttl: u32,
        access: (FilterClient, AclDecision),
    ) -> Stage<Option<Message>> {
        let mut scope = self.admit(request, ctx, f, block_ttl, access)?;
        self.apply_request_policy(&mut scope, ctx, f, policy)?;
        let _permit = self.acquire_inflight(&mut scope, f)?;
        let resolved = self.resolve_query(&mut scope, f)?;
        self.finish(&mut scope, f, policy, resolved)
    }

    /// The stages after resolution, which a lane runs too.
    pub(super) fn finish<'r>(
        &self,
        scope: &mut QueryScope<'r>,
        f: &NativeFeatures,
        policy: Option<&onetdns_policy::PolicyEngine>,
        resolved: Resolved<'r>,
    ) -> Stage<Option<Message>> {
        let resolved = self.complete_answer(scope, f, resolved)?;
        let response = self.apply_response_policy(scope, f, policy, resolved)?;
        self.rec_final_answer(
            &scope.client,
            scope.request,
            scope.qname,
            scope.qtype,
            &response,
        );
        ControlFlow::Continue(Some(finalize_answer(response, scope.resp_edns.take())))
    }

    pub(super) fn fail(
        &self,
        scope: &mut QueryScope<'_>,
        failure: &ResolveFailure,
    ) -> Option<Message> {
        let (reason, class, ede) = failure_diagnosis(failure);
        let detail = format!(
            "The DNS query was handled but no response was produced. backend={}, query class={class}",
            self.resolver_mode(&scope.client)
        );
        self.rec_failure(
            &scope.client,
            Some(scope.qname),
            Some(scope.qtype),
            reason,
            "resolver",
            &detail,
        );
        scope.reply(
            error_resp(scope.request, ResponseCode::ServFail),
            ede.map(|code| (code, ede_text(code))),
        )
    }

    /// Message format, opcode, access control, EDNS, cookies, and rate limits. UPDATE and NOTIFY
    /// are handed to authority handling here. A query that passes is a normal query with exactly
    /// one question.
    #[expect(clippy::too_many_lines)]
    fn admit<'r>(
        &self,
        request: &'r Message,
        ctx: &RequestCtx,
        f: &NativeFeatures,
        block_ttl: u32,
        (client, acl): (FilterClient<'r, 'r>, AclDecision),
    ) -> Stage<QueryScope<'r>> {
        if request.header.response {
            return ControlFlow::Break(None);
        }

        if request.header.opcode == 4 || request.header.opcode == 5 {
            // A different ZCLASS on UPDATE is not a format error: RFC 2136 treats it as a zone this
            // server is not authoritative for and requires NOTAUTH, so it goes to handle_update.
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
                self.rec(&client, Action::Denied, Some(&zone.name), Some(zone.qtype));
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
                self.rec_rc(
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
            return ControlFlow::Break(self.handle_update(request, ctx, &client));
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
            // RFC 9619 forbids QDCOUNT above 1 in opcode 0 messages. The response is opcode 0 too,
            // so echoing the questions would break the same rule; the question section is cleared.
            let mut response = edns_error_resp(request, ResponseCode::FormErr, f.edns_buffer);
            response.questions.clear();
            return ControlFlow::Break(Some(response));
        }

        let mut scope = QueryScope::new(request, f, block_ttl, client, None);
        if acl == AclDecision::Deny {
            self.rec(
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
            self.rec_rc(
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

    /// Rules that can decide before resolution, in order: zone transfer, CHAOS, minimal ANY outside
    /// the served zones, local answers, AAAA blocking, policy engine, filter.
    #[expect(clippy::too_many_lines)]
    fn apply_request_policy(
        &self,
        scope: &mut QueryScope<'_>,
        ctx: &RequestCtx,
        f: &NativeFeatures,
        policy: Option<&onetdns_policy::PolicyEngine>,
    ) -> Stage<()> {
        let request = scope.request;
        let qname = scope.qname;
        let qtype = scope.qtype;

        if f.harden_large_queries && ctx.raw.is_some_and(|raw| raw.len() > MAX_LARGE_QUERY_BYTES) {
            self.rec(&scope.client, Action::Denied, Some(qname), Some(qtype));
            return ControlFlow::Break(None);
        }

        if qtype == ApRt(252) || qtype == ApRt(251) {
            let mut first = None;
            let _ = self.handle_axfr(
                request,
                ctx,
                qname,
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
                self.rec(&scope.client, action, Some(qname), Some(qtype));
                return ControlFlow::Break(scope.reply(resp, None));
            }
        }

        if qclass != DnsClass::IN {
            self.rec(&scope.client, Action::Refused, Some(qname), Some(qtype));
            return ControlFlow::Break(
                scope.reply(error_resp(request, ResponseCode::Refused), None),
            );
        }

        // Outside the zones this server serves, whether the name exists is unknown, so the answer
        // is synthesized right away. Inside them, the zone answers once the request rules have run
        // (`resolve_query`): NOERROR for a nonexistent name would claim it exists, and no negative
        // cache entry would form.
        if f.minimal_any(request) && !self.serves_zone_for(qname) {
            self.rec(&scope.client, Action::Resolved, Some(qname), Some(qtype));
            return ControlFlow::Break(scope.reply(
                records_resp(request, vec![ApRecord::rfc8482_hinfo(qname.clone())]),
                None,
            ));
        }

        if let Some(recs) = self.view_local_answer(&scope.client, qname, qtype) {
            self.rec(&scope.client, Action::Resolved, Some(qname), Some(qtype));
            return ControlFlow::Break(scope.reply(records_resp(request, recs), None));
        }

        if f.block_aaaa && qtype == ApRt::AAAA {
            self.rec_rc(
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
            if let Some(qn) = normalized_text_name(qname) {
                let now = SystemTime::now();
                let pin = onetdns_policy::PolicyInput {
                    client: scope.client.source_ip,
                    qname: &qn,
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
                        self.rec_rc(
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
                        self.rec(&scope.client, Action::Refused, Some(qname), Some(qtype));
                        return ControlFlow::Break(scope.reply(
                            error_resp(request, ResponseCode::Refused),
                            Some((onetdns_proto::ede_code::PROHIBITED, "refused by policy")),
                        ));
                    }
                    onetdns_policy::Action::Rewrite(ip) => {
                        let target = RewriteTarget::ip(ip.into());
                        let response =
                            self.rewrite_resp(request, qname, qtype, &target, &scope.client);
                        self.rec_rewrite_response(
                            &scope.client,
                            qname,
                            qtype,
                            &target,
                            &response,
                            "policy",
                        );
                        return ControlFlow::Break(scope.reply(response, None));
                    }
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
            } = scope.client.verdict_with_rule(qname, qtype, &mut key);
            let rule = RuleMatch::filter(stage, matched.as_deref(), source);
            match verdict {
                FilterVerdict::Allow => {}
                FilterVerdict::Block(br) => {
                    self.rec_rc_diag(
                        &scope.client,
                        Action::Blocked,
                        qname,
                        Some(qtype),
                        onetdns_control::Rcode::Code(block_rcode(&br, qtype).0),
                        rule,
                    );
                    return ControlFlow::Break(scope.reply(
                        block_resp(request, qname, qtype, br, scope.block_ttl),
                        Some((onetdns_proto::ede_code::BLOCKED, "blocked by filter")),
                    ));
                }
                FilterVerdict::Drop => {
                    self.rec_dropped(&scope.client, qname, qtype, rule);
                    return ControlFlow::Break(None);
                }
                FilterVerdict::Rewrite(target) => {
                    let response = self.rewrite_resp(request, qname, qtype, &target, &scope.client);
                    self.rec_rewrite_response(
                        &scope.client,
                        qname,
                        qtype,
                        &target,
                        &response,
                        rule,
                    );
                    return ControlFlow::Break(scope.reply(response, None));
                }
            }
        }

        ControlFlow::Continue(())
    }

    /// Returns the guard to hold until resolution ends.
    fn acquire_inflight(
        &self,
        scope: &mut QueryScope<'_>,
        f: &NativeFeatures,
    ) -> Stage<InflightGuard<'_>> {
        if let Some(guard) = InflightGuard::take(&self.inflight, f.inflight_max) {
            return ControlFlow::Continue(guard);
        }
        self.rec_overloaded(&scope.client, scope.qname, scope.qtype);
        ControlFlow::Break(scope.reply(error_resp(scope.request, ResponseCode::ServFail), None))
    }

    /// When safe search rewrites the name, the chain is asked for the rewritten one. A minimal ANY
    /// is not asked of the chain at all. A failure logs its reason and ends in SERVFAIL.
    fn resolve_query<'r>(
        &self,
        scope: &mut QueryScope<'r>,
        f: &NativeFeatures,
    ) -> Stage<Resolved<'r>> {
        let request = scope.request;
        let qname = scope.qname;
        let qtype = scope.qtype;

        let ss = scope
            .client
            .safe_search()
            .unwrap_or_else(|| self.safe_search.load(Ordering::Relaxed));
        let mut resolve_name = qname.clone();
        let mut safe_cname: Option<ApRecord> = None;
        if ss {
            if let Some(target) = normalized_text_name(qname)
                .as_deref()
                .and_then(onetdns_filter::safesearch::safe_target)
            {
                if let Ok(tn) = ApName::from_str(target) {
                    safe_cname = Some(ApRecord::new(
                        qname.clone(),
                        self.local_ttl.load(Ordering::Acquire),
                        ApRData::Cname(tn.clone()),
                    ));
                    resolve_name = tn;
                }
            }
        }

        // RA and RCODE mean nothing in a query. Left in, an upstream might answer differently, and
        // the cache key would split from normal queries so every such query goes out. Clearing them
        // shares the normal cache entry; this server sets the response's RA and RCODE itself, so
        // clients see no difference.
        let normalize_header = request.header.recursion_available || request.header.rcode != 0;
        let resolve_req =
            if resolve_name == *qname && request.additionals.is_empty() && !normalize_header {
                Cow::Borrowed(request)
            } else {
                let mut rewritten = request.clone();
                if let Some(question) = rewritten.questions.first_mut() {
                    question.name = resolve_name.clone();
                    question.qtype = qtype;
                }
                strip_client_hop_edns(&mut rewritten);
                rewritten.header.recursion_available = false;
                rewritten.header.rcode = 0;
                Cow::Owned(rewritten)
            };

        onetdns_forward::clear_response_source();
        let outcome = if f.minimal_any(request) {
            ResolveOutcome::Response(self.minimal_any_answer(&resolve_req))
        } else {
            self.resolve_for(&resolve_req, &scope.client)
        };
        let (response, nameserver) = match outcome.into_answer() {
            Ok(answer) => answer,
            Err(failure) => return ControlFlow::Break(self.fail(scope, &failure)),
        };

        ControlFlow::Continue(Resolved {
            response,
            request: resolve_req,
            safe_cname,
            nameserver,
        })
    }

    /// DNS64 synthesis. An upstream SERVFAIL or REFUSED ends here without the filter.
    fn complete_answer<'r>(
        &self,
        scope: &mut QueryScope<'r>,
        f: &NativeFeatures,
        mut resolved: Resolved<'r>,
    ) -> Stage<Resolved<'r>> {
        let request = scope.request;
        let qname = scope.qname;
        let qtype = scope.qtype;
        let resp = &mut resolved.response;

        normalize_recursive_response(resp, request);

        if let Some(prefix) = f.dns64_prefix {
            let has_aaaa = resp
                .answers
                .iter()
                .any(|record| matches!(&record.rdata, ApRData::Aaaa(_)));
            // NOERROR only. NXDOMAIN must stay, and synthesizing from an A-query SERVFAIL or
            // REFUSED would turn an upstream failure into a normal answer, sending the client down
            // a path that does not exist.
            if qtype == ApRt::AAAA
                && resp.header.rcode == ResponseCode::NoError.0
                && (!has_aaaa || f.dns64_synthall)
            {
                let negative_ttl = dns64_negative_ttl(resp);
                let mut a_request = Message::clone(&resolved.request);
                if let Some(question) = a_request.questions.first_mut() {
                    question.qtype = ApRt::A;
                }
                let (a_response, a_rule) = match self.resolve_for(&a_request, &scope.client) {
                    ResolveOutcome::Response(answer) => (Some(answer), None),
                    ResolveOutcome::NsRule(answer, rule) => (Some(answer), Some(rule)),
                    ResolveOutcome::Failure(_) => (None, None),
                };
                if let Some(mut a_response) = a_response {
                    normalize_recursive_response(&mut a_response, &a_request);
                    if a_response.header.rcode == ResponseCode::NoError.0 {
                        let synthesized =
                            synthesize_dns64(&a_response.answers, &prefix, negative_ttl);
                        if !synthesized.is_empty() {
                            let mut merged = Vec::new();

                            for record in resp.answers.iter().chain(a_response.answers.iter()) {
                                if matches!(&record.rdata, ApRData::Cname(_) | ApRData::Dname(_))
                                    && !merged.iter().any(|existing: &ApRecord| {
                                        existing.name.eq_ignore_case(&record.name)
                                            && existing.rtype == record.rtype
                                            && existing.rdata == record.rdata
                                    })
                                {
                                    merged.push(record.clone());
                                }
                            }
                            if f.dns64_synthall {
                                for record in &resp.answers {
                                    if matches!(&record.rdata, ApRData::Aaaa(_)) {
                                        merged.push(record.clone());
                                    }
                                }
                            }
                            merged.extend(synthesized);
                            share_aaaa_ttl(&mut merged);
                            resp.answers = merged;

                            resp.authorities.clear();
                            resp.header.rcode = ResponseCode::NoError.0;
                            clear_dnssec_assertion(resp);
                            // The rule of the answer the records came from applies to them.
                            if let Some(rule) = a_rule {
                                resolved.nameserver.get_or_insert(rule);
                            }
                        }
                    }
                }
            }
        }

        // An unproven empty NOERROR passes through too. RFC 2308 lists all-empty sections as a form
        // of NODATA, and without a SOA the rule is not to cache it, not to reject it. RFC 4074
        // records that a SERVFAIL for the AAAA of a name without IPv6 keeps resolvers from falling
        // back to A. The cache layer handles not storing it.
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
            let detail = format!(
                "The DNS handling path returned a server error response. backend={}",
                self.resolver_mode(&scope.client)
            );
            self.rec_failure(
                &scope.client,
                Some(qname),
                Some(qtype),
                "UPSTREAM_SERVFAIL",
                "upstream",
                &detail,
            );
            let edns = scope.resp_edns.take();
            return ControlFlow::Break(Some(finalize_answer(resolved.response, edns)));
        }
        if resp.header.rcode == ResponseCode::Refused.0 {
            self.rec(&scope.client, Action::Refused, Some(qname), Some(qtype));
            let edns = scope.resp_edns.take();
            return ControlFlow::Break(Some(finalize_answer(resolved.response, edns)));
        }

        ControlFlow::Continue(resolved)
    }

    /// Filters the finished answer, in order: rebind protection, bogus NXDOMAIN addresses, the
    /// answer address deny list, blocking behind aliases, RPZ IP rules, the response policy engine.
    /// Rules that strip answers build and return their own response.
    #[expect(clippy::too_many_lines)]
    fn apply_response_policy(
        &self,
        scope: &mut QueryScope<'_>,
        f: &NativeFeatures,
        policy: Option<&onetdns_policy::PolicyEngine>,
        resolved: Resolved<'_>,
    ) -> Stage<Message> {
        let request = scope.request;
        let qname = scope.qname;
        let qtype = scope.qtype;
        let Resolved {
            response: mut resp,
            request: resolve_req,
            safe_cname,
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
                    self.rec(&scope.client, Action::Blocked, Some(qname), Some(qtype));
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
            self.rec(&scope.client, Action::Blocked, Some(qname), Some(qtype));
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
            self.rec(&scope.client, Action::Blocked, Some(qname), Some(qtype));
            return ControlFlow::Break(scope.reply(
                policy_negative_resp(request, qname, ResponseCode::NXDomain, scope.block_ttl),
                Some((onetdns_proto::ede_code::FILTERED, "answer address denied")),
            ));
        }

        if f.rrset_roundrobin && resp.answers.len() > 1 {
            let n = self.rotor.fetch_add(1, Ordering::Relaxed) % resp.answers.len();
            resp.answers.rotate_left(n);
        }

        if let Some(cname) = safe_cname {
            resp.answers.insert(0, cname);
            clear_dnssec_assertion(&mut resp);
        }

        match Self::cname_uncloak(&scope.client, &resp.answers) {
            Some(CloakedBlock::Respond(br)) => {
                self.rec_rc(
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
                self.rec_dropped(&scope.client, qname, qtype, "");
                return ControlFlow::Break(None);
            }
            None => {}
        }

        // RPZ ranks the rules on the answer's addresses above those on its name servers.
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
                    self.rec_rc(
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
                    self.rec_dropped(&scope.client, qname, qtype, trigger);
                    return ControlFlow::Break(None);
                }
                FilterVerdict::Rewrite(t) => {
                    let response = self.rewrite_resp(request, qname, qtype, &t, &scope.client);
                    self.rec_rewrite_response(&scope.client, qname, qtype, &t, &response, trigger);
                    return ControlFlow::Break(scope.reply(response, None));
                }
            }
        }

        // The same check after post-processing. When this server's filter strips an answer to
        // empty, the stripping site returns its own response, so that case never reaches here.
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
            if let Some(qn) = normalized_text_name(qname) {
                let mut addrs: Vec<IpAddr> = Vec::new();
                for record in &resp.answers {
                    if let Some(ip) = rdata_ip(&record.rdata) {
                        addrs.push(ip);
                        if addrs.len() >= 16 {
                            break;
                        }
                    }
                }
                let rin = onetdns_policy::ResponseInput {
                    qname: &qn,
                    qtype: qtype.0,
                    rcode: resp.header.rcode,
                    addrs: &addrs,
                };
                match policy.evaluate_response(&rin) {
                    onetdns_policy::ResponseVerdict::Pass => {}
                    onetdns_policy::ResponseVerdict::Block => {
                        let br = scope.client.engine().default_block();
                        self.rec_rc(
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
                        self.rec(&scope.client, Action::Refused, Some(qname), Some(qtype));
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
        }

        ControlFlow::Continue(resp)
    }
}

/// Ends processing because a stage settled the response or chose to drop. The Break value becomes
/// handle_inner's return; None sends no response.
pub(super) type Stage<T> = ControlFlow<Option<Message>, T>;

/// Values a query carries through the stages after admission.
pub(super) struct QueryScope<'r> {
    request: &'r Message,
    edns_buffer: EdnsBuffer,
    block_ttl: u32,
    client: FilterClient<'r, 'r>,
    /// None when the request had no OPT.
    resp_edns: Option<Edns>,
    qname: &'r ApName,
    qtype: ApRt,
}

impl<'r> QueryScope<'r> {
    /// `request` has one question.
    pub(super) fn new(
        request: &'r Message,
        f: &NativeFeatures,
        block_ttl: u32,
        client: FilterClient<'r, 'r>,
        resp_edns: Option<Edns>,
    ) -> Self {
        let question = &request.questions[0];
        QueryScope {
            request,
            edns_buffer: f.edns_buffer,
            block_ttl,
            client,
            resp_edns,
            qname: &question.name,
            qtype: question.qtype,
        }
    }

    /// `ede` adds the reason. Takes the response OPT, so call it once per query.
    fn reply(&mut self, message: Message, ede: Option<(u16, &str)>) -> Option<Message> {
        let edns = self.resp_edns.take();
        let edns = match ede {
            Some((code, text)) => with_ede(edns, self.request, self.edns_buffer, code, text),
            None => edns,
        };
        Some(finalize(message, edns))
    }
}

pub(super) struct Resolved<'r> {
    response: Message,
    /// A copy when the name was rewritten or client-hop EDNS was stripped.
    request: Cow<'r, Message>,
    /// CNAME from the original name to the safe-search name, prepended to the answer.
    safe_cname: Option<ApRecord>,
    /// The rule of a name server the resolution met, for the clients it applies to.
    nameserver: Option<FilterVerdict>,
}

impl<'r> Resolved<'r> {
    pub(super) fn new(
        response: Message,
        nameserver: Option<FilterVerdict>,
        request: &'r Message,
    ) -> Self {
        Resolved {
            response,
            request: Cow::Borrowed(request),
            safe_cname: None,
            nameserver,
        }
    }
}

#[derive(Default, Clone, Copy)]
pub(crate) struct RuleMatch<'a> {
    pub(crate) rule: &'a str,
    /// Empty when the rule belongs to no list.
    pub(crate) list: &'a str,
}

impl<'a> RuleMatch<'a> {
    /// The rule and list behind a filter verdict; the stage stands for a verdict with no rule.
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

pub(crate) fn core_transport(t: RtTransport) -> Transport {
    match t {
        RtTransport::Do53Udp => Transport::Do53Udp,
        RtTransport::Do53Tcp => Transport::Do53Tcp,
        RtTransport::DoT => Transport::DoT,
        RtTransport::DoH => Transport::DoH,
        RtTransport::DoH3 => Transport::DoH3,
        RtTransport::DoQ => Transport::DoQ,
        RtTransport::DnsCryptUdp | RtTransport::DnsCryptTcp => Transport::DnsCrypt,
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

/// The MAC address a forwarder put in `query` for the device it relays for.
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

/// Strips the options `is_client_hop_option` names. Passed upstream, they would leak client
/// information or split the response cache key for nothing.
pub(crate) fn strip_client_hop_edns(request: &mut Message) {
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

/// RFC 6891: the OPT a response to `request` carries, none when the request had none, or the
/// BADVERS response when the request asks for an EDNS version this server does not speak.
pub(crate) fn negotiate_edns(
    request: &Message,
    buffer: EdnsBuffer,
) -> Result<Option<Edns>, Message> {
    // Edits the request's EDNS, parsed once, rather than parsing it again in `base_edns`.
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

/// The OPT of the answer to `request`: what `negotiate_edns` settles, with the idle timeout, server
/// cookie and name server ID it asks for. `Err` is the response to a request that gets no other.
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
                // BADCOOKIE would hand a client that sent no cookie nothing to send back. TC sends
                // it to TCP, where its address is not forged.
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
