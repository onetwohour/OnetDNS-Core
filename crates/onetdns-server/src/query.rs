use std::borrow::Cow;
use std::net::IpAddr;
use std::ops::ControlFlow;
use std::sync::atomic::Ordering;
use std::time::SystemTime;

use onetdns_control::Action;
use onetdns_core::log::{enabled, Level};
use onetdns_core::mac::MacText;
use onetdns_core::{
    AclDecision, BlockResponse, ClientId, ClientInfo, FilterExplanation, FilterVerdict, MatchStage,
    RewriteTarget,
};
use onetdns_filter::safesearch::safe_target;
use onetdns_filter::{FilterClient, NameKey};
use onetdns_proto::{
    ede_code, DnsClass, Message, Name, RData, Record, RecordType, ResponseCode, EDNS_CLIENT_MAC,
};
use onetdns_resolver::answer::{answer_ips, base_response, error_resp, retarget};
use onetdns_resolver::cache::MAX_LARGE_QUERY_BYTES;
use onetdns_resolver::chain::Chain;
use onetdns_resolver::layers::authority_message;
use onetdns_resolver::net::aside;
use onetdns_resolver::outcome::{ResolveFailure, ResolveOutcome, Ticket};
use onetdns_runtime::RequestCtx;

use crate::edns::{
    ede_text, edns_error_resp, finalize_answer, for_resolver, negotiate_edns, ClientOptions,
    Refusal, NOT_ALLOWED, OVER_RATE,
};
use crate::observe::{failure_diagnosis, note_dropped};
use crate::response::{
    dns64_negative_ttl, has_private_records, is_unproven_nodata, records_resp, share_aaaa_ttl,
    strip_private_records, synthesize_dns64,
};
use crate::scope::{Kept, QueryScope, Rewrite, Stage};
use crate::wire::Checked;
use crate::{policy_transport, Cx, InflightGuard, NativeFeatures, NativeServer};

impl NativeServer {
    fn view_local_answer(
        &self,
        client: &ClientInfo,
        qname: &Name,
        qtype: RecordType,
    ) -> Option<Vec<Record>> {
        let mut key = [0u8; 255];
        let rdata = self.view_address(client, qname.canonical_key_into(&mut key)?, qtype)?;
        let ttl = self.local_ttl.load(Ordering::Acquire);
        Some(vec![Record::new(qname.clone(), ttl, rdata)])
    }

    pub(super) fn view_address(
        &self,
        client: &ClientInfo,
        key: &[u8],
        qtype: RecordType,
    ) -> Option<RData> {
        if !matches!(qtype, RecordType::A | RecordType::AAAA) {
            return None;
        }
        let views = self.views.load_present()?;
        if qtype == RecordType::A {
            views.a(key, client).map(RData::A)
        } else {
            views.aaaa(key, client).map(RData::Aaaa)
        }
    }

    fn minimal_any_answer(chain: &Chain, request: &Message) -> Message {
        let qname = &request.asked().name;
        chain
            .zones()
            .and_then(|zones| zones.query_minimal_any(qname))
            .map(|response| authority_message(request, response))
            .unwrap_or_else(|| records_resp(request, vec![Record::rfc8482_hinfo(qname.clone())]))
    }

    fn handle_chaos(
        &self,
        request: &Message,
        qname: &Name,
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
        m.answers.push(Record {
            name: qname.clone(),
            rtype: RecordType::TXT,
            class: DnsClass(3),
            ttl: 0,
            rdata: RData::Txt(vec![txt.to_vec()]),
        });
        Some((m, Action::Resolved))
    }

    /// A dual-stack socket sees IPv4 clients as mapped IPv6, which IPv4 rules do not match.
    pub(crate) fn identify<'a>(
        &self,
        ctx: &RequestCtx<'a>,
        relayed_mac: Option<&[u8]>,
    ) -> ClientInfo<'a> {
        let source_ip = ctx.src.ip().to_canonical();
        ClientInfo {
            source_ip,
            client_id: ctx.auth_identity.map(ClientId::from).or_else(|| {
                let mac = relayed_mac.and_then(|mac| mac.try_into().ok());
                self.mac_cache.lookup(source_ip, mac.map(MacText::new))
            }),
            transport: ctx.transport.into(),
            authenticated: ctx.auth_identity.is_some(),
        }
    }

    /// Before reading anything: one FORMERR or TLS alert would reveal a server.
    pub fn drops_source(&self, source: IpAddr) -> bool {
        let source = source.to_canonical();
        match self.features.load().admission.acl.drops(source) {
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
        features: &NativeFeatures,
        ctx: &RequestCtx<'a>,
        request: &Message,
    ) -> Option<(ClientInfo<'a>, AclDecision)> {
        let client = self.identify(ctx, request.option(EDNS_CLIENT_MAC));
        match features.admission.acl.check(&client) {
            AclDecision::Drop(reason) => {
                note_dropped(client.source_ip, reason);
                None
            }
            decision => Some((client, decision)),
        }
    }

    /// Breaks with the replies that no cache holds.
    pub(super) async fn handle_inner<'r>(
        &self,
        cx: &Cx<'_, '_>,
        scope: &mut QueryScope<'r, '_>,
        ctx: &RequestCtx<'_>,
        f: &NativeFeatures,
        checked: Checked,
    ) -> Stage<(Message, Option<Kept<'r>>)> {
        let policy = self.policy.load_present();
        let policy = policy.as_deref();
        if checked < Checked::Filter {
            if let Some(rewrite) = self.apply_request_policy(cx, scope, ctx, f, policy)? {
                return aside(|| self.rewrite(cx, scope, rewrite)).await;
            }
        }
        let _permit = self.acquire_inflight(cx, scope, f)?;
        let asked = self.request_to_resolve(scope);
        let outcome = if f.minimal_any(scope.request) {
            ResolveOutcome::Response(Self::minimal_any_answer(scope.chain, &asked))
        } else {
            scope.unless_full(scope.chain.resolve(&cx.resolving(), &asked).await)?
        };
        let resolved = self.take_answer(cx, scope, asked, outcome)?;
        let resolved = match &f.dns64_prefix {
            Some(prefix) if scope.qtype == RecordType::AAAA => {
                aside(|| self.add_dns64(cx, scope, f, prefix, resolved)).await?
            }
            _ => resolved,
        };
        let resolved = self.pass_errors_on(cx, scope, resolved)?;
        let rewrite = match self.apply_response_policy(cx, scope, f, policy, resolved)? {
            Ok((response, ticket)) => {
                cx.log.final_answer(&scope.client, scope.request, &response);
                let edns = scope.resp_edns.take();
                let kept = ticket.and_then(|ticket| Some((scope.chain.cache()?, ticket)));
                return ControlFlow::Continue((finalize_answer(response, edns), kept));
            }
            Err(rewrite) => rewrite,
        };
        aside(|| self.rewrite(cx, scope, rewrite)).await
    }

    fn fail(
        &self,
        cx: &Cx<'_, '_>,
        scope: &mut QueryScope<'_, '_>,
        failure: &ResolveFailure,
    ) -> Option<Message> {
        let (reason, class, ede) = failure_diagnosis(failure);
        let question = Some((scope.qname, scope.qtype));
        cx.log.failure(&scope.client, question, reason, "resolver", || {
            let mode = scope.chain.mode();
            format!("The DNS query was handled but no response was produced. backend={mode}, query class={class}")
        });
        scope.reply(
            error_resp(scope.request, ResponseCode::ServFail),
            ede.map(|code| (code, ede_text(code))),
        )
    }

    /// A query that passes has a question.
    pub(super) fn admit<'r, 'c>(
        &'r self,
        cx: &Cx<'_, '_>,
        request: &'r Message,
        f: &'r NativeFeatures,
        client: FilterClient<'c, 'c>,
        acl: AclDecision,
        checked: Checked,
    ) -> Stage<QueryScope<'r, 'c>> {
        let Some(question) = &request.question else {
            let refused = edns_error_resp(request, ResponseCode::FormErr, f.edns_buffer);
            return ControlFlow::Break(Some(refused));
        };
        let mut scope = QueryScope {
            request,
            limiters: &f.admission.limiters,
            edns_buffer: f.edns_buffer,
            block_ttl: self.block_ttl.load(Ordering::Acquire),
            client,
            chain: f.chains.of(&client),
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
                Some(NOT_ALLOWED),
            ));
        }

        let mut edns = match negotiate_edns(request, f.edns_buffer) {
            Ok(edns) => edns,
            Err(refused) => return ControlFlow::Break(Some(refused)),
        };
        let mut sent = ClientOptions::read(request.options());
        let refusal = match checked {
            Checked::Nothing => sent.refusal(f, &scope.client),
            Checked::Admission | Checked::Filter => None,
        };
        if let Some(edns) = &mut edns {
            sent.push_replies(f, &scope.client, |code, data| {
                edns.options.push_parts(code, data);
            });
        }
        scope.resp_edns = edns;
        let Some(refusal) = refusal else {
            return ControlFlow::Continue(scope);
        };
        let over_rate = refusal == Refusal::OverRate;
        if over_rate {
            let (name, qtype) = (Some(scope.qname), Some(scope.qtype));
            cx.log.rec(&scope.client, Action::Throttled, name, qtype);
        }
        let mut response = error_resp(request, refusal.rcode());
        response.header.truncated = refusal == Refusal::NoCookie;
        ControlFlow::Break(scope.reply(response, over_rate.then_some(OVER_RATE)))
    }

    fn apply_request_policy(
        &self,
        cx: &Cx<'_, '_>,
        scope: &mut QueryScope<'_, '_>,
        ctx: &RequestCtx<'_>,
        f: &NativeFeatures,
        policy: Option<&onetdns_policy::PolicyEngine>,
    ) -> Stage<Option<Rewrite>> {
        let request = scope.request;
        let qname = scope.qname;
        let qtype = scope.qtype;

        if f.harden_large_queries && ctx.raw.is_some_and(|raw| raw.len() > MAX_LARGE_QUERY_BYTES) {
            cx.log.rec_rule(
                &scope.client,
                Action::Denied,
                qname,
                Some(qtype),
                "harden_large_queries",
            );
            return ControlFlow::Break(None);
        }

        if qtype == RecordType(252) || qtype == RecordType(251) {
            let edns = scope.resp_edns.take();
            let refused = self.open_transfer(cx.log, request, ctx, &scope.client, edns);
            return ControlFlow::Break(refused.err());
        }

        let qclass = request.asked().qclass;
        if qclass.0 == 3 && qtype == RecordType::TXT {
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
        let zones = || scope.chain.zones();
        let in_a_zone = || zones().is_some_and(|zones| zones.zone_for(qname).is_some());
        if f.minimal_any(request) && !in_a_zone() {
            cx.log
                .rec(&scope.client, Action::Resolved, Some(qname), Some(qtype));
            return ControlFlow::Break(scope.reply(
                records_resp(request, vec![Record::rfc8482_hinfo(qname.clone())]),
                None,
            ));
        }

        if let Some(recs) = self.view_local_answer(&scope.client, qname, qtype) {
            cx.log
                .rec(&scope.client, Action::Resolved, Some(qname), Some(qtype));
            return ControlFlow::Break(scope.reply(records_resp(request, recs), None));
        }

        if f.block_aaaa && qtype == RecordType::AAAA {
            let why = (ede_code::FILTERED, "IPv6 disabled");
            return scope.block(
                cx.log,
                BlockResponse::NoData,
                "block_aaaa".into(),
                Some(why),
            );
        }

        if let Some(policy) = policy.filter(|policy| !policy.is_empty()) {
            let now = SystemTime::now();
            let pin = onetdns_policy::PolicyInput {
                client: scope.client.source_ip,
                qname,
                qtype: qtype.0,
                unix_time: onetdns_core::localtime::unix_seconds(now),
                local_minute_of_week: onetdns_core::localtime::local_minute_of_week(now),
                transport: policy_transport(scope.client.transport),
                client_id: scope.client.client_id.as_deref(),
                authenticated: scope.client.authenticated,
            };
            match policy.evaluate(&pin) {
                onetdns_policy::Action::Continue => {}
                onetdns_policy::Action::Allow => return ControlFlow::Continue(None),
                onetdns_policy::Action::Block => {
                    let br = scope.client.engine().default_block();
                    let why = (ede_code::BLOCKED, "blocked by policy");
                    return scope.block(cx.log, br, "policy".into(), Some(why));
                }
                onetdns_policy::Action::Refuse => {
                    return scope.refuse(cx.log, "policy", "refused by policy");
                }
                onetdns_policy::Action::Rewrite(ip) => {
                    let target = RewriteTarget::ip(ip.into());
                    return ControlFlow::Continue(Some(Rewrite::new(target, "policy")));
                }
            }
        }

        let mut key = NameKey::default();
        let explained = scope.client.verdict_with_rule(qname, qtype, &mut key);
        match explained.verdict {
            FilterVerdict::Allow | FilterVerdict::Rewrite(_) => {
                scope.uncounted = explained.hits.is_some();
            }
            FilterVerdict::Block(_) | FilterVerdict::Drop => explained.count_hit(),
        }
        scope.enforce(cx.log, explained)
    }

    fn acquire_inflight(
        &self,
        cx: &Cx<'_, '_>,
        scope: &mut QueryScope<'_, '_>,
        f: &NativeFeatures,
    ) -> Stage<InflightGuard<'_>> {
        if let Some(guard) = InflightGuard::take(&self.inflight, f.inflight_max) {
            return ControlFlow::Continue(guard);
        }
        cx.log.overloaded(&scope.client, scope.qname, scope.qtype);
        ControlFlow::Break(scope.reply(error_resp(scope.request, ResponseCode::ServFail), None))
    }

    fn request_to_resolve<'r>(&self, scope: &QueryScope<'r, '_>) -> Cow<'r, Message> {
        let safe = self.safe_search_for(&scope.client);
        let safe = safe.then(|| safe_target(scope.qname)).flatten();
        match safe.and_then(|safe| Name::from_str(safe).ok()) {
            Some(safe) => for_resolver(scope.request, &safe),
            None => for_resolver(scope.request, scope.qname),
        }
    }

    fn take_answer<'r>(
        &self,
        cx: &Cx<'_, '_>,
        scope: &mut QueryScope<'_, '_>,
        request: Cow<'r, Message>,
        outcome: ResolveOutcome,
    ) -> Stage<Resolved<'r>> {
        scope.count();
        let ticket = outcome.ticket();
        let (mut response, nameserver) = match outcome.into_answer() {
            Ok(answer) => answer,
            Err(failure) => return ControlFlow::Break(self.fail(cx, scope, &failure)),
        };
        retarget(&mut response, scope.request);
        ControlFlow::Continue(Resolved {
            response,
            request,
            nameserver,
            ticket,
        })
    }

    fn pass_errors_on<'r>(
        &self,
        cx: &Cx<'_, '_>,
        scope: &mut QueryScope<'_, '_>,
        resolved: Resolved<'r>,
    ) -> Stage<Resolved<'r>> {
        let qname = scope.qname;
        let qtype = scope.qtype;
        let resp = &resolved.response;

        // RFC 2308 counts this as NODATA, and RFC 4074 warns that SERVFAIL stops IPv4 too.
        if enabled(Level::Debug) && is_unproven_nodata(&resolved.request, resp) {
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
                    let mode = scope.chain.mode();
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
        scope: &QueryScope<'_, '_>,
        f: &NativeFeatures,
        prefix: &[u8; 16],
        mut resolved: Resolved<'r>,
    ) -> Stage<Resolved<'r>> {
        let resp = &mut resolved.response;
        let is_aaaa = |record: &&Record| matches!(record.rdata, RData::Aaaa(_));
        // NOERROR only, or an upstream failure would turn into an answer.
        if resp.header.rcode != ResponseCode::NoError.0
            || (!f.dns64_synthall && resp.answers.iter().any(|record| is_aaaa(&record)))
        {
            return ControlFlow::Continue(resolved);
        }
        let mut a_request = Message::clone(&resolved.request);
        if let Some(question) = a_request.question.as_mut() {
            question.qtype = RecordType::A;
        }
        let outcome = scope.chain.resolve(&cx.resolving(), &a_request).await;
        let outcome = scope.unless_full(outcome)?;
        let Ok((mut a_response, rule)) = outcome.into_answer() else {
            return ControlFlow::Continue(resolved);
        };
        retarget(&mut a_response, &a_request);
        if a_response.header.rcode != ResponseCode::NoError.0 {
            return ControlFlow::Continue(resolved);
        }
        let synthesized = synthesize_dns64(&a_response.answers, prefix, dns64_negative_ttl(resp));
        if synthesized.is_empty() {
            return ControlFlow::Continue(resolved);
        }

        let mut merged: Vec<Record> = Vec::new();
        for record in resp.answers.iter().chain(&a_response.answers) {
            let alias = matches!(record.rdata, RData::Cname(_) | RData::Dname(_));
            let known = |other: &Record| {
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
        resolved.ticket = None;
        if let Some(rule) = rule {
            resolved.nameserver.get_or_insert(rule);
        }
        ControlFlow::Continue(resolved)
    }

    fn apply_response_policy(
        &self,
        cx: &Cx<'_, '_>,
        scope: &mut QueryScope<'_, '_>,
        f: &NativeFeatures,
        policy: Option<&onetdns_policy::PolicyEngine>,
        mut resolved: Resolved<'_>,
    ) -> Stage<Result<(Message, Option<Ticket>), Rewrite>> {
        Self::screen_addresses(cx, scope, f, &mut resolved)?;
        self.arrange(scope, f, &mut resolved);
        if let Some(rewrite) = Self::filter_answer(cx, scope, &resolved)? {
            return ControlFlow::Continue(Err(rewrite));
        }
        let response = resolved.response;
        if enabled(Level::Debug) && is_unproven_nodata(scope.request, &response) {
            onetdns_core::debug!(
                event = "dns.unproven_nodata_after_postprocess",
                qname = %scope.qname.to_ascii_lower(),
                qtype = scope.qtype.0,
                "Answer is still empty without proof after post-processing; passing it through"
            );
        }
        if let Some(policy) = policy.filter(|policy| policy.has_response_hook()) {
            Self::ask_response_hook(cx, scope, policy, &response)?;
        }
        ControlFlow::Continue(Ok((response, resolved.ticket)))
    }

    fn screen_addresses(
        cx: &Cx<'_, '_>,
        scope: &mut QueryScope<'_, '_>,
        f: &NativeFeatures,
        resolved: &mut Resolved<'_>,
    ) -> Stage<()> {
        let nothing = BlockResponse::NxDomain;
        let response = &mut resolved.response;
        if f.rebind_protection
            && has_private_records(response)
            && !f.rebind_allow.covers(scope.qname.as_uncompressed_wire())
        {
            let before = response.answers.len();
            strip_private_records(response);
            clear_dnssec_assertion(response);
            resolved.ticket = None;
            if response.answers.len() != before
                && !onetdns_proto::alias::answers_question(&resolved.request, &response.answers)
            {
                let why = "private answer blocked by rebind protection";
                let why = Some((ede_code::FILTERED, why));
                return scope.block(cx.log, nothing, "rebind_protection".into(), why);
            }
        }

        let bogus = |ip| f.bogus_nxdomain.contains(&ip);
        if answer_ips(&response.answers).any(bogus) {
            return scope.block(cx.log, nothing, "bogus_nxdomain".into(), None);
        }
        let denied =
            |ip| f.recurse_deny_answers.contains(&ip) && !f.recurse_allow_answers.contains(&ip);
        if answer_ips(&response.answers).any(denied) {
            let why = Some((ede_code::FILTERED, "answer address denied"));
            return scope.block(cx.log, nothing, "recurse_deny_answers".into(), why);
        }
        ControlFlow::Continue(())
    }

    fn arrange(&self, scope: &QueryScope<'_, '_>, f: &NativeFeatures, resolved: &mut Resolved) {
        let response = &mut resolved.response;
        if f.rrset_roundrobin && response.answers.len() > 1 {
            let n = self.rotor.fetch_add(1, Ordering::Relaxed) % response.answers.len();
            response.answers.rotate_left(n);
            resolved.ticket = None;
        }

        let asked = &resolved.request.asked().name;
        if !asked.eq_ignore_case(scope.qname) {
            let ttl = self.local_ttl.load(Ordering::Acquire);
            let target = RData::Cname(asked.clone());
            let alias = Record::new(scope.qname.clone(), ttl, target);
            response.answers.insert(0, alias);
            clear_dnssec_assertion(response);
            resolved.ticket = None;
        }
    }

    fn filter_answer(
        cx: &Cx<'_, '_>,
        scope: &mut QueryScope<'_, '_>,
        resolved: &Resolved<'_>,
    ) -> Stage<Option<Rewrite>> {
        let answers = &resolved.response.answers;
        if let Some(cloaked) = Self::cname_uncloak(&scope.client, answers) {
            scope.enforce(cx.log, cloaked)?;
        }

        // RPZ ranks rules on the answer's addresses above those on its name servers.
        let answer_rule = Self::rpz_ip_check(&scope.client, scope.qname, answers)
            .map(|verdict| (verdict, MatchStage::RpzIp))
            .or_else(|| {
                let nameserver = resolved.nameserver.as_ref()?;
                let verdict = scope
                    .client
                    .rpz_nameserver_verdict(scope.qname, nameserver)?;
                Some((verdict.clone(), MatchStage::RpzNameserver))
            });
        let Some((verdict, stage)) = answer_rule else {
            return ControlFlow::Continue(None);
        };
        let explained = FilterExplanation {
            verdict,
            stage,
            matched: None,
            source: None,
            hits: None,
        };
        scope.enforce(cx.log, explained)
    }

    fn ask_response_hook(
        cx: &Cx<'_, '_>,
        scope: &mut QueryScope<'_, '_>,
        policy: &onetdns_policy::PolicyEngine,
        response: &Message,
    ) -> Stage<()> {
        let rin = onetdns_policy::ResponseInput {
            qname: scope.qname,
            qtype: scope.qtype.0,
            rcode: response.header.rcode,
            addrs: answer_ips(&response.answers),
        };
        match policy.evaluate_response(&rin) {
            onetdns_policy::ResponseVerdict::Pass => ControlFlow::Continue(()),
            onetdns_policy::ResponseVerdict::Block => {
                let br = scope.client.engine().default_block();
                let why = (ede_code::FILTERED, "blocked by response policy");
                scope.block(cx.log, br, "response-policy".into(), Some(why))
            }
            onetdns_policy::ResponseVerdict::Refuse => {
                let why = "refused by response policy";
                scope.refuse(cx.log, "response-policy", why)
            }
        }
    }
}

struct Resolved<'r> {
    response: Message,
    request: Cow<'r, Message>,
    nameserver: Option<FilterVerdict>,
    ticket: Option<Ticket>,
}

/// This server must not claim validation it did not do.
fn clear_dnssec_assertion(message: &mut Message) {
    message.header.authentic_data = false;
    let is_proof = |record: &Record| {
        matches!(
            record.rtype,
            RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3
        )
    };
    message.answers.retain(|record| !is_proof(record));
    message.authorities.retain(|record| !is_proof(record));
    message.additionals.retain(|record| !is_proof(record));
}
