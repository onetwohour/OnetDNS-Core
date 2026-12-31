use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::ControlFlow;
use std::sync::atomic::Ordering;

use onetdns_core::{
    BlockResponse, CnameTarget, FilterExplanation, FilterVerdict, MatchStage, RewriteTarget,
};
use onetdns_dnssec::tsig::TSIG_TYPE;
use onetdns_filter::{FilterClient, NameKey};
use onetdns_proto::{
    ede_code, Edns, Message, Name as ApName, ProtoError, RData as ApRData, Record as ApRecord,
    RecordType as ApRt, ResponseCode,
};

use crate::native::query::{base_edns, for_resolver, QueryScope, Stage};
use crate::native::{Cx, EdnsBuffer, NativeFeatures, NativeServer};

impl NativeServer {
    /// Checking only the end would let a name slip through behind an alias.
    pub(crate) fn cname_uncloak<'e>(
        client: &FilterClient<'e, '_>,
        answers: &[ApRecord],
    ) -> Option<FilterExplanation<'e>> {
        for record in answers {
            let ApRData::Cname(name) = &record.rdata else {
                continue;
            };
            let mut key = NameKey::default();
            let explained = client.verdict_with_rule(name, ApRt::CNAME, &mut key);
            explained.count_hit();
            if matches!(
                explained.verdict,
                FilterVerdict::Block(_) | FilterVerdict::Drop
            ) {
                return Some(client.explain(name, ApRt::CNAME));
            }
        }
        None
    }

    pub(crate) fn rpz_ip_check(
        client: &FilterClient,
        qname: &ApName,
        answers: &[ApRecord],
    ) -> Option<FilterVerdict> {
        client.rpz_ip_verdict(qname, answer_ips(answers)).cloned()
    }

    /// A loop ends in SERVFAIL once the chain is longer than any answer may hold.
    pub(super) async fn rewrite_resp(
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
                            .filter(|rd| qtype == ApRt::ANY || rd.record_type() == qtype)
                            .map(|rd| ApRecord::new(name.clone(), ttl, rd.clone())),
                    );
                    return ControlFlow::Continue(records_resp(request, answers));
                }
                RewriteTarget::Cname(alias) => {
                    let Some(next) = alias.for_query(&name) else {
                        let refused = error_resp(request, ResponseCode::YXDomain);
                        return ControlFlow::Continue(refused);
                    };
                    answers.push(ApRecord::new(name, ttl, ApRData::Cname(next.clone())));
                    if qtype == ApRt::CNAME {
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
        end: ApName,
        mut answers: Vec<ApRecord>,
    ) -> Stage<Message> {
        let request = scope.request;
        let failed = || ControlFlow::Continue(error_resp(request, ResponseCode::ServFail));
        let sub = for_resolver(request, &end);
        let resolved = scope.chain.resolve(cx, &sub).await;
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

/// RFC 7871. SCOPE is 0, since every client gets the same answer.
fn echoed_client_subnet(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < 4 {
        return None;
    }
    let source = raw[2];
    if usize::from(source).div_ceil(8) != raw.len() - 4 {
        return None;
    }
    let mut echo = raw.to_vec();
    echo[3] = 0;
    Some(echo)
}

/// A client that set DO needs these to validate.
fn is_denial_proof(record: &ApRecord) -> bool {
    let proves = |rtype: ApRt| matches!(rtype, ApRt::NSEC | ApRt::NSEC3);
    proves(record.rtype)
        || record.rtype == ApRt::RRSIG
            && matches!(&record.rdata, ApRData::Unknown(_, raw)
                if raw.len() >= 2 && proves(ApRt(u16::from_be_bytes([raw[0], raw[1]]))))
}

pub(crate) fn minimize(response: &mut Message) {
    response.authorities.retain(is_denial_proof);
    response.additionals.retain(|r| r.rtype == ApRt::OPT);
}

/// False if it became SERVFAIL. Not on a signed response, as the MAC covers RA too.
pub(crate) fn postprocess(f: &NativeFeatures, msg: &mut Message, request: &Message) -> bool {
    let extended = extend(f, msg, request);
    if let Err(error) = &extended {
        onetdns_core::error!(event = "dns.response_postprocess_failed", %error,
            "EDNS post-processing of the response failed; replacing it with SERVFAIL");
        *msg = error_resp(request, ResponseCode::ServFail);
    }
    extended.is_ok()
}

fn extend(f: &NativeFeatures, msg: &mut Message, request: &Message) -> Result<(), ProtoError> {
    if msg
        .additionals
        .last()
        .is_some_and(|record| record.rtype == ApRt(TSIG_TYPE))
    {
        return Ok(());
    }
    msg.header.recursion_available = f.recursion_available(msg.header.opcode);
    // An alias ending in no data or a referral leaves the SOA or NS the client needs.
    if f.chains.minimal_responses
        && msg.header.rcode == ResponseCode::NoError.0
        && onetdns_proto::alias::answers_question(request, &msg.answers)
    {
        minimize(msg);
    }

    // RFC 7871: the option goes back exactly when the query had one.
    if f.ecs_in_use {
        if let Some(echo) = request
            .opt()
            .and_then(Edns::from_record)
            .and_then(|e| e.client_subnet().map(<[u8]>::to_vec))
            .and_then(|raw| echoed_client_subnet(&raw))
        {
            msg.set_client_subnet(echo)?;
        }
    }

    if f.padding_block > 0 && request.requested_padding() {
        msg.pad_to(f.padding_block)?;
    }
    Ok(())
}

pub(crate) fn finalize(mut msg: Message, edns: Option<Edns>) -> Message {
    // RFC 6891 and RFC 8945: both belong to the exchange with the upstream alone.
    msg.additionals
        .retain(|record| !matches!(record.rtype, ApRt::OPT | ApRt(TSIG_TYPE)));
    if let Some(e) = edns {
        msg.additionals.push(
            e.try_to_record()
                .expect("Response EDNS limited internally can always be encoded"),
        );
    }
    msg
}

/// Reason codes of the upstream go on unless one overflows the OPT.
pub(crate) fn finalize_answer(answer: Message, mut edns: Option<Edns>) -> Message {
    if let (Some(edns), Some(opt)) = (&mut edns, answer.opt()) {
        let size = |data: &[u8]| 4 + data.len();
        let used: usize = edns.options.iter().map(|(_, data)| size(data)).sum();
        let mut room = usize::from(u16::MAX).saturating_sub(used);
        for (code, reason) in Edns::options_in(opt) {
            if code == onetdns_proto::EDE_OPTION && size(reason) <= room {
                room -= size(reason);
                edns.options.push((code, reason.to_vec()));
            }
        }
    }
    finalize(answer, edns)
}

pub(crate) fn ede_text(code: u16) -> &'static str {
    match code {
        ede_code::OTHER => "recursion limit exceeded",
        ede_code::DNSSEC_BOGUS => "DNSSEC validation failed",
        ede_code::NO_REACHABLE_AUTHORITY => "no reachable authority",
        ede_code::NETWORK_ERROR => "network error",
        _ => "",
    }
}

pub(crate) fn with_ede(
    edns: Option<Edns>,
    request: &Message,
    buffer: EdnsBuffer,
    code: u16,
    text: &str,
) -> Option<Edns> {
    let mut e = match edns {
        Some(e) => e,
        None if request.opt().is_some() => base_edns(request, buffer),
        None => return None,
    };
    e.push_ede(code, text);
    Some(e)
}

pub(crate) fn rdata_ip(rd: &ApRData) -> Option<IpAddr> {
    match rd {
        ApRData::A(a) => Some(IpAddr::V4(*a)),
        ApRData::Aaaa(a) => Some(IpAddr::V6(*a)),
        _ => None,
    }
}

pub(crate) fn answer_ips(answers: &[ApRecord]) -> impl Iterator<Item = IpAddr> + Clone + '_ {
    answers.iter().filter_map(|record| rdata_ip(&record.rdata))
}

pub(crate) fn dns64_negative_ttl(response: &Message) -> Option<u32> {
    response.authorities.iter().find_map(ApRecord::negative_ttl)
}

/// RFC 2181: an RRset has one TTL.
pub(crate) fn share_aaaa_ttl(answers: &mut [ApRecord]) {
    let aaaa = |record: &&mut ApRecord| matches!(record.rdata, ApRData::Aaaa(_));
    let Some(lowest) = answers
        .iter_mut()
        .filter(aaaa)
        .map(|record| record.ttl)
        .min()
    else {
        return;
    };
    for record in answers.iter_mut().filter(aaaa) {
        record.ttl = lowest;
    }
}

pub(crate) fn synthesize_dns64(
    answers: &[ApRecord],
    prefix: &[u8; 16],
    ttl_cap: Option<u32>,
) -> Vec<ApRecord> {
    answers
        .iter()
        .filter_map(|record| {
            if let ApRData::A(address) = &record.rdata {
                let mut v6 = *prefix;
                v6[12..16].copy_from_slice(&address.octets());
                let ttl = ttl_cap.map_or(record.ttl, |cap| record.ttl.min(cap));
                Some(ApRecord::new(
                    record.name.clone(),
                    ttl,
                    ApRData::Aaaa(Ipv6Addr::from(v6)),
                ))
            } else {
                None
            }
        })
        .collect()
}

fn is_private_rdata(rd: &ApRData) -> bool {
    match rd {
        ApRData::A(address) => is_private_v4(*address),
        ApRData::Aaaa(address) => is_private_v6(*address),
        ApRData::Svcb { params, .. } | ApRData::Https { params, .. } => {
            params.iter().any(|(key, value)| match *key {
                4 => {
                    value.len() % 4 != 0
                        || value.chunks_exact(4).any(|bytes| {
                            is_private_v4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
                        })
                }
                6 => {
                    value.len() % 16 != 0
                        || value.chunks_exact(16).any(|bytes| {
                            let mut octets = [0u8; 16];
                            octets.copy_from_slice(bytes);
                            is_private_v6(Ipv6Addr::from(octets))
                        })
                }
                _ => false,
            })
        }
        _ => false,
    }
}

/// An internal address would let a browser reach the network behind it.
pub(crate) fn has_private_records(message: &Message) -> bool {
    [&message.answers, &message.authorities, &message.additionals]
        .into_iter()
        .flatten()
        .any(|record| is_private_rdata(&record.rdata))
}

pub(crate) fn strip_private_records(message: &mut Message) {
    for section in [
        &mut message.answers,
        &mut message.authorities,
        &mut message.additionals,
    ] {
        section.retain(|record| !is_private_rdata(&record.rdata));
    }
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    let value = u32::from(ip);
    let in_net = |network: [u8; 4], prefix: u8| {
        let mask = u32::MAX << (32 - prefix);
        value & mask == u32::from(Ipv4Addr::from(network)) & mask
    };
    in_net([0, 0, 0, 0], 8)
        || in_net([10, 0, 0, 0], 8)
        || in_net([100, 64, 0, 0], 10)
        || in_net([127, 0, 0, 0], 8)
        || in_net([169, 254, 0, 0], 16)
        || in_net([172, 16, 0, 0], 12)
        || in_net([192, 0, 0, 0], 24)
        || in_net([192, 0, 2, 0], 24)
        || in_net([192, 88, 99, 0], 24)
        || in_net([192, 168, 0, 0], 16)
        || in_net([198, 18, 0, 0], 15)
        || in_net([198, 51, 100, 0], 24)
        || in_net([203, 0, 113, 0], 24)
        || in_net([224, 0, 0, 0], 4)
        || in_net([240, 0, 0, 0], 4)
}

fn is_private_v6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_private_v4(mapped);
    }
    let octets = ip.octets();
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00
        || (seg0 & 0xffc0) == 0xfe80
        || octets[..4] == [0x20, 0x01, 0x0d, 0xb8]
        || octets[..8] == [0x01, 0x00, 0, 0, 0, 0, 0, 0]
        || octets[..4] == [0x20, 0x01, 0x00, 0x02]
}

pub(crate) fn retarget(response: &mut Message, request: &Message) {
    response.header.id = request.header.id;
    response.header.response = true;
    response.header.opcode = request.header.opcode;
    response.header.recursion_desired = request.header.recursion_desired;
    response.header.checking_disabled = request.header.checking_disabled;
    let same_questions = response.questions.len() == request.questions.len()
        && response
            .questions
            .iter()
            .zip(&request.questions)
            .all(|(response, request)| {
                response.name == request.name
                    && response.qtype == request.qtype
                    && response.qclass == request.qclass
            });
    if !same_questions {
        response.questions.clone_from(&request.questions);
    }
}

fn has_negative_soa(response: &Message) -> bool {
    response
        .authorities
        .iter()
        .any(|record| record.rtype == ApRt::SOA)
}

pub(crate) fn is_unproven_nodata(request: &Message, response: &Message) -> bool {
    response.header.rcode == ResponseCode::NoError.0
        && !onetdns_proto::alias::answers_question(request, &response.answers)
        && !has_negative_soa(response)
        && !is_delegation_referral(response)
        && !has_alias_answer(response)
}

fn has_alias_answer(response: &Message) -> bool {
    response
        .answers
        .iter()
        .any(|record| matches!(&record.rdata, ApRData::Cname(_) | ApRData::Dname(_)))
}

fn is_delegation_referral(response: &Message) -> bool {
    !response.header.authoritative
        && response.answers.is_empty()
        && response
            .authorities
            .iter()
            .any(|record| record.rtype == ApRt::NS)
}

pub(super) fn rewrite_target_summary(target: &RewriteTarget) -> String {
    match target {
        RewriteTarget::Records(rdatas) => {
            rdata_summary(rdatas.iter().map(|rdata| (rdata.record_type(), rdata)))
        }
        RewriteTarget::Cname(CnameTarget::Name(name)) => format!("CNAME {}", name.to_ascii_lower()),
        RewriteTarget::Cname(CnameTarget::Wildcard(suffix)) => {
            format!("CNAME *.{}", suffix.to_ascii_lower())
        }
    }
}

fn rdata_summary<'a>(records: impl ExactSizeIterator<Item = (ApRt, &'a ApRData)>) -> String {
    let mut out = String::new();
    let _ = onetdns_control::querylog::write_rdata_summary(&mut out, records);
    out
}

pub(crate) fn base_response(request: &Message) -> Message {
    let mut m = Message::default();
    m.header.id = request.header.id;
    m.header.response = true;
    m.header.opcode = request.header.opcode;
    m.header.recursion_desired = request.header.recursion_desired;
    m.questions = request.questions.clone();
    m
}

pub(crate) fn error_resp(request: &Message, code: ResponseCode) -> Message {
    let mut m = base_response(request);
    m.header.rcode = code.0;
    m
}

pub(crate) type Reason = (u16, &'static str);

pub(crate) const BLOCKED: Reason = (ede_code::BLOCKED, "blocked by filter");
pub(crate) const NOT_ALLOWED: Reason = (ede_code::PROHIBITED, "access denied by ACL");
pub(crate) const OVER_RATE: Reason = (ede_code::PROHIBITED, "query rate limit exceeded");

pub(crate) fn edns_refusal(
    request: &Message,
    code: ResponseCode,
    buffer: EdnsBuffer,
    (reason, text): Reason,
) -> Message {
    let edns = with_ede(None, request, buffer, reason, text);
    finalize(error_resp(request, code), edns)
}

/// RFC 6891. Without it the peer drops to 512 bytes for every later query.
pub(crate) fn edns_error_resp(
    request: &Message,
    code: ResponseCode,
    buffer: EdnsBuffer,
) -> Message {
    let edns = request.opt().map(|_| base_edns(request, buffer));
    finalize(error_resp(request, code), edns)
}

pub(crate) fn records_resp(request: &Message, answers: Vec<ApRecord>) -> Message {
    let mut m = base_response(request);
    m.header.rcode = ResponseCode::NoError.0;
    m.answers = answers;
    m
}

pub(crate) fn local_only_negative_response(request: &Message, qname: &ApName, ttl: u32) -> Message {
    policy_negative_resp(request, qname, ResponseCode::NXDomain, ttl)
}

thread_local! {
    // Once per thread, as a shared refcount would bounce between cores.
    static POLICY_SOA_NAMES: (ApName, ApName) = (
        ApName::from_str("blocked.invalid").unwrap_or_else(|_| ApName::root()),
        ApName::from_str("hostmaster.blocked.invalid").unwrap_or_else(|_| ApName::root()),
    );
}

pub(crate) fn policy_negative_resp(
    request: &Message,
    qname: &ApName,
    code: ResponseCode,
    ttl: u32,
) -> Message {
    let mut response = error_resp(request, code);
    let (mname, rname) = POLICY_SOA_NAMES.with(|(mname, rname)| (mname.clone(), rname.clone()));
    response
        .authorities
        .push(negative_soa(qname.clone(), mname, rname, ttl));
    response
}

/// RFC 2308: a client reads only its TTL and `minimum`.
pub(crate) fn negative_soa(owner: ApName, mname: ApName, rname: ApName, ttl: u32) -> ApRecord {
    ApRecord::new(
        owner,
        ttl,
        ApRData::soa(onetdns_proto::Soa {
            mname,
            rname,
            serial: 1,
            refresh: ttl,
            retry: ttl,
            expire: ttl,
            minimum: ttl,
        }),
    )
}

pub(crate) fn rcode_str(code: ResponseCode) -> std::borrow::Cow<'static, str> {
    onetdns_control::querylog::rcode_name(code.0)
}

pub(crate) fn block_rcode(br: &BlockResponse, qtype: ApRt) -> ResponseCode {
    match br {
        BlockResponse::NxDomain => ResponseCode::NXDomain,
        BlockResponse::Refused => ResponseCode::Refused,
        BlockResponse::NoData | BlockResponse::ZeroIp => ResponseCode::NoError,
        BlockResponse::Custom { v4, v6 } => {
            let has = match qtype {
                ApRt::A => v4.is_some(),
                ApRt::AAAA => v6.is_some(),
                _ => false,
            };
            if has {
                ResponseCode::NoError
            } else {
                ResponseCode::NXDomain
            }
        }
    }
}

pub(crate) fn block_resp(
    request: &Message,
    qname: &ApName,
    qtype: ApRt,
    br: BlockResponse,
    block_ttl: u32,
) -> Message {
    match br {
        BlockResponse::NxDomain => {
            policy_negative_resp(request, qname, ResponseCode::NXDomain, block_ttl)
        }
        BlockResponse::Refused => error_resp(request, ResponseCode::Refused),
        BlockResponse::NoData => {
            policy_negative_resp(request, qname, ResponseCode::NoError, block_ttl)
        }
        BlockResponse::ZeroIp => {
            let recs = custom_ip_records(
                qname,
                qtype,
                Some(Ipv4Addr::UNSPECIFIED),
                Some(Ipv6Addr::UNSPECIFIED),
                block_ttl,
            );
            records_resp(request, recs)
        }
        BlockResponse::Custom { v4, v6 } => {
            let recs = custom_ip_records(qname, qtype, v4, v6, block_ttl);
            if recs.is_empty() {
                policy_negative_resp(request, qname, ResponseCode::NXDomain, block_ttl)
            } else {
                records_resp(request, recs)
            }
        }
    }
}

fn custom_ip_records(
    qname: &ApName,
    qtype: ApRt,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
    block_ttl: u32,
) -> Vec<ApRecord> {
    match qtype {
        ApRt::A => v4
            .map(|a| vec![ApRecord::new(qname.clone(), block_ttl, ApRData::A(a))])
            .unwrap_or_default(),
        ApRt::AAAA => v6
            .map(|a| vec![ApRecord::new(qname.clone(), block_ttl, ApRData::Aaaa(a))])
            .unwrap_or_default(),
        _ => vec![],
    }
}

#[cfg(test)]
#[path = "../../tests/unit/native/response.rs"]
mod tests;
