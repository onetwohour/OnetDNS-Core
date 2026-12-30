//! Builds and post-processes responses: EDNS and EDE options, DNS64 synthesis, private address
//! removal, and block responses.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;

use onetdns_control::{Action, Answers, EventDiag, Rcode};
use onetdns_core::{
    BlockResponse, ClientInfo, CnameTarget, FilterVerdict, IpNet, MatchStage, RewriteTarget,
};
use onetdns_filter::{FilterClient, NameKey};
use onetdns_proto::{
    Edns, Labels, Message, Name as ApName, ProtoError, RData as ApRData, Record as ApRecord,
    RecordType as ApRt, ResponseCode,
};
use onetdns_runtime::{RequestCtx, Transport as RtTransport};

use crate::cache::wire::ScannedQuery;
use crate::native::query::{base_edns, RuleMatch};
use crate::native::{EdnsBuffer, NativeFeatures, NativeServer};

impl NativeServer {
    /// Logs a rewritten answer, with the rule's target as the detail: a query of another type gets
    /// no records, and the log would not show what the rule answers with.
    pub(crate) fn rec_rewrite_response<'r>(
        &self,
        client: &FilterClient,
        name: &ApName,
        qtype: ApRt,
        target: &RewriteTarget,
        response: &Message,
        rule: impl Into<RuleMatch<'r>>,
    ) {
        let rcode = ResponseCode(response.header.rcode);
        if rcode == ResponseCode::ServFail {
            self.rec_failure(
                client,
                Some(name),
                Some(qtype),
                "REWRITE_TARGET_RESOLUTION_FAILED",
                "rewrite",
                "Resolving the rewrite target did not produce a valid response",
            );
        } else if rcode == ResponseCode::Refused {
            self.rec_rc(client, Action::Refused, Some(name), Some(qtype), rcode);
        } else if let Some(recorder) = self.events() {
            let detail = rewrite_target_summary(target);
            self.rec_rc_diag_with(
                recorder,
                client,
                Action::Rewritten,
                name,
                Some(qtype),
                Rcode::Code(rcode.0),
                rule,
                Some(""),
                EventDiag {
                    detail: &detail,
                    answers: Answers::Records(&response.answers),
                    flags: crate::native::observe::response_flags(response),
                    ..Default::default()
                },
            );
        }
    }

    /// Checks the CNAME chain for blocked names; checking only the end lets a name slip through
    /// behind an alias. A block on a hidden name applies to the original query as is. A drop rule
    /// drops the original query too, or one alias would get an answer for a name meant to get none.
    pub(crate) fn cname_uncloak(
        client: &FilterClient,
        answers: &[ApRecord],
    ) -> Option<CloakedBlock> {
        for rec in answers {
            if let ApRData::Cname(cn) = &rec.rdata {
                match client.verdict(cn, ApRt::CNAME) {
                    FilterVerdict::Block(br) => return Some(CloakedBlock::Respond(br)),
                    FilterVerdict::Drop => return Some(CloakedBlock::Drop),
                    FilterVerdict::Allow | FilterVerdict::Rewrite(_) => {}
                }
            }
        }
        None
    }

    /// A fast path checks without counting, since it may still hand the query on; when it answers
    /// by itself, it counts here the rule it applied.
    pub(crate) fn count_fast_answer<'n>(
        client: &FilterClient,
        qname: impl Into<Labels<'n>>,
        qtype: ApRt,
    ) {
        if client.engine().hits_enabled() {
            client.verdict(qname, qtype);
        }
    }

    pub(crate) fn rpz_ip_check(
        client: &FilterClient,
        qname: &ApName,
        answers: &[ApRecord],
    ) -> Option<FilterVerdict> {
        client.rpz_ip_verdict(qname, answer_ips(answers)).cloned()
    }

    /// An alias target the filter answers itself, such as another name of the same static zone, is
    /// answered as a query for it would be; any other is resolved. A loop ends in SERVFAIL once the
    /// chain is longer than any answer may hold.
    pub(crate) fn rewrite_resp(
        &self,
        request: &Message,
        qname: &ApName,
        qtype: ApRt,
        target: &RewriteTarget,
        client: &FilterClient,
    ) -> Message {
        let ttl = self.local_ttl.load(Ordering::Acquire);
        let mut answers = Vec::new();
        let mut name = qname.clone();
        let mut target = std::borrow::Cow::Borrowed(target);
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
                    return records_resp(request, answers);
                }
                RewriteTarget::Cname(alias) => {
                    let Some(next) = alias.for_query(&name) else {
                        return error_resp(request, ResponseCode::YXDomain);
                    };
                    answers.push(ApRecord::new(name, ttl, ApRData::Cname(next.clone())));
                    if qtype == ApRt::CNAME {
                        return records_resp(request, answers);
                    }
                    name = next;
                }
            }
            let local = client.verdict_with_rule_uncounted(&name, qtype, &mut key);
            target = match (local.stage, local.verdict) {
                (MatchStage::Rewrite, FilterVerdict::Rewrite(next)) => {
                    std::borrow::Cow::Owned(next)
                }
                (MatchStage::Rewrite, FilterVerdict::Block(BlockResponse::NoData)) => {
                    return alias_denied(request, &name, answers, ResponseCode::NoError, ttl);
                }
                (MatchStage::Rewrite, FilterVerdict::Block(BlockResponse::NxDomain)) => {
                    return alias_denied(request, &name, answers, ResponseCode::NXDomain, ttl);
                }
                _ => return self.resolve_alias(request, name, qtype, client, answers),
            };
        }
        error_resp(request, ResponseCode::ServFail)
    }

    /// Resolves the name local aliases end at. A denial of it stands, after the aliases (RFC 6604);
    /// only a failure fails the answer.
    fn resolve_alias(
        &self,
        request: &Message,
        end: ApName,
        qtype: ApRt,
        client: &ClientInfo,
        mut answers: Vec<ApRecord>,
    ) -> Message {
        let mut sub = request.clone();
        if let Some(question) = sub.questions.first_mut() {
            question.name = end;
            question.qtype = qtype;
        }
        let Some(ans) = self.resolve_message_for(&sub, client) else {
            return error_resp(request, ResponseCode::ServFail);
        };
        let rcode = ans.header.rcode;
        if rcode != ResponseCode::NoError.0 && rcode != ResponseCode::NXDomain.0
            || onetdns_proto::alias::chain_end(&sub, &ans.answers).is_none()
        {
            return error_resp(request, ResponseCode::ServFail);
        }
        let answered = onetdns_proto::alias::answers_question(&sub, &ans.answers);
        answers.extend(ans.answers);
        let mut response = records_resp(request, answers);
        response.header.rcode = rcode;
        if !answered {
            response.authorities = ans.authorities;
        }
        response
    }
}

/// The aliases followed, then the denial of the name they end at.
fn alias_denied(
    request: &Message,
    end: &ApName,
    answers: Vec<ApRecord>,
    code: ResponseCode,
    ttl: u32,
) -> Message {
    let mut response = policy_negative_resp(request, end, code, ttl);
    response.answers = answers;
    response
}

/// How a block on a name hidden behind an alias applies to the original query.
pub(crate) enum CloakedBlock {
    Respond(BlockResponse),
    Drop,
}

/// The client's ECS option, shaped to echo back. RFC 7871 requires FAMILY, SOURCE PREFIX-LENGTH,
/// and ADDRESS to match the query. SCOPE is 0: this server asks upstream with a fixed configured
/// subnet, so every client gets the same answer, and a nonzero scope would make downstream caches
/// store it as specific to that subnet.
///
/// None when the first 4 bytes are missing or ADDRESS is not the length SOURCE PREFIX-LENGTH gives.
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

/// The NSEC or NSEC3 records that prove a wildcard answer, with their signatures. They are there
/// only for a client that set DO, which needs them to validate the answer.
fn is_denial_proof(record: &ApRecord) -> bool {
    let proves = |rtype: ApRt| matches!(rtype, ApRt::NSEC | ApRt::NSEC3);
    proves(record.rtype)
        || record.rtype == ApRt::RRSIG
            && matches!(&record.rdata, ApRData::Unknown(_, raw)
                if raw.len() >= 2 && proves(ApRt(u16::from_be_bytes([raw[0], raw[1]]))))
}

/// Sets RA and what the server adds to every response, or puts SERVFAIL in its place when EDNS
/// cannot hold that. A signed response is left as it is: the MAC covers the whole message and the
/// TSIG must stay last, so whoever signs one sets RA first.
pub(crate) fn postprocess(
    f: &NativeFeatures,
    msg: &mut Message,
    request: &Message,
    ctx: &RequestCtx,
) {
    if let Err(error) = extend(f, msg, request, ctx) {
        onetdns_core::error!(event = "dns.response_postprocess_failed", %error,
            "EDNS post-processing of the response failed; replacing it with SERVFAIL");
        *msg = error_resp(request, ResponseCode::ServFail);
    }
}

fn extend(
    f: &NativeFeatures,
    msg: &mut Message,
    request: &Message,
    ctx: &RequestCtx,
) -> Result<(), ProtoError> {
    if msg
        .additionals
        .last()
        .is_some_and(|record| record.rtype.0 == onetdns_dnssec::tsig::TSIG_TYPE)
    {
        return Ok(());
    }
    msg.header.recursion_available = f.recursion_available(msg.header.opcode);
    // Only a whole answer is cut down: an alias that ends in no data or a referral leaves the SOA
    // or NS the client needs.
    if f.minimal_responses
        && msg.header.rcode == ResponseCode::NoError.0
        && onetdns_proto::alias::answers_question(request, &msg.answers)
    {
        msg.authorities.retain(is_denial_proof);
        msg.additionals
            .retain(|r| r.rtype == onetdns_proto::RecordType::OPT);
    }
    if let Some(to) = f.tcp_keepalive_100ms {
        let tcp = matches!(ctx.transport, RtTransport::Do53Tcp | RtTransport::DoT);
        let asked = request
            .opt()
            .and_then(Edns::from_record)
            .map(|e| e.has_option(onetdns_proto::EDNS_TCP_KEEPALIVE))
            .unwrap_or(false);
        if tcp && asked {
            msg.set_tcp_keepalive(to)?;
        }
    }

    // RFC 7871: while ECS is in use, a response carries the option back exactly when the query had
    // one.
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
    // RFC 6891: no OPT in the request means none in the response. An OPT passed through from
    // upstream or recursion would send the client a buffer size this server never advertised and
    // someone else's DO bit.
    msg.additionals
        .retain(|r| r.rtype != onetdns_proto::RecordType::OPT);
    if let Some(e) = edns {
        msg.additionals.push(
            e.try_to_record()
                .expect("Response EDNS limited internally can always be encoded"),
        );
    }
    msg
}

/// `finalize` for an answer from upstream, whose own OPT may carry reason codes. They go on to the
/// client, unless one is so long that the options would pass what an OPT record holds.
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
    use onetdns_proto::ede_code as ec;
    match code {
        ec::OTHER => "recursion limit exceeded",
        ec::DNSSEC_BOGUS => "DNSSEC validation failed",
        ec::NO_REACHABLE_AUTHORITY => "no reachable authority",
        ec::NETWORK_ERROR => "network error",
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

pub(crate) fn answer_ips(answers: &[ApRecord]) -> impl Iterator<Item = IpAddr> + '_ {
    answers.iter().filter_map(|record| rdata_ip(&record.rdata))
}

pub(crate) fn rdata_in_nets(rd: &ApRData, nets: &[IpNet]) -> bool {
    rdata_ip(rd).is_some_and(|ip| nets.iter().any(|n| n.contains(&ip)))
}

/// TTL cap for synthesized answers, from the SOA in the authority section.
pub(crate) fn dns64_negative_ttl(response: &Message) -> Option<u32> {
    response.authorities.iter().find_map(|record| {
        if let ApRData::Soa(soa) = &record.rdata {
            Some(record.ttl.min(soa.minimum))
        } else {
            None
        }
    })
}

/// RFC 2181 gives an RRset one TTL, and synthesized AAAA records may join the ones the upstream
/// sent, so all take the lowest. The AAAA records of one answer share their owner.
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

/// Synthesizes IPv6 addresses from IPv4 ones, so IPv6-only networks can reach IPv4-only hosts.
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

/// Rebinding protection: an outside name pointing at an internal address would let a browser reach
/// the internal network with that name's origin. Returns whether anything was removed.
pub(crate) fn strip_private_records(message: &mut Message) -> bool {
    let before = message.answers.len() + message.authorities.len() + message.additionals.len();
    message
        .answers
        .retain(|record| !is_private_rdata(&record.rdata));
    message
        .authorities
        .retain(|record| !is_private_rdata(&record.rdata));
    message
        .additionals
        .retain(|record| !is_private_rdata(&record.rdata));
    before != message.answers.len() + message.authorities.len() + message.additionals.len()
}

/// Not reachable on the public internet.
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

/// Not reachable on the public internet.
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

pub(crate) fn normalize_recursive_response(response: &mut Message, request: &Message) {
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

pub(crate) fn has_negative_soa(response: &Message) -> bool {
    response
        .authorities
        .iter()
        .any(|record| record.rtype == ApRt::SOA)
}

pub(crate) fn has_alias_answer(response: &Message) -> bool {
    response
        .answers
        .iter()
        .any(|record| matches!(&record.rdata, ApRData::Cname(_) | ApRData::Dname(_)))
}

pub(crate) fn is_delegation_referral(response: &Message) -> bool {
    !response.header.authoritative
        && response.answers.is_empty()
        && response
            .authorities
            .iter()
            .any(|record| record.rtype == ApRt::NS)
}

fn rewrite_target_summary(target: &RewriteTarget) -> String {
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

/// Carries OPT back when the request had one. RFC 6891 requires that; without it the peer takes
/// this server as EDNS-unaware and drops to 512 bytes, so one format error shrinks the buffer for
/// every later query.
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

/// For a name that must not be asked outside, when nothing local answered. Same shape as a policy
/// block.
pub(crate) fn local_only_negative_response(request: &Message, qname: &ApName, ttl: u32) -> Message {
    policy_negative_resp(request, qname, ResponseCode::NXDomain, ttl)
}

thread_local! {
    // Every blocked answer carries these: built once per thread, each with its own refcount.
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

/// The SOA of a negative answer this server makes up. A client reads only its TTL and `minimum`
/// (RFC 2308), so every timer is `ttl`.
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

/// `block_resp` for a query the wire lane scanned, written straight from its bytes, with the OPT
/// `admit` builds and the EDE `reply` adds. The lane admits only queries whose response nothing
/// before the filter changes. `wire_lane_block_answers_match_the_normal_path` holds the two
/// paths to the same message.
pub(crate) fn write_block_wire(
    query: &ScannedQuery<'_>,
    recursion_desired: bool,
    recursion_available: bool,
    br: &BlockResponse,
    block_ttl: u32,
    edns_buffer: EdnsBuffer,
    out: &mut onetdns_proto::Writer,
) {
    const IN: [u8; 2] = 1u16.to_be_bytes();
    const QNAME_POINTER: [u8; 2] = 0xc00cu16.to_be_bytes();
    const EDE_TEXT: &[u8] = b"blocked by filter";
    let qtype = ApRt(query.qtype);
    let address: Option<IpAddr> = match (br, qtype) {
        (BlockResponse::ZeroIp, ApRt::A) => Some(Ipv4Addr::UNSPECIFIED.into()),
        (BlockResponse::ZeroIp, ApRt::AAAA) => Some(Ipv6Addr::UNSPECIFIED.into()),
        (BlockResponse::Custom { v4: Some(v4), .. }, ApRt::A) => Some((*v4).into()),
        (BlockResponse::Custom { v6: Some(v6), .. }, ApRt::AAAA) => Some((*v6).into()),
        _ => None,
    };
    let negative = match br {
        BlockResponse::NxDomain | BlockResponse::NoData => true,
        BlockResponse::Custom { .. } => address.is_none(),
        BlockResponse::Refused | BlockResponse::ZeroIp => false,
    };

    out.clear();
    let buf = &mut out.buf;
    buf.extend_from_slice(&query.id);
    buf.push(0x80 | u8::from(recursion_desired));
    buf.push(u8::from(recursion_available) << 7 | block_rcode(br, qtype).0 as u8);
    for count in [
        1,
        u16::from(address.is_some()),
        u16::from(negative),
        u16::from(query.edns.is_some()),
    ] {
        buf.extend_from_slice(&count.to_be_bytes());
    }
    buf.extend_from_slice(query.qname);
    buf.extend_from_slice(&query.qtype.to_be_bytes());
    buf.extend_from_slice(&IN);

    let record_head = |buf: &mut Vec<u8>, rtype: ApRt, rdlen: usize| {
        buf.extend_from_slice(&QNAME_POINTER);
        buf.extend_from_slice(&rtype.0.to_be_bytes());
        buf.extend_from_slice(&IN);
        buf.extend_from_slice(&block_ttl.to_be_bytes());
        buf.extend_from_slice(&(rdlen as u16).to_be_bytes());
    };
    match address {
        Some(IpAddr::V4(v4)) => {
            record_head(buf, ApRt::A, 4);
            buf.extend_from_slice(&v4.octets());
        }
        Some(IpAddr::V6(v6)) => {
            record_head(buf, ApRt::AAAA, 16);
            buf.extend_from_slice(&v6.octets());
        }
        None => {}
    }
    if negative {
        const MNAME: &[u8] = b"\x07blocked\x07invalid\x00";
        const RNAME_LABEL: &[u8] = b"\x0ahostmaster";
        record_head(buf, ApRt::SOA, MNAME.len() + RNAME_LABEL.len() + 2 + 20);
        let mname_at = buf.len() as u16;
        buf.extend_from_slice(MNAME);
        buf.extend_from_slice(RNAME_LABEL);
        buf.extend_from_slice(&(0xc000 | mname_at).to_be_bytes());
        for field in [1, block_ttl, block_ttl, block_ttl, block_ttl] {
            buf.extend_from_slice(&field.to_be_bytes());
        }
    }
    if let Some(edns) = &query.edns {
        buf.push(0);
        buf.extend_from_slice(&ApRt::OPT.0.to_be_bytes());
        buf.extend_from_slice(&edns_buffer.0.to_be_bytes());
        buf.extend_from_slice(&[0, 0, if edns.dnssec_ok { 0x80 } else { 0 }, 0]);
        buf.extend_from_slice(&(4 + 2 + EDE_TEXT.len() as u16).to_be_bytes());
        buf.extend_from_slice(&onetdns_proto::EDE_OPTION.to_be_bytes());
        buf.extend_from_slice(&(2 + EDE_TEXT.len() as u16).to_be_bytes());
        buf.extend_from_slice(&onetdns_proto::ede_code::BLOCKED.to_be_bytes());
        buf.extend_from_slice(EDE_TEXT);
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
