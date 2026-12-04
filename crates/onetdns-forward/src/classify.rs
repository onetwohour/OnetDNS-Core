//! Whether a response ends the query or another upstream should be asked, and counts of the
//! responses that did not.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};

use onetdns_proto::{Message, Name, RData, RecordType, ResponseCode};

use crate::upstream::{Endpoint, Upstream};

/// Decides whether a response becomes the answer or other upstreams are tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum RespClass {
    /// Actually answers the question; the only class counted as success.
    Final,

    Retryable,

    /// Formally successful but with no answer: NXDOMAIN without a proving SOA, NOERROR without
    /// records for the name asked. Taking it would cache a false "does not exist".
    Incomplete,
}

/// NXDOMAIN is final only with a proving SOA; a negative answer without one cannot be cached, so it
/// is Incomplete.
pub(crate) fn response_class(request: &Message, resp: &Message) -> RespClass {
    let rcode = resp.header.rcode;
    if rcode == ResponseCode::NXDomain.0 {
        return if !has_requested_answer(request, resp) && has_negative_soa(request, resp) {
            RespClass::Final
        } else {
            RespClass::Incomplete
        };
    }
    if rcode == ResponseCode::YXDomain.0 {
        return RespClass::Final;
    }
    if rcode != ResponseCode::NoError.0 {
        return RespClass::Retryable;
    }
    if has_requested_answer(request, resp) || has_negative_soa(request, resp) {
        RespClass::Final
    } else {
        RespClass::Incomplete
    }
}

static NON_FINAL_COUNTS: OnceLock<Mutex<HashMap<(Endpoint, RespClass), u64>>> = OnceLock::new();
/// Bounds memory however many servers send such responses.
const MAX_NON_FINAL_COUNTERS: usize = 1024;

fn increment_non_final_count(
    counts: &mut HashMap<(Endpoint, RespClass), u64>,
    key: (Endpoint, RespClass),
) -> u64 {
    if !counts.contains_key(&key) && counts.len() >= MAX_NON_FINAL_COUNTERS {
        if let Some(victim) = counts.keys().next().cloned() {
            counts.remove(&victim);
        }
    }
    let count = counts.entry(key).or_insert(0);
    *count = count.saturating_add(1);
    *count
}

/// Counters are bounded and logging is rate-limited, so an upstream that keeps sending incomplete
/// answers does not turn the log into load.
pub(crate) fn observe_non_final(
    upstream: &Upstream,
    class: RespClass,
    request: &Message,
    response: &Message,
) {
    let count = {
        let mut counts = NON_FINAL_COUNTS
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        increment_non_final_count(&mut counts, (upstream.endpoint.clone(), class))
    };
    if count == 1 || count.is_power_of_two() {
        let (qname, qtype) = request
            .questions
            .first()
            .map(|question| {
                (
                    question.name.to_ascii_lower(),
                    format!("{:?}", question.qtype),
                )
            })
            .unwrap_or_else(|| ("-".to_string(), "-".to_string()));
        onetdns_core::warn!(event = "forward.upstream_response_anomaly",
            upstream = %upstream.endpoint,
            transport = ?upstream.transport,
            response_class = ?class,
            rcode = response.header.rcode,
            answers = response.answers.len(),
            authorities = response.authorities.len(),
            qname = %qname,
            qtype = %qtype,
            count = count,
            "Upstream DNS server returned a message that is not a final response"
        );
    }
}

pub(crate) fn keep_best(best: &mut Option<(RespClass, Message)>, cls: RespClass, resp: Message) {
    let replace = match best {
        None => true,
        Some((RespClass::Incomplete, _)) => cls == RespClass::Retryable,
        _ => false,
    };
    if replace {
        *best = Some((cls, resp));
    }
}

/// Whether the proving SOA comes from an ancestor zone of the query name. Without this check, a
/// response with any SOA attached would prove a name absent, letting an attacker plant negative
/// answers for arbitrary names in the cache.
fn has_negative_soa(request: &Message, resp: &Message) -> bool {
    let Some(question) = request.questions.first() else {
        return false;
    };
    let Some(terminal) = terminal_answer_name(question, &resp.answers) else {
        return false;
    };
    resp.authorities.iter().any(|record| {
        record.class == question.qclass
            && record.rtype == RecordType::SOA
            && record.name.num_labels() <= terminal.num_labels()
            && terminal
                .suffix(record.name.num_labels())
                .eq_ignore_case(&record.name)
    })
}

/// Follows the CNAME/DNAME chain and checks the final name has records; without following it,
/// normal alias answers would be judged incomplete.
fn has_requested_answer(req: &Message, resp: &Message) -> bool {
    let Some(question) = req.questions.first() else {
        return false;
    };
    if question.qtype == RecordType::ANY {
        return cname_target_at(&question.name, question.qclass, &resp.answers).is_ok()
            && resp.answers.iter().any(|record| {
                record.class == question.qclass && record.name.eq_ignore_case(&question.name)
            });
    }

    let mut current = question.name.clone();
    let mut seen = HashSet::<Vec<u8>>::new();
    for _ in 0..16 {
        let cname = match cname_target_at(&current, question.qclass, &resp.answers) {
            Ok(target) => target,
            Err(()) => return false,
        };
        if resp.answers.iter().any(|record| {
            record.class == question.qclass
                && record.name.eq_ignore_case(&current)
                && record.rtype == question.qtype
        }) {
            return true;
        }
        if !seen.insert(current.canonical_key()) {
            return false;
        }
        let target = cname.or_else(|| dname_target(&current, question.qclass, &resp.answers));
        let Some(target) = target else {
            return false;
        };
        current = target;
    }
    false
}

pub(crate) fn cname_target_at(
    owner: &Name,
    qclass: onetdns_proto::DnsClass,
    answers: &[onetdns_proto::Record],
) -> Result<Option<Name>, ()> {
    let mut target: Option<Name> = None;
    for record in answers {
        if record.class != qclass || !record.name.eq_ignore_case(owner) {
            continue;
        }
        if let RData::Cname(candidate) = &record.rdata {
            if target
                .as_ref()
                .is_some_and(|current| !current.eq_ignore_case(candidate))
            {
                return Err(());
            }
            target = Some(candidate.clone());
        }
    }
    if target.is_some()
        && answers.iter().any(|record| {
            record.class == qclass
                && record.name.eq_ignore_case(owner)
                && !matches!(
                    record.rtype,
                    RecordType::CNAME | RecordType::RRSIG | RecordType::NSEC
                )
        })
    {
        return Err(());
    }
    Ok(target)
}

fn dname_target(
    current: &Name,
    qclass: onetdns_proto::DnsClass,
    answers: &[onetdns_proto::Record],
) -> Option<Name> {
    let record = answers
        .iter()
        .filter(|record| {
            record.class == qclass
                && matches!(&record.rdata, RData::Dname(_))
                && current.num_labels() > record.name.num_labels()
                && current
                    .suffix(record.name.num_labels())
                    .eq_ignore_case(&record.name)
        })
        .max_by_key(|record| record.name.num_labels())?;
    let RData::Dname(target_suffix) = &record.rdata else {
        return None;
    };
    if answers.iter().any(|candidate| {
        candidate.class == qclass
            && candidate.name.eq_ignore_case(&record.name)
            && matches!(
                &candidate.rdata,
                RData::Dname(other) if !other.eq_ignore_case(target_suffix)
            )
    }) {
        return None;
    }
    let prefix_len = current.num_labels() - record.name.num_labels();
    let mut labels: Vec<Vec<u8>> = current
        .labels()
        .take(prefix_len)
        .map(<[u8]>::to_vec)
        .collect();
    labels.extend(target_suffix.labels().map(<[u8]>::to_vec));
    Name::from_labels(labels).ok()
}

/// The chain length is capped; two CNAMEs pointing at each other would loop forever.
fn terminal_answer_name(
    question: &onetdns_proto::Question,
    answers: &[onetdns_proto::Record],
) -> Option<Name> {
    let mut current = question.name.clone();
    let mut seen = HashSet::new();
    for _ in 0..16 {
        if !seen.insert(current.canonical_key()) {
            return None;
        }
        let next = match cname_target_at(&current, question.qclass, answers) {
            Ok(Some(target)) => Some(target),
            Ok(None) => dname_target(&current, question.qclass, answers),
            Err(()) => return None,
        };
        match next {
            Some(next) => current = next,
            None => return Some(current),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};

    use onetdns_proto::Record;

    use crate::testing::query;

    #[test]
    fn non_final_observation_counters_stay_bounded() {
        let mut counts = HashMap::new();
        for port in 1..=MAX_NON_FINAL_COUNTERS as u16 {
            increment_non_final_count(
                &mut counts,
                (
                    Endpoint::Direct(SocketAddr::from(([192, 0, 2, 1], port))),
                    RespClass::Retryable,
                ),
            );
        }
        assert_eq!(counts.len(), MAX_NON_FINAL_COUNTERS);
        let new_key = (
            Endpoint::Direct(SocketAddr::from(([192, 0, 2, 2], 53))),
            RespClass::Incomplete,
        );
        assert_eq!(increment_non_final_count(&mut counts, new_key.clone()), 1);
        assert_eq!(counts.len(), MAX_NON_FINAL_COUNTERS);
        assert_eq!(increment_non_final_count(&mut counts, new_key), 2);
    }

    #[test]
    fn final_response_requires_relevant_class_and_negative_soa() {
        let request = query("host.example");
        let question = request.questions[0].clone();
        let mut response = Message::default();
        response.header.response = true;
        response.questions = request.questions.clone();

        let mut wrong_class = Record::new(
            question.name.clone(),
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        );
        wrong_class.class = onetdns_proto::DnsClass(3);
        response.answers.push(wrong_class);
        assert_eq!(response_class(&request, &response), RespClass::Incomplete);

        response.answers.clear();
        response.header.rcode = ResponseCode::NXDomain.0;
        assert_eq!(response_class(&request, &response), RespClass::Incomplete);

        response.authorities.push(Record::new(
            Name::from_str("attacker.invalid").unwrap(),
            60,
            RData::soa(onetdns_proto::Soa {
                mname: Name::from_str("ns.attacker.invalid").unwrap(),
                rname: Name::from_str("hostmaster.attacker.invalid").unwrap(),
                serial: 1,
                refresh: 60,
                retry: 60,
                expire: 3600,
                minimum: 60,
            }),
        ));
        assert_eq!(response_class(&request, &response), RespClass::Incomplete);

        response.authorities.clear();
        response.authorities.push(Record::new(
            Name::from_str("example").unwrap(),
            60,
            RData::soa(onetdns_proto::Soa {
                mname: Name::from_str("ns.example").unwrap(),
                rname: Name::from_str("hostmaster.example").unwrap(),
                serial: 1,
                refresh: 60,
                retry: 60,
                expire: 3600,
                minimum: 60,
            }),
        ));
        assert_eq!(response_class(&request, &response), RespClass::Final);

        response.answers.push(Record::new(
            question.name,
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, 2)),
        ));
        assert_eq!(response_class(&request, &response), RespClass::Incomplete);
    }

    #[test]
    fn yxdomain_is_final_not_retryable() {
        let request = Message::query(1, Name::from_str("host.example").unwrap(), RecordType::A);
        let mut response = request.clone();
        response.header.response = true;
        response.header.rcode = ResponseCode::YXDomain.0;
        assert_eq!(response_class(&request, &response), RespClass::Final);
    }

    #[test]
    fn final_response_rejects_unrelated_any_and_conflicting_cname_data() {
        let mut any_request =
            Message::query(1, Name::from_str("host.example").unwrap(), RecordType::ANY);
        let mut response = any_request.clone();
        response.header.response = true;
        response.answers.push(Record::new(
            Name::from_str("attacker.invalid").unwrap(),
            300,
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        ));
        assert_eq!(
            response_class(&any_request, &response),
            RespClass::Incomplete
        );

        response.answers.clear();
        response.answers.push(Record::new(
            any_request.questions[0].name.clone(),
            300,
            RData::A(Ipv4Addr::new(192, 0, 2, 2)),
        ));
        assert_eq!(response_class(&any_request, &response), RespClass::Final);

        any_request.questions[0].qtype = RecordType::A;
        response.questions = any_request.questions.clone();
        response.answers.push(Record::new(
            any_request.questions[0].name.clone(),
            300,
            RData::Cname(Name::from_str("target.example").unwrap()),
        ));
        assert_eq!(
            response_class(&any_request, &response),
            RespClass::Incomplete
        );
    }
}
