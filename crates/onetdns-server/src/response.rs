use std::net::{Ipv4Addr, Ipv6Addr};

use onetdns_core::{BlockResponse, FilterExplanation, FilterVerdict};
use onetdns_filter::{FilterClient, NameKey};
use onetdns_proto::{Message, Name, RData, Record, RecordType, ResponseCode};
use onetdns_resolver::answer::{answer_ips, base_response, error_resp, policy_negative_resp};

use crate::NativeServer;

impl NativeServer {
    /// Checking only the end would let a name slip through behind an alias.
    pub(crate) fn cname_uncloak<'e>(
        client: &FilterClient<'e, '_>,
        answers: &[Record],
    ) -> Option<FilterExplanation<'e>> {
        for record in answers {
            let RData::Cname(name) = &record.rdata else {
                continue;
            };
            let mut key = NameKey::default();
            let explained = client.verdict_with_rule(name, RecordType::CNAME, &mut key);
            explained.count_hit();
            if matches!(
                explained.verdict,
                FilterVerdict::Block(_) | FilterVerdict::Drop
            ) {
                return Some(client.explain(name, RecordType::CNAME));
            }
        }
        None
    }

    pub(crate) fn rpz_ip_check(
        client: &FilterClient,
        qname: &Name,
        answers: &[Record],
    ) -> Option<FilterVerdict> {
        client.rpz_ip_verdict(qname, answer_ips(answers)).cloned()
    }
}

pub(crate) fn dns64_negative_ttl(response: &Message) -> Option<u32> {
    response.authorities.iter().find_map(Record::negative_ttl)
}

/// RFC 2181: an RRset has one TTL.
pub(crate) fn share_aaaa_ttl(answers: &mut [Record]) {
    let aaaa = |record: &&mut Record| matches!(record.rdata, RData::Aaaa(_));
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
    answers: &[Record],
    prefix: &[u8; 16],
    ttl_cap: Option<u32>,
) -> Vec<Record> {
    answers
        .iter()
        .filter_map(|record| {
            if let RData::A(address) = &record.rdata {
                let mut v6 = *prefix;
                v6[12..16].copy_from_slice(&address.octets());
                let ttl = ttl_cap.map_or(record.ttl, |cap| record.ttl.min(cap));
                Some(Record::new(
                    record.name.clone(),
                    ttl,
                    RData::Aaaa(Ipv6Addr::from(v6)),
                ))
            } else {
                None
            }
        })
        .collect()
}

fn is_private_rdata(rd: &RData) -> bool {
    match rd {
        RData::A(address) => is_private_v4(*address),
        RData::Aaaa(address) => is_private_v6(*address),
        RData::Svcb { params, .. } | RData::Https { params, .. } => {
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

fn has_negative_soa(response: &Message) -> bool {
    response
        .authorities
        .iter()
        .any(|record| record.rtype == RecordType::SOA)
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
        .any(|record| matches!(&record.rdata, RData::Cname(_) | RData::Dname(_)))
}

fn is_delegation_referral(response: &Message) -> bool {
    !response.header.authoritative
        && response.answers.is_empty()
        && response
            .authorities
            .iter()
            .any(|record| record.rtype == RecordType::NS)
}

pub(crate) fn records_resp(request: &Message, answers: Vec<Record>) -> Message {
    let mut m = base_response(request);
    m.header.rcode = ResponseCode::NoError.0;
    m.answers = answers;
    m
}

pub fn rcode_str(code: ResponseCode) -> std::borrow::Cow<'static, str> {
    onetdns_control::querylog::rcode_name(code.0)
}

pub fn block_rcode(br: &BlockResponse, qtype: RecordType) -> ResponseCode {
    match br {
        BlockResponse::NxDomain => ResponseCode::NXDomain,
        BlockResponse::Refused => ResponseCode::Refused,
        BlockResponse::NoData | BlockResponse::ZeroIp => ResponseCode::NoError,
        BlockResponse::Custom { v4, v6 } => {
            let has = match qtype {
                RecordType::A => v4.is_some(),
                RecordType::AAAA => v6.is_some(),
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
    qname: &Name,
    qtype: RecordType,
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
    qname: &Name,
    qtype: RecordType,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
    block_ttl: u32,
) -> Vec<Record> {
    match qtype {
        RecordType::A => v4
            .map(|a| vec![Record::new(qname.clone(), block_ttl, RData::A(a))])
            .unwrap_or_default(),
        RecordType::AAAA => v6
            .map(|a| vec![Record::new(qname.clone(), block_ttl, RData::Aaaa(a))])
            .unwrap_or_default(),
        _ => vec![],
    }
}

#[cfg(test)]
#[path = "../tests/unit/response.rs"]
mod tests;
