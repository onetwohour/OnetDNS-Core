//! CNAME and DNAME: following an alias and rewriting the name under a DNAME.

use onetdns_proto::alias::{next_alias, Alias};
use onetdns_proto::{DnsClass, Message, Name, RData, Record, RecordType};

use crate::response::{has_direct_qtype_answer, is_type_or_rrsig_over};

pub(crate) struct AliasHop {
    pub(crate) target: Name,
    pub(crate) owner: Name,
    pub(crate) atype: RecordType,

    pub(crate) records: Vec<Record>,
}

/// DNAME takes precedence over CNAME. An alias is followed whatever the rcode, as NXDOMAIN speaks
/// for the name the chain ends at.
pub(crate) fn alias_hop(resp: &Message, qname: &Name, qtype: RecordType) -> Option<AliasHop> {
    if let Some((dname_record, target, synthetic_cname)) = dname_rewrite(resp, qname) {
        let owner = dname_record.name.clone();
        let mut records = alias_rrset_records(resp, &owner, RecordType::DNAME);
        records.push(synthetic_cname);
        return Some(AliasHop {
            target,
            owner,
            atype: RecordType::DNAME,
            records,
        });
    }
    if has_direct_qtype_answer(resp, qname, qtype) {
        return None;
    }
    let target = cname_target(resp, qname)?;
    Some(AliasHop {
        target,
        owner: qname.clone(),
        atype: RecordType::CNAME,
        records: alias_rrset_records(resp, qname, RecordType::CNAME),
    })
}

/// Validation needs both.
pub(crate) fn alias_rrset_records(
    response: &Message,
    owner: &Name,
    alias_type: RecordType,
) -> Vec<Record> {
    response
        .answers
        .iter()
        .filter(|record| {
            record.name.eq_ignore_case(owner)
                && record.class == DnsClass::IN
                && is_type_or_rrsig_over(record, alias_type)
        })
        .cloned()
        .collect()
}

pub(crate) fn cname_target(resp: &Message, qname: &Name) -> Option<Name> {
    match next_alias(qname, DnsClass::IN, &resp.answers) {
        Ok(Some(Alias::Cname(target))) => Some(target.clone()),
        _ => None,
    }
}

/// The answers lead `owner` one way at most.
pub(crate) fn cname_owner_is_valid(resp: &Message, owner: &Name) -> bool {
    next_alias(owner, DnsClass::IN, &resp.answers).is_ok()
}

/// The DNAME over `qname`, the name it substitutes, and the CNAME a server synthesizes from it.
pub(crate) fn dname_rewrite(resp: &Message, qname: &Name) -> Option<(Record, Name, Record)> {
    let Ok(Some(Alias::Dname { record, target })) = next_alias(qname, DnsClass::IN, &resp.answers)
    else {
        return None;
    };
    let synthetic = Record::new(qname.clone(), record.ttl, RData::Cname(target.clone()));
    Some((record.clone(), target, synthetic))
}

#[cfg(test)]
#[path = "../tests/unit/alias.rs"]
mod tests;
