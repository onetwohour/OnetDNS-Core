//! CNAME and DNAME: following an alias and rewriting the name under a DNAME.

use onetdns_proto::{DnsClass, Message, Name, RData, Record, RecordType, ResponseCode};

use crate::response::has_direct_qtype_answer;

pub(crate) struct AliasHop {
    pub(crate) target: Name,
    pub(crate) owner: Name,
    pub(crate) atype: RecordType,

    pub(crate) records: Vec<Record>,
}

/// DNAME takes precedence over CNAME.
pub(crate) fn alias_hop(resp: &Message, qname: &Name, qtype: RecordType) -> Option<AliasHop> {
    if resp.header.rcode == ResponseCode::NXDomain.0 {
        return None;
    }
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
                && (record.rtype == alias_type
                    || record.rtype == RecordType::RRSIG
                        && onetdns_dnssec::Rrsig::from_record(record)
                            .is_some_and(|signature| signature.type_covered == alias_type.0))
        })
        .cloned()
        .collect()
}

/// Only when the owner is valid.
pub(crate) fn cname_target(resp: &Message, qname: &Name) -> Option<Name> {
    if !cname_owner_is_valid(resp, qname) {
        return None;
    }
    let mut target: Option<Name> = None;
    for record in &resp.answers {
        let RData::Cname(candidate) = &record.rdata else {
            continue;
        };
        if record.class != DnsClass::IN || !record.name.eq_ignore_case(qname) {
            continue;
        }
        if target
            .as_ref()
            .is_some_and(|current| !current.eq_ignore_case(candidate))
        {
            return None;
        }
        target = Some(candidate.clone());
    }
    target
}

/// Different CNAMEs at one owner are refused: which to follow would be undecided.
pub(crate) fn cname_owner_is_valid(resp: &Message, owner: &Name) -> bool {
    let has_cname = resp.answers.iter().any(|record| {
        record.class == DnsClass::IN
            && record.rtype == RecordType::CNAME
            && record.name.eq_ignore_case(owner)
    });
    if !has_cname {
        return true;
    }
    resp.answers.iter().all(|record| {
        record.class != DnsClass::IN
            || !record.name.eq_ignore_case(owner)
            || matches!(
                record.rtype,
                RecordType::CNAME | RecordType::RRSIG | RecordType::NSEC
            )
    })
}

/// The longest owner wins; a shorter one would skip a more specific rule.
pub(crate) fn dname_rewrite(resp: &Message, qname: &Name) -> Option<(Record, Name, Record)> {
    let mut best: Option<&Record> = None;
    for record in &resp.answers {
        if record.class != DnsClass::IN {
            continue;
        }
        let RData::Dname(_) = &record.rdata else {
            continue;
        };
        let owner_labels = record.name.num_labels();
        if qname.num_labels() <= owner_labels
            || !qname.suffix(owner_labels).eq_ignore_case(&record.name)
        {
            continue;
        }
        if best
            .as_ref()
            .is_none_or(|current| current.name.num_labels() < owner_labels)
        {
            best = Some(record);
        }
    }
    let record = best?;
    let RData::Dname(target_suffix) = &record.rdata else {
        return None;
    };
    if resp.answers.iter().any(|candidate| {
        candidate.class == DnsClass::IN
            && candidate.name.eq_ignore_case(&record.name)
            && matches!(
                &candidate.rdata,
                RData::Dname(other) if !other.eq_ignore_case(target_suffix)
            )
    }) {
        return None;
    }
    let prefix_len = qname.num_labels() - record.name.num_labels();
    let mut labels: Vec<Vec<u8>> = qname
        .labels()
        .take(prefix_len)
        .map(<[u8]>::to_vec)
        .collect();
    labels.extend(target_suffix.labels().map(<[u8]>::to_vec));
    let target = Name::from_labels(labels).ok()?;
    let synthetic = Record::new(qname.clone(), record.ttl, RData::Cname(target.clone()));
    Some((record.clone(), target, synthetic))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;

    use crate::response::{is_relevant_positive, response_usable_for_iteration};
    use crate::testing::{base, referral, spawn_server};
    use crate::Recursor;

    #[test]
    fn dname_covering_qname_wins_over_synthetic_cname() {
        let owner = Name::from_str("sub.test").unwrap();
        let qname = Name::from_str("a.sub.test").unwrap();
        let mut resp = Message::query(1, qname.clone(), RecordType::CNAME);
        resp.header.response = true;
        resp.header.authoritative = true;
        resp.answers.push(Record::new(
            owner.clone(),
            300,
            RData::Dname(Name::from_str("dst.example").unwrap()),
        ));
        resp.answers.push(Record::new(
            qname.clone(),
            300,
            RData::Cname(Name::from_str("a.dst.example").unwrap()),
        ));

        assert!(has_direct_qtype_answer(&resp, &qname, RecordType::CNAME));
        assert!(
            dname_rewrite(&resp, &qname).is_some(),
            "DNAME이 qname을 덮으면 별칭 경로(합성 CNAME보다 우선)를 타야 한다"
        );
    }

    #[test]
    fn dname_rewrite_uses_longest_matching_owner() {
        let qname = Name::from_str("www.deep.old.example").unwrap();
        let mut response = Message::default();
        response.answers.push(Record::new(
            Name::from_str("old.example").unwrap(),
            300,
            RData::Dname(Name::from_str("broad.example.net").unwrap()),
        ));
        response.answers.push(Record::new(
            Name::from_str("deep.old.example").unwrap(),
            120,
            RData::Dname(Name::from_str("specific.example.net").unwrap()),
        ));

        let (source, target, synthetic) = dname_rewrite(&response, &qname).expect("DNAME rewrite");
        assert_eq!(source.name.to_ascii_lower(), "deep.old.example");
        assert_eq!(target.to_ascii_lower(), "www.specific.example.net");
        assert_eq!(synthetic.ttl, 120);
        assert!(matches!(
            synthetic.rdata,
            RData::Cname(ref name) if name.to_ascii_lower() == "www.specific.example.net"
        ));
    }

    #[test]
    fn conflicting_alias_data_is_not_accepted_as_an_answer() {
        let qname = Name::from_str("www.example").unwrap();
        let zone = Name::from_str("example").unwrap();
        let query = Message::query(1, qname.clone(), RecordType::A);
        let mut response = query.clone();
        response.header.response = true;
        response.header.authoritative = true;
        response.answers.push(Record::new(
            qname.clone(),
            300,
            RData::Cname(Name::from_str("target.example").unwrap()),
        ));
        response.answers.push(Record::new(
            qname.clone(),
            300,
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        ));

        assert!(cname_target(&response, &qname).is_none());
        assert!(!is_relevant_positive(&response, &qname, RecordType::A));
        assert!(!response_usable_for_iteration(&response, &query, &zone));

        response.answers.clear();
        let owner = Name::from_str("example").unwrap();
        response.answers.push(Record::new(
            owner.clone(),
            300,
            RData::Dname(Name::from_str("one.example.net").unwrap()),
        ));
        response.answers.push(Record::new(
            owner,
            300,
            RData::Dname(Name::from_str("two.example.net").unwrap()),
        ));
        assert!(dname_rewrite(&response, &qname).is_none());
    }

    #[test]
    fn follows_cname_chain() {
        const PORT: u16 = 5389;
        let auth_ip = Ipv4Addr::new(127, 0, 0, 5);

        spawn_server("127.0.0.5", PORT, move |req| {
            let mut m = base(req);
            m.header.authoritative = true;
            let q = req.questions.first().unwrap();
            let qn = q.name.to_ascii_lower();
            if qn == "alias.test" {
                m.answers.push(Record::new(
                    q.name.clone(),
                    300,
                    RData::Cname(Name::from_str("real.test").unwrap()),
                ));
            } else if qn == "real.test" {
                m.answers.push(Record::new(
                    q.name.clone(),
                    300,
                    RData::A(Ipv4Addr::new(10, 0, 0, 7)),
                ));
            }
            m
        });

        spawn_server("127.0.0.4", PORT, move |req| {
            referral(req, "test", "ns.test", auth_ip)
        });

        let rec = Recursor::new(
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 4)),
                PORT,
            )],
            Duration::from_secs(2),
        )
        .with_port(PORT)
        .with_test_loopback();

        let resp = rec
            .resolve(&Name::from_str("alias.test").unwrap(), RecordType::A)
            .expect("CNAME 추적 성공");

        assert!(resp
            .answers
            .iter()
            .any(|r| matches!(r.rdata, RData::Cname(_))));
        assert!(resp
            .answers
            .iter()
            .any(|r| matches!(&r.rdata, RData::A(ip) if *ip == Ipv4Addr::new(10, 0, 0, 7))));
    }
}
