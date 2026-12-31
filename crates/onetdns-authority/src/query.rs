use onetdns_proto::alias::MAX_ALIASES;
use onetdns_proto::name::parent_canonical_key;
use onetdns_proto::{Name, RData, Record, RecordType};

use super::layout::{stored_rrset, StoredRecord, WILDCARD_LABEL};
use super::Zone;

pub(super) enum Found<'a> {
    Records(&'a [StoredRecord]),
    Dname(&'a Record),
    Nothing,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AnyAnswer {
    Every,
    /// RFC 8482.
    Hinfo,
}

/// RFC 6604: the last step of the chain sets the rcode.
enum ChaseEnd {
    Answered(Vec<Record>),
    NoSuchName,
    NoData,
    Delegated(Name),
    OutOfZone,
    TooLong,
}

#[derive(Debug, Default, PartialEq)]
pub struct Response {
    pub rcode: u8,

    pub authoritative: bool,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
}

impl Zone {
    /// RFC 6672 and RFC 4592: the nearest existing name above decides alone.
    pub(super) fn find(&self, key: &[u8]) -> Found<'_> {
        if let Some(node) = self.node(key) {
            return Found::Records(node.records);
        }
        if self.flat {
            return Found::Nothing;
        }
        let mut above = key;
        let node = loop {
            let Some(parent) = parent_canonical_key(above) else {
                return Found::Nothing;
            };
            above = parent;
            if let Some(node) = self.node(above) {
                break node;
            }
        };
        if let Some(dname) = stored_rrset(node.records, RecordType::DNAME).first() {
            return dname
                .full(&self.others)
                .map_or(Found::Nothing, Found::Dname);
        }
        if !node.wildcard_below {
            return Found::Nothing;
        }
        let mut storage = [0u8; 255];
        let len = WILDCARD_LABEL.len() + above.len();
        let wildcard = storage.get_mut(..len).and_then(|wildcard| {
            let (label, parent) = wildcard.split_at_mut(WILDCARD_LABEL.len());
            label.copy_from_slice(&WILDCARD_LABEL);
            parent.copy_from_slice(above);
            self.node(wildcard)
        });
        wildcard.map_or(Found::Nothing, |node| Found::Records(node.records))
    }

    fn find_name(&self, name: &Name) -> Found<'_> {
        let mut key = [0u8; 255];
        name.canonical_key_into(&mut key)
            .map_or(Found::Nothing, |key| self.find(key))
    }

    fn negative(&self, rcode: u8) -> Response {
        Response {
            rcode,
            authoritative: true,
            authority: vec![self.negative_soa_record()],
            ..Default::default()
        }
    }

    /// RFC 2308: the lower of the SOA's TTL and its MINIMUM.
    fn negative_soa_record(&self) -> Record {
        Record::new(
            self.origin.clone(),
            self.soa_ttl.min(self.soa.minimum),
            RData::soa(self.soa.clone()),
        )
    }

    pub fn query(&self, qname: &Name, qtype: RecordType) -> Response {
        self.lookup(qname, qtype, AnyAnswer::Every)
    }

    pub fn query_minimal_any(&self, qname: &Name) -> Response {
        self.lookup(qname, RecordType::ANY, AnyAnswer::Hinfo)
    }

    fn lookup(&self, qname: &Name, qtype: RecordType, any: AnyAnswer) -> Response {
        if let Some(deleg) = self.delegation_for(qname) {
            if qname.eq_ignore_case(&deleg)
                && matches!(
                    qtype,
                    RecordType::DS | RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3
                )
            {
                let recs = self.owner(&deleg).unwrap_or_default();
                return self.answer_at(qname, qtype, recs, any);
            }
            return self.referral(deleg);
        }

        match self.find_name(qname) {
            Found::Records(recs) => self.answer_at(qname, qtype, recs, any),
            Found::Dname(dname) => self.through_dname(qname, qtype, dname),
            Found::Nothing => self.negative(3),
        }
    }

    /// What a zone has below its highest cut is glue, even another NS.
    fn delegation_for(&self, qname: &Name) -> Option<Name> {
        if !self.has_delegations {
            return None;
        }
        let on = self.origin.num_labels();
        let mut storage = [0u8; 255];
        let mut key = qname.canonical_key_into(&mut storage)?;
        let mut labels = qname.num_labels();
        let mut delegation = None;

        while labels > on {
            if self
                .node(key)
                .is_some_and(|node| !stored_rrset(node.records, RecordType::NS).is_empty())
            {
                delegation = Some(labels);
            }
            key = parent_canonical_key(key)?;
            labels -= 1;
        }
        delegation.map(|labels| qname.suffix(labels))
    }

    fn referral(&self, deleg: Name) -> Response {
        let recs = self.owner(&deleg).unwrap_or_default();
        let ns = self.of_type(recs, RecordType::NS, &deleg);
        let ds = self.of_type(recs, RecordType::DS, &deleg);
        let mut additional = Vec::new();
        for r in &ns {
            if let RData::Ns(target) = &r.rdata {
                additional.extend(self.glue(target));
            }
        }
        let mut authority = ns;
        authority.extend(ds);
        Response {
            rcode: 0,
            authoritative: false,
            authority,
            additional,
            ..Default::default()
        }
    }

    fn answer_at(
        &self,
        qname: &Name,
        qtype: RecordType,
        recs: &[StoredRecord],
        any: AnyAnswer,
    ) -> Response {
        if qtype == RecordType::ANY && !recs.is_empty() {
            let answers =
                if any == AnyAnswer::Hinfo && stored_rrset(recs, RecordType::CNAME).is_empty() {
                    vec![Record::rfc8482_hinfo(qname.clone())]
                } else {
                    recs.iter()
                        .filter_map(|record| self.at_name(record, qname))
                        .collect()
                };
            return Response {
                rcode: 0,
                authoritative: true,
                answers,
                ..Default::default()
            };
        }
        let exact = self.of_type(recs, qtype, qname);
        if !exact.is_empty() {
            let additional = self.target_glue(&exact);
            return Response {
                rcode: 0,
                authoritative: true,
                answers: exact,
                additional,
                ..Default::default()
            };
        }

        if qtype != RecordType::CNAME {
            let cnames = self.of_type(recs, RecordType::CNAME, qname);
            if let Some(cn) = cnames.first() {
                if let RData::Cname(target) = &cn.rdata {
                    let mut answers = vec![cn.clone()];
                    let end = self.chase_cname(target, qtype, &mut answers);
                    return self.cname_response(answers, end);
                }
            }
        }

        self.negative(0)
    }

    /// RFC 1034: a CNAME restarts the lookup at its target.
    fn chase_cname(&self, target: &Name, qtype: RecordType, answers: &mut Vec<Record>) -> ChaseEnd {
        let mut cur = target.clone();
        for followed in 1..=MAX_ALIASES {
            let last = followed == MAX_ALIASES;
            if !self.contains(&cur) {
                return ChaseEnd::OutOfZone;
            }
            if let Some(deleg) = self.delegation_for(&cur) {
                return ChaseEnd::Delegated(deleg);
            }
            let recs = match self.find_name(&cur) {
                Found::Records(recs) => recs,
                Found::Dname(_) if last => break,
                Found::Dname(dname) => match follow_dname(&cur, dname, answers) {
                    Some(target) => {
                        cur = target;
                        continue;
                    }
                    None => return ChaseEnd::TooLong,
                },
                Found::Nothing => return ChaseEnd::NoSuchName,
            };
            let exact = self.of_type(recs, qtype, &cur);
            if !exact.is_empty() {
                let additional = self.target_glue(&exact);
                answers.extend(exact);
                return ChaseEnd::Answered(additional);
            }
            let cnames = self.of_type(recs, RecordType::CNAME, &cur);
            match cnames.first().map(|r| &r.rdata) {
                Some(RData::Cname(_)) if last => break,
                Some(RData::Cname(next)) => {
                    answers.push(cnames[0].clone());
                    cur = next.clone();
                }
                _ => return ChaseEnd::NoData,
            }
        }
        ChaseEnd::OutOfZone
    }

    fn cname_response(&self, answers: Vec<Record>, end: ChaseEnd) -> Response {
        let (rcode, authority, additional) = match end {
            ChaseEnd::Answered(additional) => (0, Vec::new(), additional),
            ChaseEnd::NoSuchName => (3, vec![self.negative_soa_record()], Vec::new()),
            ChaseEnd::NoData => (0, vec![self.negative_soa_record()], Vec::new()),
            ChaseEnd::Delegated(deleg) => {
                let referral = self.referral(deleg);
                (0, referral.authority, referral.additional)
            }
            ChaseEnd::OutOfZone => (0, Vec::new(), Vec::new()),
            ChaseEnd::TooLong => (6, Vec::new(), Vec::new()),
        };
        Response {
            rcode,
            authoritative: true,
            answers,
            authority,
            additional,
        }
    }

    fn through_dname(&self, qname: &Name, qtype: RecordType, dname: &Record) -> Response {
        let mut answers = Vec::new();
        let end = match follow_dname(qname, dname, &mut answers) {
            Some(_) if qtype == RecordType::CNAME => ChaseEnd::Answered(Vec::new()),
            Some(target) => self.chase_cname(&target, qtype, &mut answers),
            None => ChaseEnd::TooLong,
        };
        self.cname_response(answers, end)
    }

    /// A root SVCB target means the record's own owner.
    fn target_glue(&self, recs: &[Record]) -> Vec<Record> {
        let mut out = Vec::new();
        let mut seen_targets = std::collections::HashSet::new();
        for r in recs {
            let (target, binding_type) = match &r.rdata {
                RData::Ns(n) | RData::Mx { exchange: n, .. } => (Some(n), None),
                RData::Srv { target, .. } => (Some(target), None),
                RData::Svcb { target, .. } | RData::Https { target, .. } => (
                    Some(if target.is_root() { &r.name } else { target }),
                    Some(r.rtype),
                ),
                _ => (None, None),
            };
            if let Some(t) = target {
                let target_key = (t.canonical_key(), binding_type.map(|rtype| rtype.0));
                if !seen_targets.insert(target_key) {
                    continue;
                }
                if self.delegation_for(t).is_none() {
                    out.extend(self.glue(t));
                    if !t.eq_ignore_case(&r.name) {
                        if let Some(records) = self.owner(t) {
                            if let Some(rtype) = binding_type {
                                out.extend(self.of_type(records, rtype, t));
                            }
                        }
                    }
                }
            }
        }
        out
    }

    fn glue(&self, name: &Name) -> Vec<Record> {
        let mut out = Vec::new();
        if let Some(recs) = self.owner(name) {
            out.extend(self.of_type(recs, RecordType::A, name));
            out.extend(self.of_type(recs, RecordType::AAAA, name));
        }
        out
    }
}

fn follow_dname(name: &Name, dname: &Record, answers: &mut Vec<Record>) -> Option<Name> {
    answers.push(dname.clone());
    let RData::Dname(suffix) = &dname.rdata else {
        return None;
    };
    let target = name.replace_suffix(dname.name.num_labels(), suffix)?;
    let cname = RData::Cname(target.clone());
    answers.push(Record::new(name.clone(), dname.ttl, cname));
    Some(target)
}

#[cfg(test)]
#[path = "../tests/unit/query.rs"]
mod tests;
