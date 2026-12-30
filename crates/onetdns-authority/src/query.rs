//! How one zone answers a query: referrals, CNAME and DNAME chains, wildcards and negative
//! answers.

use onetdns_proto::alias::MAX_ALIASES;
use onetdns_proto::name::parent_canonical_key;
use onetdns_proto::{Name, RData, Record, RecordType};

use super::layout::{stored_rrset, StoredRecord, NAME_EXISTS};
use super::Zone;

/// How ANY is answered at a name with data.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AnyAnswer {
    Every,
    /// RFC 8482's synthesized HINFO in place of the records, unless the name holds a CNAME, which
    /// must be answered.
    Hinfo,
}

/// Where an in-zone CNAME chase stopped. Each ending answers differently: RFC 6604 sets the rcode
/// from the last step of the chain, so absence and NODATA cannot merge, and both need a negative
/// SOA to be cached.
enum ChaseEnd {
    /// Found the requested type, with records for the additional section.
    Answered(Vec<Record>),
    NoSuchName,
    NoData,
    Delegated(Name),
    /// The client continues resolution.
    OutOfZone,
    /// A DNAME rewrote the name past 255 octets: YXDOMAIN.
    TooLong,
}

/// The layer above turns this into a DNS message.
#[derive(Debug, Default, PartialEq)]
pub struct Response {
    pub rcode: u8,

    /// Off for referrals.
    pub authoritative: bool,
    pub answers: Vec<Record>,
    /// SOA for negative answers, NS for referrals.
    pub authority: Vec<Record>,
    /// Glue addresses.
    pub additional: Vec<Record>,
}

impl Zone {
    /// The TTL is the smaller of the SOA's TTL and its minimum field, which sets how long the
    /// negative answer is cached; it must not be cached longer.
    fn negative_soa_record(&self) -> Record {
        Record::new(
            self.origin.clone(),
            self.soa_ttl.min(self.soa.minimum),
            RData::soa(self.soa.clone()),
        )
    }

    /// Checks in order: delegation, exact owner, DNAME, wildcard, then absence. Checking delegation
    /// later would make this server answer names in a child zone itself. Referrals have the
    /// authoritative bit off.
    pub fn query(&self, qname: &Name, qtype: RecordType) -> Response {
        self.lookup(qname, qtype, AnyAnswer::Every)
    }

    /// ANY as RFC 8482 lets a server shorten it: a name with data but no CNAME gets a synthesized
    /// HINFO instead of its records, so the work does not grow with them. Every other answer is the
    /// one `query` gives ANY, which keeps the rcode and the negative SOA.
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

        if let Some(recs) = self.owner(qname) {
            return self.answer_at(qname, qtype, recs, any);
        }

        if let Some(resp) = self.dname(qname, qtype) {
            return resp;
        }

        if self.node_exists(qname) {
            return Response {
                rcode: 0,
                authoritative: true,
                authority: vec![self.negative_soa_record()],
                ..Default::default()
            };
        }

        if let Some(resp) = self.wildcard(qname, qtype, any) {
            return resp;
        }

        Response {
            rcode: 3,
            authoritative: true,
            authority: vec![self.negative_soa_record()],
            ..Default::default()
        }
    }

    /// Deepest delegation point above the name, looking only below the apex, whose NS belongs to
    /// the zone itself. The deepest one is the right child in multi-level delegation.
    fn delegation_for(&self, qname: &Name) -> Option<Name> {
        if !self.has_delegations {
            return None;
        }
        let on = self.origin.num_labels();
        let qn = qname.num_labels();
        let mut storage = [0u8; 255];
        let mut key = qname.canonical_key_into(&mut storage)?;
        let mut labels = qn;
        let mut delegation = None;

        while labels > on {
            if self
                .records_for_key(key)
                .is_some_and(|records| records.iter().any(|r| r.rtype() == RecordType::NS))
            {
                delegation = Some(labels);
            }
            key = parent_canonical_key(key)?;
            labels -= 1;
        }
        delegation.map(|labels| qname.suffix(labels))
    }

    /// Authoritative bit off: the data belongs to the child zone, not this server. DS goes along
    /// when present, so the client can validate the child's signatures.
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

    /// Response for an existing name: the exact type if present; otherwise a CNAME, unless the
    /// query is for CNAME, where the CNAME itself is the answer; otherwise NODATA, never NXDOMAIN,
    /// since the name exists.
    fn answer_at(
        &self,
        qname: &Name,
        qtype: RecordType,
        recs: &[StoredRecord],
        any: AnyAnswer,
    ) -> Response {
        if qtype == RecordType::ANY {
            let answers =
                if any == AnyAnswer::Hinfo && stored_rrset(recs, RecordType::CNAME).is_empty() {
                    vec![Record::rfc8482_hinfo(qname.clone())]
                } else {
                    recs.iter()
                        .filter_map(|record| {
                            record.materialize(qname, &self.aaaa_arena, &self.other_arena)
                        })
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

        Response {
            rcode: 0,
            authoritative: true,
            authority: vec![self.negative_soa_record()],
            ..Default::default()
        }
    }

    /// Follows the alias chain within the zone from `target`, where the caller's alias led.
    /// RFC 1034 restarts resolution at the new name on a CNAME, so empty non-terminals and
    /// wildcards follow the same rules as real names. A resolver follows [`MAX_ALIASES`] in one
    /// answer, so the chase stops before one more, which also ends a loop. Each step is appended
    /// to `answers`; the caller sets rcode and authority from the returned end.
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
            let recs = match self.owner(&cur) {
                Some(recs) => recs,
                // A DNAME above leaves no name below it, as for the query name (RFC 6672).
                None => match self.dname_above(&cur) {
                    Some(_) if last => break,
                    Some(dname) => match follow_dname(&cur, dname, answers) {
                        Ok(target) => {
                            cur = target;
                            continue;
                        }
                        Err(end) => return end,
                    },
                    None if self.node_exists(&cur) => return ChaseEnd::NoData,
                    None => match self.wildcard_records(&cur) {
                        Some(recs) => recs,
                        None => return ChaseEnd::NoSuchName,
                    },
                },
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

    /// Records of the wildcard owner covering the name, unmodified; the caller stamps the query
    /// name as owner.
    fn wildcard_records(&self, qname: &Name) -> Option<&[StoredRecord]> {
        let closest = self.closest_encloser(qname)?;
        if closest.eq_ignore_case(qname) {
            return None;
        }
        let source = prepend_wildcard(&closest);
        let mut key = [0u8; 255];
        self.records_for_key(source.canonical_key_into(&mut key)?)
    }

    /// RFC 6604 requires the rcode to come from the final query cycle, so CNAMEs already in
    /// `answers` stay and only the last cycle's outcome sets rcode and authority.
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

    /// Answers through a DNAME at an ancestor, with the CNAME it synthesizes.
    fn dname(&self, qname: &Name, qtype: RecordType) -> Option<Response> {
        let mut answers = Vec::new();
        let target = match follow_dname(qname, self.dname_above(qname)?, &mut answers) {
            Ok(target) => target,
            Err(end) => return Some(self.cname_response(answers, end)),
        };
        if qtype == RecordType::CNAME {
            return Some(self.cname_response(answers, ChaseEnd::Answered(Vec::new())));
        }
        let end = self.chase_cname(&target, qtype, &mut answers);
        Some(self.cname_response(answers, end))
    }

    /// The DNAME at the nearest ancestor of `name` in the zone, and `name` rewritten through it:
    /// the leading labels kept and the rest replaced with its target, or none past 255 octets.
    fn dname_above(&self, name: &Name) -> Option<(&Record, Option<Name>)> {
        let origin_labels = self.origin.num_labels();
        let mut labels = name.num_labels();
        let mut storage = [0u8; 255];
        let mut key = name.canonical_key_into(&mut storage)?;
        while labels > origin_labels {
            key = parent_canonical_key(key)?;
            labels -= 1;
            let Some(record) = self.records_for_key(key).and_then(|owner_records| {
                owner_records.iter().find_map(|record| {
                    (record.rtype() == RecordType::DNAME)
                        .then(|| record.full(&self.other_arena))
                        .flatten()
                })
            }) else {
                continue;
            };
            let RData::Dname(target_suffix) = &record.rdata else {
                continue;
            };
            let target = name.replace_suffix(labels, target_suffix);
            return Some((record, target));
        }
        None
    }

    /// No wildcard applies when the closest encloser is the query name itself: that name exists and
    /// wins over the wildcard. Synthesized records get the query name as owner, not the asterisk.
    fn wildcard(&self, qname: &Name, qtype: RecordType, any: AnyAnswer) -> Option<Response> {
        let closest = self.closest_encloser(qname)?;
        if closest.eq_ignore_case(qname) {
            return None;
        }
        let source = prepend_wildcard(&closest);
        let mut key = [0u8; 255];
        let recs = self.records_for_key(source.canonical_key_into(&mut key)?)?;
        let resp = self.answer_at(qname, qtype, recs, any);
        Some(synthesize_owner(resp, qname, &source))
    }

    /// Longest ancestor that exists in the zone, counting empty non-terminals: a name with children
    /// exists.
    fn closest_encloser(&self, qname: &Name) -> Option<Name> {
        let origin_labels = self.origin.num_labels();
        let mut labels = qname.num_labels();
        let mut storage = [0u8; 255];
        let mut key = qname.canonical_key_into(&mut storage)?;
        loop {
            if self.records.contains_key(key) || self.name_flag(key) & NAME_EXISTS != 0 {
                return Some(qname.suffix(labels));
            }
            if labels == origin_labels {
                break;
            }
            key = parent_canonical_key(key)?;
            labels -= 1;
        }
        None
    }

    /// Empty non-terminals count as existing.
    fn node_exists(&self, name: &Name) -> bool {
        let mut key = [0u8; 255];
        name.canonical_key_into(&mut key).is_some_and(|key| {
            self.records.contains_key(key) || self.name_flag(key) & NAME_EXISTS != 0
        })
    }

    /// Addresses of names the answer points at (NS, MX, SRV, SVCB, HTTPS) go in the additional
    /// section, each target once. A root SVCB target means the record's own owner name.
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

    /// Only for names in this zone.
    fn glue(&self, name: &Name) -> Vec<Record> {
        let mut out = Vec::new();
        if let Some(recs) = self.owner(name) {
            out.extend(self.of_type(recs, RecordType::A, name));
            out.extend(self.of_type(recs, RecordType::AAAA, name));
        }
        out
    }
}

/// Cannot exceed the length limit, since the parent is already a name in the zone.
fn prepend_wildcard(parent: &Name) -> Name {
    let mut labels = Vec::with_capacity(parent.labels().len() + 1);
    labels.push(b"*".to_vec());
    labels.extend(parent.labels().map(<[u8]>::to_vec));
    Name::from_labels(labels).expect("The wildcard name is valid")
}

/// Appends `dname` and the CNAME it synthesizes for `name`, and gives the rewritten name. A name
/// rewritten past 255 octets is YXDOMAIN; truncating it would send the client on to the wrong name.
fn follow_dname(
    name: &Name,
    (dname, target): (&Record, Option<Name>),
    answers: &mut Vec<Record>,
) -> Result<Name, ChaseEnd> {
    let Some(target) = target else {
        answers.push(dname.clone());
        return Err(ChaseEnd::TooLong);
    };
    let cname = Record::new(name.clone(), dname.ttl, RData::Cname(target.clone()));
    answers.extend([dname.clone(), cname]);
    Ok(target)
}

/// Rewrites only the answer section; records of other names added while chasing a CNAME stay as
/// they are.
fn synthesize_owner(mut resp: Response, qname: &Name, wildcard_source: &Name) -> Response {
    for record in &mut resp.answers {
        if record.name.eq_ignore_case(wildcard_source) {
            record.name = qname.clone();
        }
    }
    resp
}

#[cfg(test)]
#[path = "../tests/unit/query.rs"]
mod tests;
