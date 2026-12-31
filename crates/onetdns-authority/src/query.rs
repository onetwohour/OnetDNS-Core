use onetdns_proto::alias::MAX_ALIASES;
use onetdns_proto::{Name, RData, Record, RecordType};

use super::denial::Proof;
use super::layout::{
    additional_target, stored_rrset, target_offset, Node, Place, StoredRecord, WILDCARD_LABEL,
};
use super::Zone;

pub(super) struct Found<'a> {
    pub(super) at: usize,
    pub(super) what: What<'a>,
}

pub(super) enum What<'a> {
    Records(Node<'a>),
    Dname(Node<'a>),
    Cut(Node<'a>),
    Nothing,
}

#[derive(Clone, Copy, Default)]
pub(super) struct Extras {
    pub(super) signed: bool,
    pub(super) minimal: bool,
}

#[derive(Clone, Copy)]
pub(super) enum Section {
    Answer,
    Authority,
    Additional,
}

#[derive(Clone, Copy)]
pub(super) struct Owner<'a> {
    pub(super) wire: &'a [u8],
    pub(super) asked: bool,
}

impl<'a> Owner<'a> {
    fn above(self, at: usize) -> Self {
        let wire = &self.wire[at..];
        Self { wire, ..self }
    }
}

pub(super) trait Sink {
    fn records(
        &mut self,
        section: Section,
        owner: Owner<'_>,
        records: &[StoredRecord],
        ttl_cap: u32,
    );

    fn alias(&mut self, owner: Owner<'_>, ttl: u32, target: &[u8]);
}

#[derive(Clone, Copy)]
pub(super) struct Verdict {
    pub(super) rcode: u8,
    pub(super) authoritative: bool,
}

#[derive(Debug, Default, PartialEq)]
pub struct Response {
    pub rcode: u8,

    pub authoritative: bool,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
}

const NAME_ERROR: u8 = 3;
/// RFC 6672: a DNAME would make the name too long.
const YXDOMAIN: u8 = 6;

/// RFC 4035: the parent answers these at a cut.
fn is_parent_side(qtype: RecordType) -> bool {
    matches!(
        qtype,
        RecordType::DS | RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3
    )
}

impl Zone {
    /// RFC 6672 and RFC 4592: the nearest existing name above decides alone.
    pub(super) fn find(&self, key: &[u8]) -> Option<Found<'_>> {
        let named = |key| self.node(key).filter(|node| !node.is_hashed());
        let exact = named(key);
        if let Some(node) = exact.filter(|node| !node.is_delegated()) {
            let what = What::Records(node);
            return Some(Found { at: 0, what });
        }
        let apex = self.names.apex();
        let (mut starts, mut labels, mut at) = ([0u8; 128], 0, 0);
        while key.len() - at > apex.len() {
            starts[labels] = at as u8;
            labels += 1;
            at += usize::from(key[at]) + 1;
        }
        if &key[at..] != apex {
            return None;
        }
        starts[labels] = at as u8;

        // Names exist and are not delegated from the apex down to one label, and none below it.
        let (mut above, mut below) = (self.node_at(Place::default())?, exact);
        let (mut missing, mut held) = (labels.saturating_sub(self.names.deepest() + 1), labels);
        while held - missing > 1 {
            let middle = (missing + held) / 2;
            match named(&key[usize::from(starts[middle])..]) {
                Some(node) if !node.is_delegated() => (above, held) = (node, middle),
                node => (below, missing) = (node, middle),
            }
        }
        if let Some(node) = below {
            let at = usize::from(starts[missing]);
            let what = What::Cut(node);
            return Some(Found { at, what });
        }
        let at = usize::from(starts[held]);
        let what = if !above.synthesizes() {
            What::Nothing
        } else if above.has(RecordType::DNAME) {
            What::Dname(above)
        } else {
            let mut wildcard = [0u8; 255];
            let (label, parent) = wildcard.split_at_mut(WILDCARD_LABEL.len());
            label.copy_from_slice(&WILDCARD_LABEL);
            parent[..key.len() - at].copy_from_slice(&key[at..]);
            self.node(&wildcard[..WILDCARD_LABEL.len() + key.len() - at])
                .map_or(What::Nothing, What::Records)
        };
        Some(Found { at, what })
    }

    pub fn query(&self, qname: &Name, qtype: RecordType) -> Response {
        self.respond(qname, qtype, Extras::default())
    }

    pub fn query_signed(&self, qname: &Name, qtype: RecordType) -> Response {
        let extras = Extras {
            signed: true,
            ..Extras::default()
        };
        self.respond(qname, qtype, extras)
    }

    /// RFC 8482: one HINFO stands for a name's data.
    pub fn query_minimal_any(&self, qname: &Name) -> Response {
        let mut storage = [0; 255];
        let found = qname
            .canonical_key_into(&mut storage)
            .and_then(|key| self.find(key));
        match found.map(|found| found.what) {
            Some(What::Records(node))
                if !node.records.is_empty() && !node.has(RecordType::CNAME) =>
            {
                Response {
                    authoritative: true,
                    answers: vec![Record::rfc8482_hinfo(qname.clone())],
                    ..Default::default()
                }
            }
            _ => self.query(qname, RecordType::ANY),
        }
    }

    fn respond(&self, qname: &Name, qtype: RecordType, extras: Extras) -> Response {
        let mut storage = [0; 255];
        let mut response = Response::default();
        let mut built = Built {
            zone: self,
            qname,
            response: &mut response,
        };
        let wire = qname.as_uncompressed_wire();
        let verdict = qname
            .canonical_key_into(&mut storage)
            .map(|key| self.answer(wire, key, qtype, extras, &mut built));
        if let Some(verdict) = verdict {
            response.rcode = verdict.rcode;
            response.authoritative = verdict.authoritative;
        }
        response
    }

    pub(super) fn answer(
        &self,
        name: &[u8],
        key: &[u8],
        qtype: RecordType,
        extras: Extras,
        out: &mut impl Sink,
    ) -> Verdict {
        let owner = Owner {
            wire: name,
            asked: true,
        };
        let mut walk = Walk {
            zone: self,
            qtype,
            extras,
            out,
            proof: Proof::default(),
        };
        walk.look_up(owner, key, 0)
    }

    fn covers(&self, signature: &StoredRecord, rtype: RecordType) -> bool {
        let (_, rdata) = signature.read(&self.data);
        rdata.starts_with(&rtype.0.to_be_bytes())
    }
}

struct Walk<'z, 's, S> {
    zone: &'z Zone,
    qtype: RecordType,
    extras: Extras,
    out: &'s mut S,
    proof: Proof,
}

impl<S: Sink> Walk<'_, '_, S> {
    fn look_up(&mut self, owner: Owner, key: &[u8], aliases: usize) -> Verdict {
        let Some(Found { at, what }) = self.zone.find(key) else {
            return self.end(0);
        };
        match what {
            What::Cut(node) if at != 0 || !is_parent_side(self.qtype) => {
                self.refer(owner.above(at), &key[at..], &node, aliases)
            }
            What::Cut(node) | What::Records(node) => {
                self.answer_from(&node, owner, key, at, aliases)
            }
            What::Dname(node) => self.redirect(&node, owner, at, aliases),
            What::Nothing => {
                if self.extras.signed {
                    self.zone.prove_no_name(key, at, &mut self.proof);
                }
                self.deny(owner, NAME_ERROR)
            }
        }
    }

    /// RFC 1034: an alias restarts the lookup at its target.
    fn follow(&mut self, target: &[u8], aliases: usize) -> Verdict {
        let owner = Owner {
            wire: target,
            asked: false,
        };
        self.look_up(owner, lowered(target, &mut [0; 255]), aliases + 1)
    }

    fn answer_from(
        &mut self,
        node: &Node,
        owner: Owner,
        key: &[u8],
        at: usize,
        aliases: usize,
    ) -> Verdict {
        let records = match self.qtype {
            RecordType::ANY => node.records,
            qtype => stored_rrset(node.records, qtype),
        };
        let alias = match records {
            [] => stored_rrset(node.records, RecordType::CNAME),
            _ => &[],
        };
        if records.is_empty() && alias.is_empty() {
            if self.extras.signed {
                self.zone.prove_no_type(key, at, node, &mut self.proof);
            }
            return self.deny(owner, 0);
        }
        if !alias.is_empty() && aliases == MAX_ALIASES {
            return self.end(0);
        }
        if self.extras.signed && at != 0 {
            self.zone.prove_expanded(key, at, &mut self.proof);
        }
        if let [cname, ..] = alias {
            self.rrset(Section::Answer, owner, node, alias, u32::MAX);
            let (_, target) = cname.read(&self.zone.data);
            return self.follow(target, aliases);
        }
        if self.qtype == RecordType::ANY {
            self.out.records(Section::Answer, owner, records, u32::MAX);
            return self.end(0);
        }
        self.rrset(Section::Answer, owner, node, records, u32::MAX);
        let verdict = self.end(0);
        if !self.extras.minimal {
            self.targets(owner, node, records, false);
        }
        verdict
    }

    fn redirect(&mut self, node: &Node, owner: Owner, at: usize, aliases: usize) -> Verdict {
        let dname = stored_rrset(node.records, RecordType::DNAME).first();
        let Some(dname) = dname.filter(|_| aliases < MAX_ALIASES) else {
            return self.end(0);
        };
        let (ttl, suffix) = dname.read(&self.zone.data);
        let above = owner.above(at);
        self.of_type(Section::Answer, above, node, RecordType::DNAME, u32::MAX);
        let mut storage = [0; 255];
        let Some(target) = storage.get_mut(..at + suffix.len()) else {
            return self.end(YXDOMAIN);
        };
        target[..at].copy_from_slice(&owner.wire[..at]);
        target[at..].copy_from_slice(suffix);
        self.out.alias(owner, ttl, target);
        if matches!(self.qtype, RecordType::CNAME | RecordType::ANY) {
            return self.end(0);
        }
        self.follow(target, aliases)
    }

    /// What a zone has below its highest cut is glue, even another NS.
    fn refer(&mut self, cut: Owner, key: &[u8], node: &Node, aliases: usize) -> Verdict {
        let servers = stored_rrset(node.records, RecordType::NS);
        self.rrset(Section::Authority, cut, node, servers, u32::MAX);
        if self.extras.signed {
            self.of_type(Section::Authority, cut, node, RecordType::DS, u32::MAX);
            if !node.has(RecordType::DS) {
                self.zone.prove_no_type(key, 0, node, &mut self.proof);
            }
        }
        let verdict = self.end(0);
        self.targets(cut, node, servers, true);
        Verdict {
            authoritative: aliases > 0,
            ..verdict
        }
    }

    /// RFC 2308: the lower of the SOA's TTL and its MINIMUM.
    fn deny(&mut self, owner: Owner, rcode: u8) -> Verdict {
        let zone = self.zone;
        let origin = owner.above(owner.wire.len() - zone.names.apex().len());
        let ttl = zone.soa_ttl.min(zone.soa.minimum);
        if let Some(apex) = zone.node_at(Place::default()) {
            self.of_type(Section::Authority, origin, &apex, RecordType::SOA, ttl);
        }
        self.end(rcode)
    }

    /// RFC 6604: the last step of an alias chain sets the rcode.
    fn end(&mut self, rcode: u8) -> Verdict {
        for at in 0..self.proof.owners().len() {
            let place = self.proof.owners()[at];
            let owner = Owner {
                wire: self.zone.names.key(place),
                asked: false,
            };
            if let Some(node) = self.zone.node_at(place) {
                let rtype = self.zone.denial.rtype();
                self.of_type(Section::Authority, owner, &node, rtype, u32::MAX);
            }
        }
        Verdict {
            rcode,
            authoritative: true,
        }
    }

    fn targets(&mut self, owner: Owner, node: &Node, records: &[StoredRecord], glue: bool) {
        let zone = self.zone;
        let Some(rtype) = records
            .first()
            .map(StoredRecord::rtype)
            .filter(|&rtype| target_offset(rtype).is_some())
        else {
            return;
        };
        let own_key = zone.names.key(node.place);
        for record in records.iter().filter(|record| !record.repeats_target()) {
            let (_, rdata) = record.read(&zone.data);
            let Some(wire) = additional_target(rtype, own_key, rdata) else {
                return;
            };
            let mut storage = [0; 255];
            let key = lowered(wire, &mut storage);
            let own = key == own_key;
            let (owner, node) = if own {
                (owner, *node)
            } else {
                match zone.node(key) {
                    Some(node) if glue || !node.is_delegated() => {
                        (Owner { wire, asked: false }, node)
                    }
                    _ => continue,
                }
            };
            self.of_type(Section::Additional, owner, &node, RecordType::A, u32::MAX);
            self.of_type(
                Section::Additional,
                owner,
                &node,
                RecordType::AAAA,
                u32::MAX,
            );
            if !own && matches!(rtype, RecordType::SVCB | RecordType::HTTPS) {
                self.of_type(Section::Additional, owner, &node, rtype, u32::MAX);
            }
        }
    }

    fn of_type(
        &mut self,
        section: Section,
        owner: Owner,
        node: &Node,
        rtype: RecordType,
        ttl_cap: u32,
    ) {
        let records = stored_rrset(node.records, rtype);
        self.rrset(section, owner, node, records, ttl_cap);
    }

    fn rrset(
        &mut self,
        section: Section,
        owner: Owner,
        node: &Node,
        records: &[StoredRecord],
        ttl_cap: u32,
    ) {
        let Some(rtype) = records.first().map(StoredRecord::rtype) else {
            return;
        };
        self.out.records(section, owner, records, ttl_cap);
        if self.extras.signed {
            for signature in stored_rrset(node.records, RecordType::RRSIG) {
                if self.zone.covers(signature, rtype) {
                    let signature = std::slice::from_ref(signature);
                    self.out.records(section, owner, signature, ttl_cap);
                }
            }
        }
    }
}

fn lowered<'a>(wire: &[u8], storage: &'a mut [u8; 255]) -> &'a [u8] {
    let key = &mut storage[..wire.len()];
    key.copy_from_slice(wire);
    key.make_ascii_lowercase();
    key
}

struct Built<'a> {
    zone: &'a Zone,
    qname: &'a Name,
    response: &'a mut Response,
}

impl Built<'_> {
    fn name(&self, owner: Owner) -> Option<Name> {
        let held = [self.qname, &self.zone.origin]
            .into_iter()
            .find(|name| name.as_uncompressed_wire() == owner.wire);
        match held {
            Some(name) => Some(name.clone()),
            None => Name::from_uncompressed_wire(owner.wire),
        }
    }
}

impl Sink for Built<'_> {
    fn records(&mut self, section: Section, owner: Owner, records: &[StoredRecord], ttl_cap: u32) {
        let Some(name) = self.name(owner) else {
            return;
        };
        let held = match section {
            Section::Answer => &mut self.response.answers,
            Section::Authority => &mut self.response.authority,
            Section::Additional => &mut self.response.additional,
        };
        if held.capacity() == 0 {
            *held = Vec::with_capacity(records.len());
        }
        let records = records
            .iter()
            .filter_map(|record| self.zone.at_name(record, &name));
        held.extend(records.map(|mut record| {
            record.ttl = record.ttl.min(ttl_cap);
            record
        }));
    }

    fn alias(&mut self, owner: Owner, ttl: u32, target: &[u8]) {
        if let (Some(name), Some(target)) = (self.name(owner), Name::from_uncompressed_wire(target))
        {
            let record = Record::new(name, ttl, RData::Cname(target));
            self.response.answers.push(record);
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/query.rs"]
mod tests;
