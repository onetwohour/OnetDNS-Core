use std::alloc::System;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use onetdns_core::test_alloc::Counting;
use onetdns_core::test_sockets::udp_server;
use onetdns_dnssec::sign::{sign_zone, SignAlgorithm, ZoneSigner};
use onetdns_proto::{Header, Message, Name, RData, Record, RecordType, ResponseCode};

use crate::chain::ZoneStep;
use crate::keys::{DsEvidence, ValidatedKeyEntry, ZoneTrust};
use crate::ttl::TtlLifetime;
use crate::Recursor;

#[global_allocator]
static ALLOCATOR: Counting<System> = Counting(System);

/// More time than a query takes on a busy machine, so only a wrong outcome uses it up.
pub(crate) const AMPLE: Duration = Duration::from_secs(30);

thread_local! {
    pub(crate) static BOGUS_ANSWERS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

pub(crate) fn name_key(name: &str) -> Vec<u8> {
    Name::from_str(name).unwrap().canonical_key()
}

pub(crate) fn ns_addr_key(name: &str) -> Vec<u8> {
    let mut key = name_key(name);
    key.extend_from_slice(&RecordType::A.0.to_be_bytes());
    key
}

pub(crate) fn asking_order(r: &Recursor, servers: &[SocketAddr], zone: &Name) -> Vec<SocketAddr> {
    asking_order_at(r, servers, zone, Instant::now())
}

pub(crate) fn asking_order_at(
    r: &Recursor,
    servers: &[SocketAddr],
    zone: &Name,
    now: Instant,
) -> Vec<SocketAddr> {
    let mut rungs = Vec::new();
    let _ = r.rungs(servers, zone, now, &mut rungs);
    rungs.iter().rev().map(|rung| rung.endpoint).collect()
}

pub(crate) fn bare_step(zone: &Name) -> ZoneStep {
    ZoneStep {
        zone: zone.clone(),
        servers: vec![],
        ns_names: vec![],
        ds: DsEvidence::default(),
        start_trust: None,
    }
}

pub(crate) fn base(req: &Message) -> Message {
    Message {
        header: Header {
            id: req.header.id,
            response: true,
            recursion_desired: req.header.recursion_desired,
            ..Default::default()
        },
        question: req.question.clone(),
        ..Default::default()
    }
}

pub(crate) fn spawn_server(
    bind_ip: &str,
    port: u16,
    respond: impl Fn(&Message) -> Message + Send + 'static,
) -> SocketAddr {
    let addr: SocketAddr = format!("{bind_ip}:{port}").parse().unwrap();
    udp_server(addr, respond)
}

pub(crate) fn spawn_tcp_server(
    addr: SocketAddr,
    respond: impl Fn(&Message) -> Message + Send + Sync + 'static,
) -> SocketAddr {
    use std::io::{Read, Write};
    let respond = std::sync::Arc::new(respond);
    let listener = std::net::TcpListener::bind(addr).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let respond = respond.clone();
            std::thread::spawn(move || {
                let mut len = [0u8; 2];
                while stream.read_exact(&mut len).is_ok() {
                    let want = u16::from_be_bytes(len) as usize;
                    let mut body = vec![0u8; want];
                    if stream.read_exact(&mut body).is_err() {
                        return;
                    }
                    let Ok(req) = Message::parse(&body) else {
                        return;
                    };
                    let Ok(wire) = respond(&req).try_encode() else {
                        return;
                    };
                    let framed = (wire.len() as u16).to_be_bytes();
                    if stream.write_all(&framed).is_err() || stream.write_all(&wire).is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

pub(crate) fn spawn_authority(
    bind_ip: &str,
    port: u16,
    respond: impl Fn(&Message) -> Message + Send + Sync + 'static,
) -> SocketAddr {
    let respond = std::sync::Arc::new(respond);
    let udp = respond.clone();
    let addr = spawn_server(bind_ip, port, move |req| {
        let limit = req
            .edns
            .clone()
            .map_or(512, |edns| usize::from(edns.udp_payload).max(512));
        let whole = udp(req);
        if whole.try_encode().unwrap().len() <= limit {
            return whole;
        }
        let mut truncated = base(req);
        truncated.header.truncated = true;
        truncated
    });
    spawn_tcp_server(addr, move |req| respond(req))
}

pub(crate) fn referral(req: &Message, zone: &str, ns: &str, glue: Ipv4Addr) -> Message {
    let mut m = base(req);
    m.header.authoritative = false;
    m.authorities.push(Record::new(
        Name::from_str(zone).unwrap(),
        172800,
        RData::Ns(Name::from_str(ns).unwrap()),
    ));
    m.additionals.push(Record::new(
        Name::from_str(ns).unwrap(),
        172800,
        RData::A(glue),
    ));
    m
}

pub(crate) fn a_answer(req: &Message, ip: Ipv4Addr) -> Message {
    let mut m = base(req);
    m.header.authoritative = true;
    if let Some(q) = req.question.as_ref() {
        m.answers
            .push(Record::new(q.name.clone(), 300, RData::A(ip)));
    }
    m
}

pub(crate) fn ecdsa_key(seed: u8) -> (p256::ecdsa::SigningKey, onetdns_dnssec::Dnskey) {
    let sk = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
    let point = sk.verifying_key().to_sec1_point(false);
    let dnskey = onetdns_dnssec::Dnskey {
        flags: 257,
        protocol: 3,
        algorithm: 13,
        public_key: point.as_bytes()[1..].to_vec(),
    };
    (sk, dnskey)
}

pub(crate) fn dnskey_rec(owner: &str, key: &onetdns_dnssec::Dnskey) -> Record {
    Record::new(
        Name::from_str(owner).unwrap(),
        3600,
        RData::Unknown(48, key.rdata_bytes()),
    )
}

pub(crate) fn nsec_rec(owner: &str, next: &str, types: &[u16]) -> Record {
    let mut rdata = Vec::new();
    for label in next.trim_end_matches('.').split('.') {
        rdata.push(label.len() as u8);
        rdata.extend_from_slice(label.as_bytes());
    }
    rdata.push(0);
    let max = types.iter().copied().max().unwrap_or(0);
    let nbytes = (max / 8 + 1) as usize;
    let mut bm = vec![0u8; nbytes];
    for &t in types {
        bm[(t / 8) as usize] |= 0x80 >> (t % 8);
    }
    rdata.push(0);
    rdata.push(nbytes as u8);
    rdata.extend_from_slice(&bm);
    Record::new(
        Name::from_str(owner).unwrap(),
        3600,
        RData::Unknown(47, rdata),
    )
}

pub(crate) fn rrsig_rec(
    sk: &p256::ecdsa::SigningKey,
    key: &onetdns_dnssec::Dnskey,
    signer: &str,
    type_covered: u16,
    rrset: &[Record],
) -> Record {
    use p256::ecdsa::{signature::Signer, Signature};
    let owner = rrset[0].name.clone();
    let mut sig = onetdns_dnssec::Rrsig {
        type_covered,
        algorithm: 13,
        labels: owner.num_labels() as u8,
        original_ttl: 3600,
        expiration: 0x7FFF_FFFF,
        inception: 0,
        key_tag: key.key_tag(),
        signer: Name::from_str(signer).unwrap(),
        signature: vec![],
    };
    let s: Signature = sk.sign(&onetdns_dnssec::signed_data(&sig, rrset));
    sig.signature = s.to_bytes().to_vec();
    Record::new(owner, 3600, RData::Unknown(46, sig.rdata_bytes()))
}

pub(crate) const COHOSTED_TARGET: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 50);

pub(crate) fn spawn_cohosted_zones(
    root_ip: Ipv4Addr,
    zone_ip: Ipv4Addr,
    port: u16,
) -> (SocketAddr, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    fn name(text: &str) -> Name {
        Name::from_str(text).unwrap()
    }

    spawn_server(&root_ip.to_string(), port, move |req| {
        let mut m = base(req);
        m.authorities.push(Record::new(
            name("parent.test"),
            3600,
            RData::Ns(name("ns.parent.test")),
        ));
        m.additionals
            .push(Record::new(name("ns.parent.test"), 3600, RData::A(zone_ip)));
        m
    });
    let ds_queries = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = ds_queries.clone();
    spawn_server(&zone_ip.to_string(), port, move |req| {
        let q = req.asked().clone();
        let asked = q.name.to_ascii_lower();
        let mut m = base(req);
        m.header.authoritative = true;
        match (asked.as_str(), q.qtype) {
            ("l.parent.test", RecordType::NS) => {
                m.answers.push(Record::new(
                    name("l.parent.test"),
                    3600,
                    RData::Ns(name("ns.parent.test")),
                ));
                m.additionals
                    .push(Record::new(name("ns.parent.test"), 3600, RData::A(zone_ip)));
            }
            ("l.parent.test", RecordType::DS) => {
                seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let ds = onetdns_dnssec::Ds {
                    key_tag: 4321,
                    algorithm: 13,
                    digest_type: 2,
                    digest: vec![5; 32],
                };
                m.answers.push(Record::new(
                    name("l.parent.test"),
                    300,
                    RData::Unknown(RecordType::DS.0, ds.rdata_bytes()),
                ));
            }
            ("myaddr.l.parent.test", _) => {
                m.header.rcode = ResponseCode::NXDomain.0;
                m.authorities.push(soa("l.parent.test"));
            }
            ("o-o.myaddr.l.parent.test", RecordType::A) => {
                m.answers
                    .push(Record::new(q.name, 60, RData::A(COHOSTED_TARGET)));
            }
            (other, _) if other.ends_with("l.parent.test") => {
                m.authorities.push(soa("l.parent.test"));
            }
            _ => m.authorities.push(soa("parent.test")),
        }
        m
    });
    (SocketAddr::new(IpAddr::V4(root_ip), port), ds_queries)
}

pub(crate) fn soa(apex: &str) -> Record {
    let name = |text: &str| Name::from_str(text).unwrap();
    let soa = onetdns_proto::Soa {
        mname: name("ns.test"),
        rname: name("admin.test"),
        serial: 1,
        refresh: 3600,
        retry: 600,
        expire: 86_400,
        minimum: 300,
    };
    Record::new(name(apex), 300, RData::soa(soa))
}

pub(crate) fn trusted(
    trust: ZoneTrust,
    anchors: &std::sync::Arc<Vec<onetdns_dnssec::Ds>>,
    ttl: u32,
) -> ValidatedKeyEntry {
    ValidatedKeyEntry {
        trust,
        anchors: anchors.clone(),
        lifetime: TtlLifetime::new(ttl),
    }
}

pub(crate) struct SignedZone {
    apex: Name,
    records: Vec<Record>,
    pub(crate) ds: onetdns_dnssec::Ds,
}

impl SignedZone {
    pub(crate) fn new(apex: &str, seed: u8, records: &[Record]) -> Self {
        Self::signed_with(SignAlgorithm::default(), apex, seed, records)
    }

    fn signed_with(algorithm: SignAlgorithm, apex: &str, seed: u8, records: &[Record]) -> Self {
        let mut held = vec![soa(apex)];
        held.extend_from_slice(records);
        let apex = Name::from_str(apex).unwrap();
        let signer = ZoneSigner::generate_with(apex.clone(), [seed; 32], algorithm);
        Self {
            apex,
            records: sign_zone(&held, &signer, onetdns_core::unix_now()),
            ds: signer.ds().unwrap(),
        }
    }

    pub(crate) fn delegation(&self, server: Ipv4Addr) -> [Record; 3] {
        let ns = Name::from_str(&format!("ns.{}", self.apex)).unwrap();
        let ds = RData::Unknown(RecordType::DS.0, self.ds.rdata_bytes());
        [
            Record::new(self.apex.clone(), 3600, RData::Ns(ns.clone())),
            Record::new(self.apex.clone(), 3600, ds),
            Record::new(ns, 3600, RData::A(server)),
        ]
    }

    pub(crate) fn answer(&self, req: &Message) -> Message {
        let q = req.asked();
        let mut m = base(req);
        let at = |owner: &Name, rtype| rrset_at(&self.records, owner, rtype);
        let below_apex = self.apex.num_labels() + 1..=q.name.num_labels();
        let cut = below_apex
            .map(|labels| q.name.suffix(labels))
            .find(|owner| !at(owner, RecordType::NS).is_empty())
            .filter(|cut| q.qtype != RecordType::DS || *cut != q.name);
        let Some(cut) = cut else {
            m.header.authoritative = true;
            answer_from_zone(&self.records, &self.apex, &q.name, q.qtype, &mut m);
            return m;
        };
        m.authorities = at(&cut, RecordType::NS);
        for record in &m.authorities {
            if let RData::Ns(server) = &record.rdata {
                m.additionals.extend(at(server, RecordType::A));
            }
        }
        m.authorities.extend(at(&cut, RecordType::DS));
        m
    }
}

pub(crate) struct SignedZones {
    root: SignedZone,
    test: SignedZone,
    pub(crate) anchor: onetdns_dnssec::Ds,
}

impl SignedZones {
    pub(crate) fn new(
        test_ip: &str,
        algorithm: SignAlgorithm,
        records: &[Record],
        stripped: &[Record],
    ) -> Self {
        let mut test = SignedZone::signed_with(algorithm, "test", 92, records);
        test.records.extend_from_slice(stripped);
        let root = SignedZone::new(".", 91, &test.delegation(test_ip.parse().unwrap()));
        Self {
            anchor: root.ds.clone(),
            root,
            test,
        }
    }

    pub(crate) fn root_answer(&self, req: &Message) -> Message {
        self.root.answer(req)
    }

    pub(crate) fn test_answer(&self, req: &Message) -> Message {
        self.test.answer(req)
    }
}

pub(crate) fn spawn_signed_test_zone(
    port: u16,
    [root_ip, test_ip]: [&str; 2],
    algorithm: SignAlgorithm,
    records: &[Record],
    stripped: &[Record],
) -> (SocketAddr, onetdns_dnssec::Ds) {
    let root = SignedZones::new(test_ip, algorithm, records, stripped);
    let anchor = root.anchor.clone();
    let test = std::sync::Arc::new(root);
    let root = test.clone();
    spawn_authority(test_ip, port, move |req| test.test_answer(req));
    let root = spawn_authority(root_ip, port, move |req| root.root_answer(req));
    (root, anchor)
}

fn rrset_at(zone: &[Record], owner: &Name, rtype: RecordType) -> Vec<Record> {
    zone.iter()
        .filter(|record| {
            record.name.eq_ignore_case(owner)
                && (rtype == RecordType::ANY
                    || crate::response::is_type_or_rrsig_over(record, rtype))
        })
        .cloned()
        .collect()
}

fn answer_from_zone(
    zone: &[Record],
    apex: &Name,
    qname: &Name,
    qtype: RecordType,
    m: &mut Message,
) {
    // An empty non-terminal exists too.
    let exists = |owner: &Name| {
        zone.iter()
            .any(|record| record.name.ends_with_ignore_case(owner))
    };
    let covering = |target: &Name| {
        zone.iter()
            .find(|record| {
                onetdns_dnssec::Nsec::from_record(record).is_some_and(|nsec| {
                    onetdns_dnssec::nsec_covers(&record.name, &nsec.next, target)
                })
            })
            .map(|nsec| rrset_at(zone, &nsec.name, RecordType::NSEC))
            .unwrap_or_default()
    };
    let mut name = qname.clone();
    for _ in 0..onetdns_proto::alias::MAX_ALIASES {
        if !name.ends_with_ignore_case(apex) {
            return;
        }
        let (owner, proof) = if exists(&name) {
            (name.clone(), Vec::new())
        } else {
            let encloser = (1..name.num_labels())
                .rev()
                .map(|labels| name.suffix(labels))
                .find(&exists)
                .unwrap_or_else(|| apex.clone());
            let wildcard = Name::from_labels(
                std::iter::once(b"*".to_vec())
                    .chain(encloser.labels().map(<[u8]>::to_vec))
                    .collect(),
            )
            .unwrap();
            if !exists(&wildcard) {
                m.header.rcode = ResponseCode::NXDomain.0;
                m.authorities.extend(rrset_at(zone, apex, RecordType::SOA));
                let mut proof = covering(&name);
                for record in covering(&wildcard) {
                    if !proof.contains(&record) {
                        proof.push(record);
                    }
                }
                m.authorities.extend(proof);
                return;
            }
            (wildcard, covering(&name))
        };
        let expanded = |records: Vec<Record>| {
            records
                .into_iter()
                .map(|record| Record {
                    name: name.clone(),
                    ..record
                })
                .collect::<Vec<_>>()
        };
        m.authorities.extend(proof);
        let data = rrset_at(zone, &owner, qtype);
        if !data.is_empty() {
            m.answers.extend(expanded(data));
            return;
        }
        let alias = rrset_at(zone, &owner, RecordType::CNAME);
        let Some(target) = alias.iter().find_map(|record| match &record.rdata {
            RData::Cname(target) => Some(target.clone()),
            _ => None,
        }) else {
            m.authorities.extend(rrset_at(zone, apex, RecordType::SOA));
            let at_owner = rrset_at(zone, &owner, RecordType::NSEC);
            m.authorities.extend(if at_owner.is_empty() {
                covering(&owner)
            } else {
                at_owner
            });
            return;
        };
        m.answers.extend(expanded(alias));
        name = target;
    }
}
