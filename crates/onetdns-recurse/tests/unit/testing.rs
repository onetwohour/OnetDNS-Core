//! Test fixtures: fake authoritative servers, signed zone hierarchies, and their records.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use onetdns_proto::{Header, Message, Name, RData, Record, RecordType, ResponseCode};

use crate::walk::ZoneStep;
use crate::Recursor;

/// More time than a query takes on a busy machine, so only a wrong outcome uses it up.
pub(crate) const AMPLE: Duration = Duration::from_secs(30);

thread_local! {
    /// The bogus answers of this thread, which tests running beside it leave alone.
    pub(crate) static BOGUS_ANSWERS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

pub(crate) fn name_key(name: &str) -> Vec<u8> {
    Name::from_str(name).unwrap().canonical_key()
}

/// What the IPv4 addresses of the name server `name` are cached by.
pub(crate) fn ns_addr_key(name: &str) -> Vec<u8> {
    let mut key = name_key(name);
    key.extend_from_slice(&RecordType::A.0.to_be_bytes());
    key
}

/// The servers of `zone` in the order a query asks them, without those it does not ask.
pub(crate) fn asking_order(r: &Recursor, servers: &[SocketAddr], zone: &Name) -> Vec<SocketAddr> {
    let mut rungs = Vec::new();
    let _ = r.rungs(servers, zone, Instant::now(), &mut rungs);
    rungs.iter().rev().map(|rung| rung.endpoint).collect()
}

/// The step of a chain at `zone`, without evidence.
pub(crate) fn bare_step(zone: &Name) -> ZoneStep {
    ZoneStep {
        zone: zone.clone(),
        servers: vec![],
        ns_names: vec![],
        ds_records: vec![],
        ds_rrsigs: vec![],
        ds_nsec_records: vec![],
        ds_nsec3_records: vec![],
        ds_denial_rrsigs: vec![],
        ds: vec![],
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
        questions: req.questions.clone(),
        ..Default::default()
    }
}

pub(crate) fn spawn_server(
    bind_ip: &str,
    port: u16,
    respond: impl Fn(&Message) -> Message + Send + 'static,
) -> SocketAddr {
    let addr: SocketAddr = format!("{bind_ip}:{port}").parse().unwrap();
    let sock = onetdns_core::udp::bind(addr).unwrap();
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            if let Ok(req) = Message::parse(&buf[..n]) {
                let _ = sock.send_to(&respond(&req).try_encode().unwrap(), from);
            }
        }
    });
    addr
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

/// Answers as real authorities do: an answer larger than the UDP size the query advertises goes
/// out over UDP empty with TC set, and whole over TCP.
pub(crate) fn spawn_authority(
    bind_ip: &str,
    port: u16,
    respond: impl Fn(&Message) -> Message + Send + Sync + 'static,
) -> SocketAddr {
    let respond = std::sync::Arc::new(respond);
    let addr: SocketAddr = format!("{bind_ip}:{port}").parse().unwrap();
    let sock = onetdns_core::udp::bind(addr).unwrap();
    let udp = respond.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let Ok(req) = Message::parse(&buf[..n]) else {
                continue;
            };
            let limit = req
                .opt()
                .and_then(onetdns_proto::Edns::from_record)
                .map_or(512, |edns| usize::from(edns.udp_payload).max(512));
            let mut wire = udp(&req).try_encode().unwrap();
            if wire.len() > limit {
                let mut truncated = base(&req);
                truncated.header.truncated = true;
                wire = truncated.try_encode().unwrap();
            }
            let _ = sock.send_to(&wire, from);
        }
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
    if let Some(q) = req.questions.first() {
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

/// The root delegates to parent.test. The zone server answers the child's NS authoritatively,
/// answers the empty non-terminal myaddr.l.parent.test with NXDOMAIN, and answers DS queries
/// with the parent's DS in the answer section, counting them. Returns the root address and the
/// DS query count.
pub(crate) fn spawn_cohosted_zones(
    root_ip: Ipv4Addr,
    zone_ip: Ipv4Addr,
    port: u16,
) -> (SocketAddr, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    fn name(text: &str) -> Name {
        Name::from_str(text).unwrap()
    }
    fn soa(apex: &str) -> Record {
        Record::new(
            name(apex),
            300,
            RData::soa(onetdns_proto::Soa {
                mname: name("ns.parent.test"),
                rname: name("hostmaster.parent.test"),
                serial: 1,
                refresh: 3600,
                retry: 600,
                expire: 86_400,
                minimum: 300,
            }),
        )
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
        let q = req.questions.first().unwrap().clone();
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

/// A signed root that delegates `test`, and the signed zone `test` below it.
pub(crate) struct SignedZones {
    root: Vec<Record>,
    test: Vec<Record>,
    ns: Record,
    glue: Record,
    /// The root's DS.
    pub(crate) anchor: onetdns_dnssec::Ds,
}

impl SignedZones {
    /// `test` lies at `test_ip`, is signed with `algorithm` and holds `records` besides its SOA and
    /// NS. `stripped` records are served without signatures, as an attacker who strips them would.
    pub(crate) fn new(
        test_ip: &str,
        algorithm: onetdns_dnssec::sign::SignAlgorithm,
        records: &[Record],
        stripped: &[Record],
    ) -> Self {
        use onetdns_dnssec::sign::{sign_zone, ZoneSigner};
        let name = |text: &str| Name::from_str(text).unwrap();
        let soa = |apex: &str| {
            Record::new(
                name(apex),
                300,
                RData::soa(onetdns_proto::Soa {
                    mname: name("ns.test"),
                    rname: name("admin.test"),
                    serial: 1,
                    refresh: 3600,
                    retry: 600,
                    expire: 86_400,
                    minimum: 300,
                }),
            )
        };
        let now = onetdns_core::unix_now();
        let root = ZoneSigner::generate(Name::root(), [91; 32]);
        let test = ZoneSigner::generate_with(name("test"), [92; 32], algorithm);
        let ns = Record::new(name("test"), 3600, RData::Ns(name("ns.test")));
        let glue = Record::new(name("ns.test"), 3600, RData::A(test_ip.parse().unwrap()));
        let ds = test.ds().unwrap();
        let ds = Record::new(
            name("test"),
            3600,
            RData::Unknown(RecordType::DS.0, ds.rdata_bytes()),
        );
        let mut held = vec![soa("test"), ns.clone(), glue.clone()];
        held.extend_from_slice(records);
        let mut signed = sign_zone(&held, &test, now);
        signed.extend_from_slice(stripped);
        Self {
            root: sign_zone(&[soa("."), ns.clone(), ds], &root, now),
            test: signed,
            ns,
            glue,
            anchor: root.ds().unwrap(),
        }
    }

    pub(crate) fn root_answer(&self, req: &Message) -> Message {
        let q = &req.questions[0];
        let mut m = base(req);
        if q.qtype == RecordType::DNSKEY && q.name.is_root() {
            m.header.authoritative = true;
            m.answers = rrset_at(&self.root, &Name::root(), RecordType::DNSKEY);
        } else {
            m.authorities.push(self.ns.clone());
            m.authorities
                .extend(rrset_at(&self.root, &self.ns.name, RecordType::DS));
            m.additionals.push(self.glue.clone());
        }
        m
    }

    pub(crate) fn test_answer(&self, req: &Message) -> Message {
        let q = &req.questions[0];
        let mut m = base(req);
        m.header.authoritative = true;
        answer_from_zone(&self.test, &self.ns.name, &q.name, q.qtype, &mut m);
        m
    }
}

/// Serves the `SignedZones` of these arguments. Returns the root's address and its DS.
pub(crate) fn spawn_signed_test_zone(
    port: u16,
    [root_ip, test_ip]: [&str; 2],
    algorithm: onetdns_dnssec::sign::SignAlgorithm,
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

/// What the authoritative server of the signed `zone` answers: an alias inside the zone is
/// followed, a wildcard expands with the proof that the name it stands for does not exist, and a
/// denial carries the apex SOA and its NSEC proof.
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
