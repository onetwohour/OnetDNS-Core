use super::*;
use crate::native::ResolveOutcome;
use onetdns_core::MutexExt;
use onetdns_proto::{RData, Soa};
use std::sync::Mutex;

/// Answers only from preset responses, so tests never reach a real upstream.
struct Canned {
    /// Keyed by lowercase name and type.
    answers: std::collections::HashMap<(String, u16), Message>,
    asked: std::sync::atomic::AtomicUsize,
}

impl Resolver for Canned {
    fn resolve(&self, request: &Message) -> Option<Message> {
        self.asked.fetch_add(1, Ordering::Relaxed);
        let question = request.questions.first()?;
        let key = (question.name.to_ascii_lower(), question.qtype.0);
        let mut response = self.answers.get(&key)?.clone();
        response.header.id = request.header.id;
        response.questions = request.questions.clone();
        Some(response)
    }
}

fn name(text: &str) -> Name {
    Name::from_str(text).unwrap()
}

fn unsigned_answer(owner: &str) -> Message {
    let owner = name(owner);
    let mut message = Message::query(1, owner.clone(), RecordType::A);
    message.header.response = true;
    message.header.recursion_available = true;
    message.answers.push(Record {
        name: owner,
        rtype: RecordType::A,
        class: DnsClass::IN,
        ttl: 60,
        rdata: RData::A([192, 0, 2, 1].into()),
    });
    message
}

fn soa_record(owner: &str) -> Record {
    Record::new(
        name(owner),
        3600,
        RData::soa(Soa {
            mname: name("ns.test"),
            rname: name("admin.test"),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 300,
        }),
    )
}

fn strict_policy() -> ForwardValidationPolicy {
    ForwardValidationPolicy {
        strict: true,
        permissive: false,
        ignore_cd: false,
        insecure_domains: Vec::new(),
        root_key_sentinel: false,
        nsec3_max_iterations: 0,
        time_limit: Duration::from_secs(onetdns_config::Config::default().query_timeout_secs),
    }
}

/// With no root anchors, no chain can be built.
fn layer_without_anchors(inner: Arc<dyn Resolver>) -> ForwardValidateLayer {
    ForwardValidateLayer::new(
        inner,
        Arc::new(onetdns_core::SnapshotCell::new(Arc::new(Vec::new()))),
        strict_policy(),
    )
}

#[test]
/// Otherwise a diagnosis that turns validation off to see the original answer would be blocked
/// by this server's verdict.
fn checking_disabled_passes_through_untouched() {
    let mut answers = std::collections::HashMap::new();
    answers.insert(
        ("unsigned.test".to_string(), 1),
        unsigned_answer("unsigned.test"),
    );
    let canned = Arc::new(Canned {
        answers,
        asked: std::sync::atomic::AtomicUsize::new(0),
    });
    let layer = layer_without_anchors(canned.clone());

    let mut request = Message::query(7, name("unsigned.test"), RecordType::A);
    request.header.checking_disabled = true;
    let outcome = layer.resolve_outcome(&request);
    assert!(
        matches!(outcome, ResolveOutcome::Response(ref r) if r.answers.len() == 1),
        "CD=1인데 답을 막았습니다"
    );
    assert_eq!(
        canned.asked.load(Ordering::Relaxed),
        1,
        "CD=1인데 체인을 세우려 했습니다"
    );
}

#[test]
/// Upstream queries set DO, so signed answers come back. The branch that passes an error
/// response through and the validated branch go through the same stripping.
fn dnssec_records_do_not_reach_a_client_that_did_not_ask() {
    let owner = name("refused.test");
    let mut refused = Message::query(1, owner.clone(), RecordType::A);
    refused.header.response = true;
    refused.header.rcode = ResponseCode::Refused.0;
    refused.authorities.push(Record {
        name: owner.clone(),
        rtype: RecordType::RRSIG,
        class: DnsClass::IN,
        ttl: 60,
        rdata: RData::Unknown(RecordType::RRSIG.0, vec![0; 18]),
    });
    let mut answers = std::collections::HashMap::new();
    answers.insert(("refused.test".to_string(), 1), refused);
    let layer = layer_without_anchors(Arc::new(Canned {
        answers,
        asked: std::sync::atomic::AtomicUsize::new(0),
    }));

    let plain = Message::query(7, owner.clone(), RecordType::A);
    let ResolveOutcome::Response(response) = layer.resolve_outcome(&plain) else {
        panic!("오류 응답을 그대로 넘기지 않았습니다");
    };
    assert!(
        response.authorities.is_empty(),
        "DO 없이 물었는데 RRSIG 가 나갔습니다"
    );

    let mut asked = Message::query(8, owner, RecordType::A);
    set_dnssec_ok(&mut asked);
    let ResolveOutcome::Response(response) = layer.resolve_outcome(&asked) else {
        panic!("오류 응답을 그대로 넘기지 않았습니다");
    };
    assert_eq!(
        response.authorities.len(),
        1,
        "DO=1로 물었는데 RRSIG 를 걷어냈습니다"
    );
}

#[test]
/// Without root anchors, whether signatures exist cannot even be decided; passing the answer
/// would claim validation that never happened.
fn an_unbuildable_chain_is_not_answered() {
    let mut answers = std::collections::HashMap::new();
    answers.insert(
        ("unsigned.test".to_string(), 1),
        unsigned_answer("unsigned.test"),
    );
    let canned = Arc::new(Canned {
        answers,
        asked: std::sync::atomic::AtomicUsize::new(0),
    });
    let layer = layer_without_anchors(canned);

    let request = Message::query(7, name("unsigned.test"), RecordType::A);
    assert!(
        bogus(&layer.resolve_outcome(&request)),
        "체인을 구성하지 못했는데 답했습니다"
    );
}

#[test]
fn upstream_queries_carry_do_and_cd() {
    struct Spy(Mutex<Vec<(bool, bool)>>);
    impl Resolver for Spy {
        fn resolve(&self, request: &Message) -> Option<Message> {
            let dnssec_ok = request
                .additionals
                .iter()
                .filter(|record| record.rtype == RecordType::OPT)
                .filter_map(Edns::from_record)
                .any(|edns| edns.dnssec_ok);
            self.0
                .lock_recover()
                .push((dnssec_ok, request.header.checking_disabled));
            None
        }
    }
    let spy = Arc::new(Spy(Mutex::new(Vec::new())));
    let layer = layer_without_anchors(spy.clone());
    let request = Message::query(7, name("a.test"), RecordType::A);
    let _ = layer.resolve_outcome(&request);
    let seen = spy.0.lock_recover().clone();
    assert_eq!(
        seen,
        vec![(true, true)],
        "업스트림 질의에 DO 또는 CD가 없습니다"
    );
}

#[test]
fn existing_opt_keeps_its_payload_size() {
    let mut request = Message::query(7, name("a.test"), RecordType::A);
    let edns = Edns {
        udp_payload: 4096,
        ..Edns::default()
    };
    request.additionals.push(edns.try_to_record().unwrap());
    set_dnssec_ok(&mut request);

    let found: Vec<Edns> = request
        .additionals
        .iter()
        .filter(|record| record.rtype == RecordType::OPT)
        .filter_map(Edns::from_record)
        .collect();
    assert_eq!(found.len(), 1, "OPT가 하나여야 합니다");
    assert!(found[0].dnssec_ok, "DO를 설정하지 않았습니다");
    assert_eq!(found[0].udp_payload, 4096, "요청이 알린 크기를 바꿨습니다");
}

/// Signed root and `com`. `com` delegates `signed.com` with a DS and `example.com` and
/// `other.com` without one. `signed.com` holds a name five labels below its apex, and next to it
/// delegates `lab.c.d.e.deep.signed.com` without a DS and `sec.c.d.e.deep.signed.com` with one;
/// `far.signed.com` is an alias into `sec`.
/// DNSKEY and DS queries are answered from the signed zones, except that a DS query for a name in
/// an unsigned zone gets that zone's unsigned SOA, as from a real upstream. Other queries are
/// answered from the responses set with `answer`, and A queries otherwise with an unsigned record.
/// Every query is recorded.
struct SignedTree {
    zones: Vec<(Name, Vec<Record>)>,
    unsigned: Vec<Name>,
    anchor: onetdns_dnssec::Ds,
    canned: Mutex<std::collections::HashMap<(String, RecordType), Message>>,
    asked: Mutex<Vec<(String, RecordType)>>,
}

impl SignedTree {
    fn new() -> Arc<Self> {
        use onetdns_dnssec::sign::{sign_zone, ZoneSigner};
        let now = onetdns_core::unix_now();
        let record = |owner: &str, rtype: RecordType, rdata: RData| Record {
            name: name(owner),
            rtype,
            class: DnsClass::IN,
            ttl: 3600,
            rdata,
        };
        let ns = |owner: &str| record(owner, RecordType::NS, RData::Ns(name("ns.test")));
        let ds = |owner: &str, signer: &ZoneSigner| {
            let ds = signer.ds().unwrap();
            record(
                owner,
                RecordType::DS,
                RData::Unknown(RecordType::DS.0, ds.rdata_bytes()),
            )
        };
        let a = |owner: &str| record(owner, RecordType::A, RData::A([192, 0, 2, 1].into()));

        let root = ZoneSigner::generate(Name::root(), [81; 32]);
        let com = ZoneSigner::generate(name("com"), [82; 32]);
        let signed = ZoneSigner::generate(name("signed.com"), [83; 32]);
        let sec = ZoneSigner::generate(name("sec.c.d.e.deep.signed.com"), [84; 32]);
        let zones = vec![
            (
                Name::root(),
                sign_zone(&[ns("com"), ds("com", &com)], &root, now),
            ),
            (
                name("com"),
                sign_zone(
                    &[
                        soa_record("com"),
                        ns("example.com"),
                        ns("other.com"),
                        ns("signed.com"),
                        ds("signed.com", &signed),
                    ],
                    &com,
                    now,
                ),
            ),
            (
                name("signed.com"),
                sign_zone(
                    &[
                        soa_record("signed.com"),
                        a("www.signed.com"),
                        a("mail.signed.com"),
                        a("*.wild.signed.com"),
                        record(
                            "alias.signed.com",
                            RecordType::CNAME,
                            RData::Cname(name("www.signed.com")),
                        ),
                        record(
                            "dname.signed.com",
                            RecordType::DNAME,
                            RData::Dname(name("signed.com")),
                        ),
                        record(
                            "far.signed.com",
                            RecordType::CNAME,
                            RData::Cname(name("host.sec.c.d.e.deep.signed.com")),
                        ),
                        a("a.b.c.d.e.deep.signed.com"),
                        ns("lab.c.d.e.deep.signed.com"),
                        ns("sec.c.d.e.deep.signed.com"),
                        ds("sec.c.d.e.deep.signed.com", &sec),
                    ],
                    &signed,
                    now,
                ),
            ),
            (
                name("sec.c.d.e.deep.signed.com"),
                sign_zone(
                    &[
                        soa_record("sec.c.d.e.deep.signed.com"),
                        a("host.sec.c.d.e.deep.signed.com"),
                    ],
                    &sec,
                    now,
                ),
            ),
        ];
        Arc::new(SignedTree {
            zones,
            unsigned: ["example.com", "other.com", "lab.c.d.e.deep.signed.com"]
                .map(name)
                .to_vec(),
            anchor: root.ds().unwrap(),
            canned: Mutex::new(std::collections::HashMap::new()),
            asked: Mutex::new(Vec::new()),
        })
    }

    fn layer(self: &Arc<Self>) -> ForwardValidateLayer {
        self.layer_with(strict_policy())
    }

    fn layer_with(self: &Arc<Self>, policy: ForwardValidationPolicy) -> ForwardValidateLayer {
        ForwardValidateLayer::new(
            self.clone(),
            Arc::new(onetdns_core::SnapshotCell::new(Arc::new(vec![self
                .anchor
                .clone()]))),
            policy,
        )
    }

    fn zone(&self, apex: &str) -> &[Record] {
        let apex = name(apex);
        let (_, records) = self
            .zones
            .iter()
            .find(|(zone, _)| zone.eq_ignore_case(&apex))
            .unwrap();
        records
    }

    /// Answers `qname` and `qtype` with these sections from now on.
    fn answer(
        &self,
        qname: &str,
        qtype: RecordType,
        rcode: ResponseCode,
        answers: Vec<Record>,
        authorities: Vec<Record>,
    ) {
        let mut response = Message::query(0, name(qname), qtype);
        response.header.response = true;
        response.header.rcode = rcode.0;
        response.answers = answers;
        response.authorities = authorities;
        self.canned
            .lock_recover()
            .insert((qname.to_string(), qtype), response);
    }

    /// The queries recorded since the last call.
    fn take_asked(&self) -> Vec<(String, RecordType)> {
        std::mem::take(&mut *self.asked.lock_recover())
    }

    /// The RRset and its signatures at `owner`.
    fn signed_rrset(records: &[Record], owner: &Name, rtype: RecordType) -> Vec<Record> {
        records
            .iter()
            .filter(|record| record.name.eq_ignore_case(owner))
            .filter(|record| covers(record, rtype))
            .cloned()
            .collect()
    }

    /// The NSEC whose interval holds `name`, with its signatures.
    fn covering_nsec(records: &[Record], name: &Name) -> Vec<Record> {
        let Some(covering) = records.iter().find(|record| {
            record.rtype == RecordType::NSEC
                && onetdns_dnssec::Nsec::from_record(record)
                    .is_some_and(|nsec| onetdns_dnssec::nsec_covers(&record.name, &nsec.next, name))
        }) else {
            return Vec::new();
        };
        Self::signed_rrset(records, &covering.name, RecordType::NSEC)
    }
}

/// A record of `rtype`, or a signature over one.
fn covers(record: &Record, rtype: RecordType) -> bool {
    record.rtype == rtype
        || record.rtype == RecordType::RRSIG
            && onetdns_dnssec::Rrsig::from_record(record)
                .is_some_and(|rrsig| rrsig.type_covered == rtype.0)
}

impl Resolver for SignedTree {
    fn resolve(&self, request: &Message) -> Option<Message> {
        let question = request.questions.first()?;
        let key = (question.name.to_ascii_lower(), question.qtype);
        self.asked.lock_recover().push(key.clone());
        if let Some(canned) = self.canned.lock_recover().get(&key) {
            let mut response = canned.clone();
            response.header.id = request.header.id;
            return Some(response);
        }
        let mut response = Message::query(request.header.id, question.name.clone(), question.qtype);
        response.header.response = true;
        match question.qtype {
            RecordType::A => {
                response.answers = unsigned_answer(&question.name.to_ascii_lower()).answers;
            }
            RecordType::DNSKEY => {
                let (_, records) = self
                    .zones
                    .iter()
                    .find(|(apex, _)| apex.eq_ignore_case(&question.name))?;
                response.answers = Self::signed_rrset(records, &question.name, RecordType::DNSKEY);
            }
            RecordType::DS => {
                let above = |apex: &Name| {
                    !apex.eq_ignore_case(&question.name)
                        && question.name.ends_with_ignore_case(apex)
                };
                let (apex, records) = self
                    .zones
                    .iter()
                    .filter(|(apex, _)| above(apex))
                    .max_by_key(|(apex, _)| apex.num_labels())?;
                if let Some(unsigned) = self
                    .unsigned
                    .iter()
                    .filter(|zone| above(zone) && zone.num_labels() > apex.num_labels())
                    .max_by_key(|zone| zone.num_labels())
                {
                    response.authorities = vec![soa_record(&unsigned.to_ascii_lower())];
                    return Some(response);
                }
                response.answers = Self::signed_rrset(records, &question.name, RecordType::DS);
                if response.answers.is_empty() {
                    response.authorities =
                        Self::signed_rrset(records, &question.name, RecordType::NSEC);
                    if response.authorities.is_empty() {
                        response.authorities = Self::covering_nsec(records, &question.name);
                    }
                    response
                        .authorities
                        .extend(Self::signed_rrset(records, apex, RecordType::SOA));
                }
            }
            _ => return None,
        }
        Some(response)
    }
}

fn a_query(qname: &str) -> Message {
    Message::query(7, name(qname), RecordType::A)
}

/// A query from a client that wants AD and the DNSSEC records.
fn do_query(qname: &str, qtype: RecordType) -> Message {
    let mut query = Message::query(7, name(qname), qtype);
    set_dnssec_ok(&mut query);
    query
}

fn asked(list: &[(&str, RecordType)]) -> Vec<(String, RecordType)> {
    list.iter()
        .map(|(name, rtype)| (name.to_string(), *rtype))
        .collect()
}

/// The response, which must carry AD.
fn authenticated(outcome: ResolveOutcome) -> Message {
    let ResolveOutcome::Response(response) = outcome else {
        panic!("검증할 수 있는 응답을 막았습니다");
    };
    assert!(
        response.header.authentic_data,
        "검증된 응답에 AD 가 없습니다"
    );
    response
}

fn bogus(outcome: &ResolveOutcome) -> bool {
    matches!(outcome, ResolveOutcome::Failure(ResolveFailure::Permanent(Some(code)))
        if *code == ede_code::DNSSEC_BOGUS)
}

/// The unsigned record went out without AD.
fn passed_unsigned(outcome: &ResolveOutcome) -> bool {
    matches!(outcome, ResolveOutcome::Response(r) if r.answers.len() == 1 && !r.header.authentic_data)
}

#[test]
/// The root and TLD keys are shared by every name, so they are fetched once, and an unsigned
/// delegation decides every name below it.
fn names_sharing_ancestors_share_the_chain_walk() {
    let tree = SignedTree::new();
    let layer = tree.layer();
    let passes = |outcome: ResolveOutcome| {
        matches!(outcome, ResolveOutcome::Response(ref r)
            if r.answers.len() == 1 && !r.header.authentic_data)
    };

    assert!(passes(layer.resolve_outcome(&a_query("a.example.com"))));
    assert_eq!(
        tree.take_asked(),
        asked(&[
            ("a.example.com", RecordType::A),
            ("", RecordType::DNSKEY),
            ("com", RecordType::DS),
            ("com", RecordType::DNSKEY),
            ("example.com", RecordType::DS),
        ]),
        "처음 보는 이름은 루트부터 체인을 구성해야 합니다"
    );

    assert!(passes(layer.resolve_outcome(&a_query("b.example.com"))));
    assert_eq!(
        tree.take_asked(),
        asked(&[("b.example.com", RecordType::A)]),
        "서명 없는 위임 아래 이름인데 체인을 다시 구성했습니다"
    );

    assert!(passes(layer.resolve_outcome(&a_query("www.other.com"))));
    assert_eq!(
        tree.take_asked(),
        asked(&[
            ("www.other.com", RecordType::A),
            ("other.com", RecordType::DS)
        ]),
        "루트와 com 키를 다시 받았습니다"
    );
}

#[test]
/// A cached chain stops counting once it expires or the anchors it was built from change, so a
/// replaced anchor takes effect at once, both for keys lent from the cache and for walks resumed
/// from it.
fn a_cached_chain_ends_with_its_expiry_or_its_anchors() {
    let tree = SignedTree::new();
    let anchors = Arc::new(onetdns_core::SnapshotCell::new(Arc::new(vec![tree
        .anchor
        .clone()])));
    let layer = ForwardValidateLayer::new(tree.clone(), anchors.clone(), strict_policy());
    let host = "a.b.c.d.e.deep.signed.com";
    tree.answer(
        host,
        RecordType::A,
        ResponseCode::NoError,
        SignedTree::signed_rrset(tree.zone("signed.com"), &name(host), RecordType::A),
        Vec::new(),
    );
    authenticated(layer.resolve_outcome(&do_query(host, RecordType::A)));
    assert!(passed_unsigned(
        &layer.resolve_outcome(&a_query("a.example.com"))
    ));
    tree.take_asked();

    let later = onetdns_core::unix_now() as u32 + CHAIN_CACHE_MAX_TTL + 1;
    let response = tree.resolve(&do_query(host, RecordType::A)).unwrap();
    tree.take_asked();
    assert!(matches!(
        layer.verdict_for(&response, later),
        Verdict::Secure { .. }
    ));
    assert_eq!(
        tree.take_asked(),
        asked(&[
            ("", RecordType::DNSKEY),
            ("com", RecordType::DS),
            ("com", RecordType::DNSKEY),
            ("signed.com", RecordType::DS),
            ("signed.com", RecordType::DNSKEY),
        ]),
        "만료된 키를 캐시에서 빌려 썼습니다"
    );
    assert!(matches!(
        layer.chain_to(&name("b.example.com"), later, &mut layer.budget()),
        Some(ChainVerdict::Insecure)
    ));
    assert_eq!(
        tree.take_asked(),
        asked(&[("example.com", RecordType::DS)]),
        "만료된 체인에서 탐색을 이어 갔습니다"
    );

    let other = onetdns_dnssec::sign::ZoneSigner::generate(Name::root(), [99; 32]);
    anchors.store(Arc::new(vec![other.ds().unwrap()]));
    assert!(
        bogus(&layer.resolve_outcome(&do_query(host, RecordType::A))),
        "바뀐 앵커와 맞지 않는 키를 캐시에서 빌려 썼습니다"
    );
    assert_eq!(
        tree.take_asked(),
        asked(&[(host, RecordType::A), ("", RecordType::DNSKEY)])
    );
    assert!(
        bogus(&layer.resolve_outcome(&a_query("c.example.com"))),
        "바뀐 앵커와 맞지 않는 체인에서 탐색을 이어 갔습니다"
    );
    assert_eq!(
        tree.take_asked(),
        asked(&[("c.example.com", RecordType::A), ("", RecordType::DNSKEY)])
    );
}

#[test]
/// Resuming from a cached signed zone must still find the answer stripped.
fn a_resumed_walk_still_blocks_a_stripped_answer() {
    let tree = SignedTree::new();
    let layer = tree.layer();

    assert!(
        bogus(&layer.resolve_outcome(&a_query("www.signed.com"))),
        "서명된 영역에서 서명이 떼인 답을 내보냈습니다"
    );
    assert_eq!(
        tree.take_asked(),
        asked(&[
            ("www.signed.com", RecordType::A),
            ("", RecordType::DNSKEY),
            ("com", RecordType::DS),
            ("com", RecordType::DNSKEY),
            ("signed.com", RecordType::DS),
            ("signed.com", RecordType::DNSKEY),
            ("www.signed.com", RecordType::DS),
        ])
    );

    assert!(
        bogus(&layer.resolve_outcome(&a_query("mail.signed.com"))),
        "캐시에서 이어 간 체인이 서명이 떼인 답을 내보냈습니다"
    );
    assert_eq!(
        tree.take_asked(),
        asked(&[
            ("mail.signed.com", RecordType::A),
            ("mail.signed.com", RecordType::DS)
        ]),
        "signed.com 아래에서 체인을 이어 가지 않았습니다"
    );
}

#[test]
/// Depth alone does not fail validation: an IPv6 reverse name has 34 labels.
fn a_deep_name_is_walked_like_any_other() {
    let tree = SignedTree::new();
    let layer = tree.layer();
    let deep = format!("{}example.com", "x.".repeat(32));
    assert!(
        matches!(layer.resolve_outcome(&a_query(&deep)), ResolveOutcome::Response(ref r)
            if r.answers.len() == 1 && !r.header.authentic_data),
        "라벨이 많다는 이유로 서명 없는 위임 아래 이름을 막았습니다"
    );
    assert_eq!(
        tree.take_asked(),
        asked(&[
            (deep.as_str(), RecordType::A),
            ("", RecordType::DNSKEY),
            ("com", RecordType::DS),
            ("com", RecordType::DNSKEY),
            ("example.com", RecordType::DS),
        ])
    );
}

#[test]
/// No cut lies below a name proven not to exist, so a made-up deep name costs one DS query
/// instead of one per label.
fn a_nonexistent_name_ends_the_walk() {
    let tree = SignedTree::new();
    let layer = tree.layer();
    assert!(
        bogus(&layer.resolve_outcome(&a_query("a.b.c.nowhere.signed.com"))),
        "서명된 영역의 없는 이름에 서명 없는 답이 왔는데 내보냈습니다"
    );
    assert_eq!(
        tree.take_asked(),
        asked(&[
            ("a.b.c.nowhere.signed.com", RecordType::A),
            ("", RecordType::DNSKEY),
            ("com", RecordType::DS),
            ("com", RecordType::DNSKEY),
            ("signed.com", RecordType::DS),
            ("signed.com", RecordType::DNSKEY),
            ("nowhere.signed.com", RecordType::DS),
        ]),
        "없는 이름 아래의 라벨까지 DS 를 물었습니다"
    );
}

#[test]
/// Below an ordinary name the name itself is asked, so a deep name costs one DS query there instead
/// of one per label, and a name next to it resumes from the ordinary name.
fn a_deep_name_is_asked_directly_below_an_ordinary_name() {
    let tree = SignedTree::new();
    let layer = tree.layer();
    let deep = "a.b.c.d.e.deep.signed.com";
    assert!(
        bogus(&layer.resolve_outcome(&a_query(deep))),
        "서명된 영역에서 서명이 떼인 답을 내보냈습니다"
    );
    assert_eq!(
        tree.take_asked(),
        asked(&[
            (deep, RecordType::A),
            ("", RecordType::DNSKEY),
            ("com", RecordType::DS),
            ("com", RecordType::DNSKEY),
            ("signed.com", RecordType::DS),
            ("signed.com", RecordType::DNSKEY),
            ("deep.signed.com", RecordType::DS),
            (deep, RecordType::DS),
        ]),
        "평범한 이름 아래에서 라벨마다 DS 를 물었습니다"
    );

    let nearby = "x.c.d.e.deep.signed.com";
    assert!(bogus(&layer.resolve_outcome(&a_query(nearby))));
    assert_eq!(
        tree.take_asked(),
        asked(&[(nearby, RecordType::A), (nearby, RecordType::DS)]),
        "캐시한 평범한 이름에서 이어 가지 않았습니다"
    );
}

#[test]
/// The zone a DS answer comes from is checked from the zone above before the answer counts, and
/// an unsigned one then decides every name below it.
fn an_unsigned_zone_named_by_a_ds_answer_is_checked_from_above() {
    let tree = SignedTree::new();
    let layer = tree.layer();
    let below = "x.lab.c.d.e.deep.signed.com";
    assert!(
        passed_unsigned(&layer.resolve_outcome(&a_query(below))),
        "서명 없는 위임 아래 이름을 막았습니다"
    );
    assert_eq!(
        tree.take_asked(),
        asked(&[
            (below, RecordType::A),
            ("", RecordType::DNSKEY),
            ("com", RecordType::DS),
            ("com", RecordType::DNSKEY),
            ("signed.com", RecordType::DS),
            ("signed.com", RecordType::DNSKEY),
            ("deep.signed.com", RecordType::DS),
            (below, RecordType::DS),
            ("lab.c.d.e.deep.signed.com", RecordType::DS),
        ])
    );

    let sibling = "y.lab.c.d.e.deep.signed.com";
    assert!(passed_unsigned(&layer.resolve_outcome(&a_query(sibling))));
    assert_eq!(
        tree.take_asked(),
        asked(&[(sibling, RecordType::A)]),
        "서명 없는 위임을 다시 확인했습니다"
    );
}

#[test]
/// A signed zone found the same way is entered with its own keys, and stays usable for its
/// signatures afterwards.
fn a_signed_zone_named_by_a_ds_answer_is_entered() {
    let tree = SignedTree::new();
    let layer = tree.layer();
    assert!(bogus(&layer.resolve_outcome(&a_query("deep.signed.com"))));
    tree.take_asked();

    let missing = "x.sec.c.d.e.deep.signed.com";
    assert!(
        bogus(&layer.resolve_outcome(&a_query(missing))),
        "서명된 하위 영역에서 서명이 떼인 답을 내보냈습니다"
    );
    assert_eq!(
        tree.take_asked(),
        asked(&[
            (missing, RecordType::A),
            (missing, RecordType::DS),
            ("sec.c.d.e.deep.signed.com", RecordType::DS),
            ("sec.c.d.e.deep.signed.com", RecordType::DNSKEY),
        ])
    );

    let host = "host.sec.c.d.e.deep.signed.com";
    let zone = tree.zone("sec.c.d.e.deep.signed.com");
    tree.answer(
        host,
        RecordType::A,
        ResponseCode::NoError,
        SignedTree::signed_rrset(zone, &name(host), RecordType::A),
        Vec::new(),
    );
    authenticated(layer.resolve_outcome(&do_query(host, RecordType::A)));
    assert_eq!(
        tree.take_asked(),
        asked(&[(host, RecordType::A)]),
        "들어간 영역의 키를 다시 받았습니다"
    );
}

#[test]
/// A DS answer whose zone turns out to be an ordinary name fails, even where an unproven DS
/// absence would pass as insecure.
fn a_ds_answer_from_a_name_that_is_no_zone_fails() {
    let tree = SignedTree::new();
    let deep = "a.b.c.d.e.deep.signed.com";
    tree.answer(
        deep,
        RecordType::DS,
        ResponseCode::NoError,
        Vec::new(),
        vec![soa_record("c.d.e.deep.signed.com")],
    );
    let layer = tree.layer_with(ForwardValidationPolicy {
        strict: false,
        ..strict_policy()
    });
    assert!(
        bogus(&layer.resolve_outcome(&a_query(deep))),
        "영역이 아닌 이름을 영역으로 내세운 답을 믿었습니다"
    );
    assert_eq!(
        tree.take_asked(),
        asked(&[
            (deep, RecordType::A),
            ("", RecordType::DNSKEY),
            ("com", RecordType::DS),
            ("com", RecordType::DNSKEY),
            ("signed.com", RecordType::DS),
            ("signed.com", RecordType::DNSKEY),
            ("deep.signed.com", RecordType::DS),
            (deep, RecordType::DS),
            ("c.d.e.deep.signed.com", RecordType::DS),
        ])
    );
}

#[test]
/// A DS answer that names no zone, as one for a CNAME owner does, is walked toward one label at
/// a time, so the unsigned delegation above the name is still found.
fn an_answer_naming_no_zone_is_walked_one_label_at_a_time() {
    let tree = SignedTree::new();
    let below = "x.lab.c.d.e.deep.signed.com";
    tree.answer(
        below,
        RecordType::DS,
        ResponseCode::NoError,
        vec![Record::new(
            name(below),
            3600,
            RData::Cname(name("target.example.com")),
        )],
        vec![soa_record("example.com")],
    );
    assert!(
        passed_unsigned(&tree.layer().resolve_outcome(&a_query(below))),
        "DS 응답이 별칭이라고 서명 없는 위임 아래 이름을 막았습니다"
    );
    assert_eq!(
        tree.take_asked(),
        asked(&[
            (below, RecordType::A),
            ("", RecordType::DNSKEY),
            ("com", RecordType::DS),
            ("com", RecordType::DNSKEY),
            ("signed.com", RecordType::DS),
            ("signed.com", RecordType::DNSKEY),
            ("deep.signed.com", RecordType::DS),
            (below, RecordType::DS),
            ("e.deep.signed.com", RecordType::DS),
            ("d.e.deep.signed.com", RecordType::DS),
            ("c.d.e.deep.signed.com", RecordType::DS),
            ("lab.c.d.e.deep.signed.com", RecordType::DS),
        ])
    );
}

#[test]
/// An NXDOMAIN for a name that exists has no proof, however many signed NSEC come with it; an
/// unsigned one from a signed zone is stripped.
fn a_forged_denial_from_a_signed_zone_is_not_answered() {
    let tree = SignedTree::new();
    let layer = tree.layer();
    let zone = tree.zone("signed.com");
    let soa = SignedTree::signed_rrset(zone, &name("signed.com"), RecordType::SOA);
    let every_nsec: Vec<Record> = zone
        .iter()
        .filter(|record| covers(record, RecordType::NSEC))
        .cloned()
        .collect();

    tree.answer(
        "www.signed.com",
        RecordType::A,
        ResponseCode::NXDomain,
        Vec::new(),
        [soa.clone(), every_nsec].concat(),
    );
    assert!(
        bogus(&layer.resolve_outcome(&a_query("www.signed.com"))),
        "있는 이름의 NXDOMAIN 을 내보냈습니다"
    );

    tree.answer(
        "www.signed.com",
        RecordType::A,
        ResponseCode::NXDomain,
        Vec::new(),
        vec![soa_record("signed.com")],
    );
    assert!(
        bogus(&layer.resolve_outcome(&a_query("www.signed.com"))),
        "서명된 영역의 서명 없는 NXDOMAIN 을 내보냈습니다"
    );
}

#[test]
/// The layers above trust an AD response whole, so a signed NSEC that proved nothing here must
/// not ride along.
fn a_proven_denial_keeps_only_what_it_proved() {
    let tree = SignedTree::new();
    let zone = tree.zone("signed.com");
    let missing = name("nowhere.signed.com");
    tree.answer(
        "nowhere.signed.com",
        RecordType::A,
        ResponseCode::NXDomain,
        Vec::new(),
        [
            SignedTree::signed_rrset(zone, &name("signed.com"), RecordType::SOA),
            SignedTree::covering_nsec(zone, &missing),
            SignedTree::covering_nsec(zone, &name("*.signed.com")),
            SignedTree::signed_rrset(zone, &name("www.signed.com"), RecordType::NSEC),
        ]
        .concat(),
    );

    let response = authenticated(
        tree.layer()
            .resolve_outcome(&do_query("nowhere.signed.com", RecordType::A)),
    );
    assert_eq!(response.header.rcode, ResponseCode::NXDomain.0);
    let mut owners: Vec<String> = response
        .authorities
        .iter()
        .filter(|record| record.rtype == RecordType::NSEC)
        .map(|record| record.name.to_ascii_lower())
        .collect();
    owners.sort();
    assert_eq!(
        owners,
        ["mail.signed.com", "signed.com"],
        "증명에 쓰지 않은 NSEC 이 응답에 남았습니다"
    );
}

#[test]
/// Below an unsigned delegation there is nothing to prove, so a NODATA passes without AD.
fn an_unsigned_denial_passes_below_an_unsigned_delegation() {
    let tree = SignedTree::new();
    tree.answer(
        "a.example.com",
        RecordType::AAAA,
        ResponseCode::NoError,
        Vec::new(),
        vec![soa_record("example.com")],
    );
    let outcome =
        tree.layer()
            .resolve_outcome(&Message::query(7, name("a.example.com"), RecordType::AAAA));
    assert!(
        matches!(outcome, ResolveOutcome::Response(ref r)
            if r.answers.is_empty() && !r.header.authentic_data),
        "서명 없는 위임 아래의 NODATA 를 막았습니다"
    );
}

#[test]
fn a_signed_alias_chain_is_followed_to_its_answer() {
    let tree = SignedTree::new();
    let layer = tree.layer();
    let zone = tree.zone("signed.com");
    let alias = SignedTree::signed_rrset(zone, &name("alias.signed.com"), RecordType::CNAME);
    let target = SignedTree::signed_rrset(zone, &name("www.signed.com"), RecordType::A);
    tree.answer(
        "alias.signed.com",
        RecordType::A,
        ResponseCode::NoError,
        [alias.clone(), target.clone()].concat(),
        Vec::new(),
    );
    let response =
        authenticated(layer.resolve_outcome(&do_query("alias.signed.com", RecordType::A)));
    assert_eq!(response.answers.len(), alias.len() + target.len());

    // The CNAME pointed elsewhere no longer matches its signature.
    let forged: Vec<Record> = alias
        .into_iter()
        .map(|record| match record.rtype {
            RecordType::CNAME => Record {
                rdata: RData::Cname(name("www.example.com")),
                ..record
            },
            _ => record,
        })
        .chain(unsigned_answer("www.example.com").answers)
        .collect();
    tree.answer(
        "alias.signed.com",
        RecordType::A,
        ResponseCode::NoError,
        forged,
        Vec::new(),
    );
    assert!(
        bogus(&layer.resolve_outcome(&a_query("alias.signed.com"))),
        "위조한 CNAME 을 따라갔습니다"
    );
}

/// The whole response is one verification budget: signatures that fail at one step of an alias
/// chain leave fewer for the next, so a chain cannot waste a full budget at every step.
#[test]
fn the_steps_of_an_alias_chain_share_one_verification_budget() {
    let tree = SignedTree::new();
    let layer = tree.layer();
    let zone = tree.zone("signed.com");
    // The RRset with `broken` failing copies of its signature ahead of the real one.
    let wasting = |owner: &str, rtype: RecordType, broken: usize| {
        let rrset = SignedTree::signed_rrset(zone, &name(owner), rtype);
        let real = rrset
            .iter()
            .find(|record| record.rtype == RecordType::RRSIG)
            .unwrap();
        let mut forged = onetdns_dnssec::Rrsig::from_record(real).unwrap();
        forged.signature[0] ^= 1;
        let forged = Record {
            rdata: RData::Unknown(RecordType::RRSIG.0, forged.rdata_bytes()),
            ..real.clone()
        };
        let mut records: Vec<Record> = rrset
            .iter()
            .filter(|record| record.rtype == rtype)
            .cloned()
            .collect();
        records.extend(std::iter::repeat_n(forged, broken));
        records.push(real.clone());
        records
    };
    let ask = |broken_at_the_end| {
        tree.answer(
            "alias.signed.com",
            RecordType::A,
            ResponseCode::NoError,
            [
                wasting("alias.signed.com", RecordType::CNAME, 5),
                wasting("www.signed.com", RecordType::A, broken_at_the_end),
            ]
            .concat(),
            Vec::new(),
        );
        layer.resolve_outcome(&do_query("alias.signed.com", RecordType::A))
    };
    authenticated(ask(2));
    assert!(
        bogus(&ask(3)),
        "체인의 단계마다 예산을 새로 주어, 응답 하나에서 실패한 검증이 예산을 넘었습니다"
    );
}

/// The chain walks of one response share one count of upstream queries, so an alias chain whose
/// every step leads into a deep chain cannot make a full count of queries at each step.
#[test]
fn the_steps_of_an_alias_chain_share_one_query_budget() {
    let tree = SignedTree::new();
    let host = "host.sec.c.d.e.deep.signed.com";
    tree.answer(
        "far.signed.com",
        RecordType::A,
        ResponseCode::NoError,
        [
            SignedTree::signed_rrset(
                tree.zone("signed.com"),
                &name("far.signed.com"),
                RecordType::CNAME,
            ),
            SignedTree::signed_rrset(
                tree.zone("sec.c.d.e.deep.signed.com"),
                &name(host),
                RecordType::A,
            ),
        ]
        .concat(),
        Vec::new(),
    );
    // Five queries reach `signed.com` for the alias, and three more `sec` for the answer.
    let chain = [
        ("", RecordType::DNSKEY),
        ("com", RecordType::DS),
        ("com", RecordType::DNSKEY),
        ("signed.com", RecordType::DS),
        ("signed.com", RecordType::DNSKEY),
        ("deep.signed.com", RecordType::DS),
        ("sec.c.d.e.deep.signed.com", RecordType::DS),
        ("sec.c.d.e.deep.signed.com", RecordType::DNSKEY),
    ];
    // The question itself, then the first `queries` of the chain.
    let sent = |queries: usize| {
        asked(&[&[("far.signed.com", RecordType::A)][..], &chain[..queries]].concat())
    };
    let ask = |max_queries| {
        let mut layer = tree.layer();
        layer.max_queries = max_queries;
        let outcome = layer.resolve_outcome(&do_query("far.signed.com", RecordType::A));
        (outcome, tree.take_asked())
    };

    let (outcome, queries) = ask(chain.len());
    authenticated(outcome);
    assert_eq!(queries, sent(chain.len()));

    let (outcome, queries) = ask(chain.len() - 1);
    assert!(
        bogus(&outcome),
        "별칭의 단계마다 질의 수를 새로 주어 응답 하나의 상한을 넘었습니다"
    );
    assert_eq!(
        queries,
        sent(chain.len() - 1),
        "상한에 닿은 뒤에도 상류에 물었습니다"
    );
}

/// Otherwise a zone that answers slowly holds a worker for a query timeout per query the budget
/// allows.
#[test]
fn validating_one_response_stops_asking_once_its_time_is_spent() {
    struct Slow(Arc<SignedTree>);
    impl Resolver for Slow {
        fn resolve(&self, request: &Message) -> Option<Message> {
            std::thread::sleep(Duration::from_millis(40));
            self.0.resolve(request)
        }
    }
    let tree = SignedTree::new();
    tree.answer(
        "www.signed.com",
        RecordType::A,
        ResponseCode::NoError,
        SignedTree::signed_rrset(
            tree.zone("signed.com"),
            &name("www.signed.com"),
            RecordType::A,
        ),
        Vec::new(),
    );
    let ask = |time_limit| {
        let layer = ForwardValidateLayer::new(
            Arc::new(Slow(tree.clone())),
            Arc::new(onetdns_core::SnapshotCell::new(Arc::new(vec![tree
                .anchor
                .clone()]))),
            ForwardValidationPolicy {
                time_limit,
                ..strict_policy()
            },
        );
        let outcome = layer.resolve_outcome(&do_query("www.signed.com", RecordType::A));
        (outcome, tree.take_asked())
    };

    let (outcome, all) = ask(strict_policy().time_limit);
    authenticated(outcome);
    // At 40 ms a query, only the first few of the chain start within 100 ms.
    let (outcome, asked) = ask(Duration::from_millis(100));
    assert!(bogus(&outcome), "시간을 다 쓴 검증을 통과시켰습니다");
    assert!(
        asked.len() < all.len() && all.starts_with(&asked),
        "시간을 다 쓴 뒤에도 상류에 물었습니다: {asked:?}"
    );
}

#[test]
fn a_wildcard_answer_needs_the_proof_that_no_closer_name_exists() {
    let tree = SignedTree::new();
    let layer = tree.layer();
    let zone = tree.zone("signed.com");
    let qname = name("x.wild.signed.com");
    let expanded: Vec<Record> =
        SignedTree::signed_rrset(zone, &name("*.wild.signed.com"), RecordType::A)
            .into_iter()
            .map(|record| Record {
                name: qname.clone(),
                ..record
            })
            .collect();

    tree.answer(
        "x.wild.signed.com",
        RecordType::A,
        ResponseCode::NoError,
        expanded.clone(),
        Vec::new(),
    );
    assert!(
        bogus(&layer.resolve_outcome(&a_query("x.wild.signed.com"))),
        "증명 없는 와일드카드 응답을 내보냈습니다"
    );

    let proof = SignedTree::covering_nsec(zone, &qname);
    tree.answer(
        "x.wild.signed.com",
        RecordType::A,
        ResponseCode::NoError,
        expanded,
        proof.clone(),
    );
    let response =
        authenticated(layer.resolve_outcome(&do_query("x.wild.signed.com", RecordType::A)));
    assert_eq!(response.authorities.len(), proof.len());
    assert!(
        proof
            .iter()
            .all(|record| response.authorities.contains(record)),
        "와일드카드 증명을 응답에 남기지 않았습니다"
    );
}

#[test]
fn a_dname_answer_is_checked_through_its_signature() {
    let tree = SignedTree::new();
    let zone = tree.zone("signed.com");
    let dname = SignedTree::signed_rrset(zone, &name("dname.signed.com"), RecordType::DNAME);
    let synthesized = Record::new(
        name("www.dname.signed.com"),
        3600,
        RData::Cname(name("www.signed.com")),
    );
    let target = SignedTree::signed_rrset(zone, &name("www.signed.com"), RecordType::A);
    tree.answer(
        "www.dname.signed.com",
        RecordType::A,
        ResponseCode::NoError,
        [dname.clone(), vec![synthesized.clone()], target.clone()].concat(),
        Vec::new(),
    );
    let response = authenticated(
        tree.layer()
            .resolve_outcome(&do_query("www.dname.signed.com", RecordType::A)),
    );
    assert!(
        response.answers.contains(&synthesized),
        "DNAME 이 만든 CNAME 을 빠뜨렸습니다"
    );
    assert_eq!(response.answers.len(), dname.len() + 1 + target.len());
}

#[test]
/// The zone above signs the proof that an unsigned delegation has no DS.
fn a_missing_ds_is_proven_by_the_zone_above() {
    let tree = SignedTree::new();
    let response = authenticated(
        tree.layer()
            .resolve_outcome(&do_query("example.com", RecordType::DS)),
    );
    assert!(response.answers.is_empty());
    assert!(
        response
            .authorities
            .iter()
            .any(|record| record.rtype == RecordType::NSEC
                && record.name.eq_ignore_case(&name("example.com"))),
        "DS 부재 증명이 응답에 없습니다"
    );
}

#[test]
/// A signature naming an unrelated unsigned zone does not make a signed zone's answer insecure.
fn a_signer_outside_the_zone_does_not_downgrade_it() {
    let tree = SignedTree::new();
    let zone = tree.zone("signed.com");
    let forged: Vec<Record> =
        SignedTree::signed_rrset(zone, &name("www.signed.com"), RecordType::A)
            .into_iter()
            .map(|record| {
                let Some(mut rrsig) = onetdns_dnssec::Rrsig::from_record(&record) else {
                    return record;
                };
                rrsig.signer = name("example.com");
                Record {
                    rdata: RData::Unknown(RecordType::RRSIG.0, rrsig.rdata_bytes()),
                    ..record
                }
            })
            .collect();
    tree.answer(
        "www.signed.com",
        RecordType::A,
        ResponseCode::NoError,
        forged,
        Vec::new(),
    );
    assert!(
        bogus(&tree.layer().resolve_outcome(&a_query("www.signed.com"))),
        "서명 없는 다른 영역을 서명자로 내세운 답을 내보냈습니다"
    );
}

#[test]
/// A signature must name the apex of the zone holding the records (RFC 4035), even one made with
/// that zone's key, and also once the name it names is cached as part of the zone.
fn a_signer_that_is_no_apex_is_bogus() {
    let tree = SignedTree::new();
    let layer = tree.layer();
    let host = "www.deep.signed.com";
    let impostor = onetdns_dnssec::sign::ZoneSigner::generate(name("deep.signed.com"), [83; 32]);
    let record = Record {
        name: name(host),
        rtype: RecordType::A,
        class: DnsClass::IN,
        ttl: 3600,
        rdata: RData::A([192, 0, 2, 1].into()),
    };
    let signed = onetdns_dnssec::sign::sign_zone(&[record], &impostor, onetdns_core::unix_now());
    tree.answer(
        host,
        RecordType::A,
        ResponseCode::NoError,
        SignedTree::signed_rrset(&signed, &name(host), RecordType::A),
        Vec::new(),
    );
    for attempt in ["처음", "캐시에서"] {
        assert!(
            bogus(&layer.resolve_outcome(&do_query(host, RecordType::A))),
            "{attempt}: 영역 apex 가 아닌 이름을 서명자로 적은 답을 내보냈습니다"
        );
    }
}

#[test]
/// Signatures carry no signatures of their own, so a query for them cannot be validated.
fn a_query_for_signatures_passes_without_ad() {
    let tree = SignedTree::new();
    let zone = tree.zone("signed.com");
    let owner = name("www.signed.com");
    let signatures: Vec<Record> = SignedTree::signed_rrset(zone, &owner, RecordType::A)
        .into_iter()
        .filter(|record| record.rtype == RecordType::RRSIG)
        .collect();
    tree.answer(
        "www.signed.com",
        RecordType::RRSIG,
        ResponseCode::NoError,
        signatures,
        Vec::new(),
    );
    let outcome = tree
        .layer()
        .resolve_outcome(&do_query("www.signed.com", RecordType::RRSIG));
    assert!(
        matches!(outcome, ResolveOutcome::Response(ref r)
            if !r.answers.is_empty() && !r.header.authentic_data),
        "RRSIG 질의를 막았거나 AD 를 붙였습니다"
    );
}

#[test]
/// Each RRset at the name is checked; the DS at an apex belongs to the zone above and is left
/// out, as RFC 8482 lets an ANY answer hold a subset.
fn an_any_answer_is_checked_rrset_by_rrset() {
    let tree = SignedTree::new();
    let layer = tree.layer();
    let zone = tree.zone("signed.com");
    let at = |owner: &str| -> Vec<Record> {
        let owner = name(owner);
        zone.iter()
            .filter(|record| record.name.eq_ignore_case(&owner))
            .cloned()
            .collect()
    };

    let apex = at("signed.com");
    let ds = SignedTree::signed_rrset(tree.zone("com"), &name("signed.com"), RecordType::DS);
    tree.answer(
        "signed.com",
        RecordType::ANY,
        ResponseCode::NoError,
        [ds, apex.clone()].concat(),
        Vec::new(),
    );
    let response = authenticated(layer.resolve_outcome(&do_query("signed.com", RecordType::ANY)));
    assert_eq!(
        response.answers.len(),
        apex.len(),
        "영역 꼭대기의 RRset 만 남고 위 영역의 DS 는 빠져야 합니다"
    );

    let alias = at("alias.signed.com");
    tree.answer(
        "alias.signed.com",
        RecordType::ANY,
        ResponseCode::NoError,
        alias.clone(),
        Vec::new(),
    );
    let response =
        authenticated(layer.resolve_outcome(&do_query("alias.signed.com", RecordType::ANY)));
    assert_eq!(
        response.answers.len(),
        alias.len(),
        "ANY 의 답인 CNAME 을 따라갔습니다"
    );

    let forged: Vec<Record> = alias
        .into_iter()
        .map(|record| match record.rtype {
            RecordType::CNAME => Record {
                rdata: RData::Cname(name("www.example.com")),
                ..record
            },
            _ => record,
        })
        .collect();
    tree.answer(
        "alias.signed.com",
        RecordType::ANY,
        ResponseCode::NoError,
        forged,
        Vec::new(),
    );
    assert!(
        bogus(&layer.resolve_outcome(&do_query("alias.signed.com", RecordType::ANY))),
        "서명이 맞지 않는 RRset 이 섞인 ANY 답을 내보냈습니다"
    );
}

#[test]
/// A zone can publish a key set far larger than an answer, so the chain cache charges each name the
/// set it holds and keeps no more than its count of datagram-sized entries would.
fn chain_cache_charges_the_key_set_each_name_holds() {
    const KEY: usize = 512;
    let layer = layer_without_anchors(Arc::new(Canned {
        answers: std::collections::HashMap::new(),
        asked: std::sync::atomic::AtomicUsize::new(0),
    }));
    let key = Dnskey {
        flags: 257,
        protocol: 3,
        algorithm: 8,
        public_key: vec![7; KEY],
    };
    let verdict = ChainVerdict::Secure {
        keys: vec![key; 8].into(),
        apex: name("example"),
    };
    for index in 0..16_384 {
        layer.remember(&name(&format!("n{index}.example")), &verdict, u32::MAX, 0);
    }
    // Each name holds at least the key bytes of its set.
    let held = layer.chains.len();
    assert!(held > 0, "예산 안에 드는 체인도 저장하지 않았습니다");
    assert!(
        held * 8 * KEY <= CHAIN_CACHE_ENTRIES * crate::cache::ENTRY_ALLOWANCE,
        "무거운 체인이 예산을 넘게 남았습니다: {held}"
    );
}
