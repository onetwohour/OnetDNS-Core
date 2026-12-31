use super::*;
use crate::native::ResolveOutcome;
use crate::resolver::layers::testing::*;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use onetdns_core::test_alloc::kept_blocks;
use onetdns_core::FilterVerdict;
use onetdns_proto::{DnsClass, Edns, Message, Name, RData, Record, RecordType, ResponseCode};

use crate::resolver::layers::answer_message;

#[test]
fn below_nxdomain_cache_preserves_raw_name_octets() {
    let layer = recursing(
        Mock::new(1, ResponseCode::NoError.0),
        BelowNxdomainLayer::new(16, 0, 86_400),
    );
    let first = Name::from_labels(vec![vec![0xff]]).unwrap();
    let second = Name::from_labels(vec![vec![0xfe]]).unwrap();
    let mut key = [0u8; 257];
    let key = name_class_key(&first, DnsClass::IN, &mut key).unwrap();
    layer.nx.insert(
        key,
        BelowNxEntry {
            expiry: Uptime::now() + Duration::from_secs(60),
            proof: Arc::from(vec![soa_record("example")]),
        },
        0,
    );

    let first_child = Name::from_labels(vec![b"child".to_vec(), vec![0xff]]).unwrap();
    let second_child = Name::from_labels(vec![b"child".to_vec(), vec![0xfe]]).unwrap();
    assert!(layer.ancestor_nx(&first_child, DnsClass::IN).is_some());
    assert!(layer.ancestor_nx(&first_child, DnsClass(3)).is_none());
    assert!(layer.ancestor_nx(&second_child, DnsClass::IN).is_none());
    assert_ne!(first.canonical_key(), second.canonical_key());
}

#[test]
fn below_nxdomain_synthesizes_descendants() {
    struct NxThenCount {
        calls: AtomicU32,
    }
    impl Resolver for NxThenCount {
        fn resolve(&self, req: &Message) -> Option<Message> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let q = req.questions.first().unwrap();
            let mut m = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);

            let qn = q.name.to_ascii_lower();
            if qn == "gone.example" || qn.ends_with(".gone.example") {
                m.header.rcode = ResponseCode::NXDomain.0;

                m.header.authentic_data = true;
                m.authorities = with_rrsigs(vec![
                    soa_record("example"),
                    nsec_record("example", "a.example", &[6, 46, 47]),
                    nsec_record("a.example", "z.example", &[6, 46, 47]),
                ]);
            }
            Some(m)
        }
    }
    let inner = Arc::new(NxThenCount {
        calls: AtomicU32::new(0),
    });
    let layer = recursing(inner.clone(), BelowNxdomainLayer::new(1024, 0, 86_400));

    let r = layer
        .resolve(&query("gone.example", RecordType::A))
        .unwrap();
    assert_eq!(r.header.rcode, ResponseCode::NXDomain.0);
    assert_eq!(inner.calls.load(Ordering::SeqCst), 1);

    let mut descendant = query("deep.sub.gone.example", RecordType::AAAA);
    descendant.additionals.push(
        Edns {
            dnssec_ok: true,
            ..Default::default()
        }
        .try_to_record()
        .unwrap(),
    );
    let r = layer.resolve(&descendant).unwrap();
    assert_eq!(r.header.rcode, ResponseCode::NXDomain.0);
    assert!(
        r.authorities
            .iter()
            .any(|record| record.rtype == RecordType::NSEC),
        "DO=1인 below-NXDOMAIN 응답은 원래 NSEC proof를 반환해야 함"
    );
    assert!(
        r.authorities
            .iter()
            .any(|record| record.rtype == RecordType::RRSIG),
        "DO=1인 below-NXDOMAIN 응답은 proof 서명도 반환해야 함"
    );
    assert_eq!(
        inner.calls.load(Ordering::SeqCst),
        1,
        "하위 질의는 업스트림 미호출"
    );

    let r = layer
        .resolve(&query("other.gone.example", RecordType::A))
        .unwrap();
    assert_eq!(r.header.rcode, ResponseCode::NXDomain.0);
    assert_eq!(r.authorities.len(), 1, "DO=0이면 SOA만 반환");
    assert_eq!(r.authorities[0].rtype, RecordType::SOA);
    assert_eq!(inner.calls.load(Ordering::SeqCst), 1);

    let r = layer
        .resolve(&query("live.example", RecordType::A))
        .unwrap();
    assert_eq!(r.header.rcode, ResponseCode::NoError.0);
    assert_eq!(inner.calls.load(Ordering::SeqCst), 2);
}

#[test]
fn below_nxdomain_keeps_only_the_records_its_proof_uses() {
    struct NxWithNoise {
        calls: AtomicU32,
    }
    impl Resolver for NxWithNoise {
        fn resolve(&self, req: &Message) -> Option<Message> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let q = req.questions.first()?;
            let mut m = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
            m.header.rcode = ResponseCode::NXDomain.0;
            m.header.authentic_data = true;
            let mut signed = vec![
                soa_record("example"),
                nsec_record("example", "a.example", &[6, 46, 47]),
                nsec_record("a.example", "z.example", &[6, 46, 47]),
            ];
            signed.extend(
                (0..20).map(|i| {
                    nsec_record(&format!("z{i}.example"), &format!("z{i}a.example"), &[47])
                }),
            );
            m.authorities = with_rrsigs(signed);
            m.authorities
                .push(nsec_record("zz.example", "zzz.example", &[47]));
            Some(m)
        }
    }
    let inner = Arc::new(NxWithNoise {
        calls: AtomicU32::new(0),
    });
    let layer = recursing(inner.clone(), BelowNxdomainLayer::new(1024, 0, 86_400));
    layer.resolve(&query("gone.example", RecordType::A));

    let mut descendant = query("deep.gone.example", RecordType::A);
    descendant.additionals.push(
        Edns {
            dnssec_ok: true,
            ..Default::default()
        }
        .try_to_record()
        .unwrap(),
    );
    let r = layer.resolve(&descendant).unwrap();
    assert_eq!(
        inner.calls.load(Ordering::SeqCst),
        1,
        "증명과 무관한 NSEC 때문에 NXDOMAIN 을 기억하지 않았습니다"
    );
    let count = |rtype| r.authorities.iter().filter(|r| r.rtype == rtype).count();
    assert_eq!(
        (
            count(RecordType::SOA),
            count(RecordType::NSEC),
            count(RecordType::RRSIG)
        ),
        (1, 2, 3),
        "증명에 쓰지 않은 레코드까지 저장했습니다"
    );
}

struct SignedNx {
    calls: AtomicU32,
}
impl Resolver for SignedNx {
    fn resolve(&self, req: &Message) -> Option<Message> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let q = req.questions.first().unwrap();
        let mut m = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
        m.header.rcode = ResponseCode::NXDomain.0;
        m.header.authentic_data = true;
        m.authorities = with_rrsigs(vec![
            soa_record("example"),
            nsec_record("example", "a.example", &[6, 46, 47]),
            nsec_record("a.example", "z.example", &[6, 46, 47]),
        ]);
        Some(m)
    }
}

#[test]
fn an_nxdomain_with_a_nameserver_rule_is_passed_up_stripped_and_not_remembered() {
    let inner = Arc::new(SignedNx {
        calls: AtomicU32::new(0),
    });
    let layer = recursing(inner.clone(), BelowNxdomainLayer::new(1024, 0, 86_400));

    let ruled = |request: &Message| {
        ResolveOutcome::NsRule(inner.resolve(request).unwrap(), FilterVerdict::Drop)
    };
    let outcome = layer.resolve_with(&query("gone.example", RecordType::A), ruled);
    assert!(
        matches!(&outcome, ResolveOutcome::NsRule(m, FilterVerdict::Drop)
            if m.authorities.iter().all(|r| r.rtype == RecordType::SOA)),
        "DO 없이 물은 클라이언트에게는 규칙이 붙은 답에서도 DNSSEC 레코드를 걷어 내야 합니다"
    );
    layer.resolve_with(&query("deep.gone.example", RecordType::A), ruled);
    assert_eq!(
        inner.calls.load(Ordering::SeqCst),
        2,
        "규칙과 함께 온 NXDOMAIN으로 아래 이름에 답하면 안 됩니다"
    );
}

#[test]
fn below_nxdomain_learns_from_clients_without_do() {
    let inner = Arc::new(SignedNx {
        calls: AtomicU32::new(0),
    });
    let layer = recursing(inner.clone(), BelowNxdomainLayer::new(1024, 0, 86_400));

    let r = layer
        .resolve(&query("gone.example", RecordType::A))
        .unwrap();
    assert!(
        r.authorities
            .iter()
            .all(|record| record.rtype == RecordType::SOA),
        "DO가 없던 클라이언트에게는 증명을 내보내지 않는다"
    );
    layer
        .resolve(&query("deep.gone.example", RecordType::A))
        .unwrap();
    assert_eq!(
        inner.calls.load(Ordering::SeqCst),
        1,
        "DO 없는 첫 질의에서 배운 증명으로 하위 이름에 답해야 한다"
    );
}

#[test]
fn below_nxdomain_caches_the_terminal_alias_target() {
    struct AliasNx {
        calls: AtomicU32,
    }
    impl Resolver for AliasNx {
        fn resolve(&self, req: &Message) -> Option<Message> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let q = req.questions.first()?;
            let mut response = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
            if q.name
                .eq_ignore_case(&Name::from_str("alias.example").unwrap())
            {
                response.header.rcode = ResponseCode::NXDomain.0;
                response.header.authentic_data = true;
                response.answers = with_rrsigs(vec![Record::new(
                    q.name.clone(),
                    3600,
                    RData::Cname(Name::from_str("missing.example").unwrap()),
                )]);
                response.authorities = with_rrsigs(vec![
                    soa_record("example"),
                    nsec_record("example", "a.example", &[6, 46, 47]),
                    nsec_record("a.example", "z.example", &[6, 46, 47]),
                ]);
            }
            Some(response)
        }
    }

    let inner = Arc::new(AliasNx {
        calls: AtomicU32::new(0),
    });
    let layer = recursing(inner.clone(), BelowNxdomainLayer::new(16, 0, 86_400));
    assert_eq!(
        layer
            .resolve(&query("alias.example", RecordType::A))
            .unwrap()
            .header
            .rcode,
        ResponseCode::NXDomain.0
    );

    assert_eq!(
        layer
            .resolve(&query("child.alias.example", RecordType::A))
            .unwrap()
            .header
            .rcode,
        ResponseCode::NoError.0,
        "CNAME owner가 아니라 alias chain의 마지막 denied name에 cut을 저장해야 함"
    );
    assert_eq!(inner.calls.load(Ordering::SeqCst), 2);

    assert_eq!(
        layer
            .resolve(&query("child.missing.example", RecordType::AAAA))
            .unwrap()
            .header
            .rcode,
        ResponseCode::NXDomain.0
    );
    assert_eq!(
        inner.calls.load(Ordering::SeqCst),
        2,
        "denied alias target의 하위 이름은 캐시에서 응답"
    );
}

#[test]
fn below_nxdomain_honors_configured_negative_ttl_bounds() {
    struct ShortNx;
    impl Resolver for ShortNx {
        fn resolve(&self, req: &Message) -> Option<Message> {
            let q = req.questions.first()?;
            let mut message = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
            message.header.rcode = ResponseCode::NXDomain.0;
            message.header.authentic_data = true;
            let mut soa = soa_record("example");
            let RData::Soa(data) = &mut soa.rdata else {
                unreachable!();
            };
            data.minimum = 2;
            message.authorities = with_rrsigs(vec![
                soa,
                nsec_record("example", "a.example", &[6, 46, 47]),
                nsec_record("a.example", "z.example", &[6, 46, 47]),
            ]);
            Some(message)
        }
    }

    let layer = recursing(Arc::new(ShortNx), BelowNxdomainLayer::new(16, 5, 5));
    layer.resolve(&query("gone.example", RecordType::A));

    let gone = Name::from_str("gone.example").unwrap();
    let mut key = [0u8; 257];
    let key = name_class_key(&gone, DnsClass::IN, &mut key).unwrap();
    let entry = layer
        .nx
        .with(key, BelowNxEntry::clone)
        .expect("below-NXDOMAIN 저장");
    assert_eq!(
        entry
            .proof
            .iter()
            .find(|record| record.rtype == RecordType::SOA)
            .unwrap()
            .ttl,
        5
    );
    assert!(entry.expiry <= Uptime::now() + Duration::from_secs(5));
}

#[test]
fn below_nxdomain_charges_what_a_proof_holds() {
    const SIGNATURE: usize = 1_200;
    struct HeavyNx;
    impl Resolver for HeavyNx {
        fn resolve(&self, req: &Message) -> Option<Message> {
            let q = req.questions.first()?;
            let mut message = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
            message.header.rcode = ResponseCode::NXDomain.0;
            message.header.authentic_data = true;
            let records = vec![
                soa_record("example"),
                nsec_record("example", "a.example", &[6, 46, 47]),
                nsec_record("a.example", "z.example", &[6, 46, 47]),
            ];
            let signatures: Vec<Record> = records
                .iter()
                .map(|record| {
                    let mut signature = rrsig_record(record);
                    let RData::Unknown(_, rdata) = &mut signature.rdata else {
                        unreachable!();
                    };
                    rdata.resize(rdata.len() + SIGNATURE, 0);
                    signature
                })
                .collect();
            message.authorities = records.into_iter().chain(signatures).collect();
            Some(message)
        }
    }

    let cap = 64;
    let layer = recursing(Arc::new(HeavyNx), BelowNxdomainLayer::new(cap, 0, 86_400));
    for index in 0..1_024 {
        layer.resolve(&query(&format!("n{index}.example"), RecordType::A));
    }
    let held = layer.nx.len();
    assert!(held > 0, "예산 안에 드는 증명도 저장하지 않았습니다");
    assert!(
        held * 3 * SIGNATURE <= cap * crate::cache::ENTRY_ALLOWANCE,
        "무거운 증명이 예산을 넘게 남았습니다: {held}"
    );
}

#[test]
fn a_proof_counts_what_it_holds() {
    for records in 0..3 {
        let entry = || BelowNxEntry {
            expiry: Uptime::now(),
            proof: std::iter::repeat_with(|| soa_record("example"))
                .take(records)
                .collect(),
        };
        assert_eq!(entry().heap_bytes(), kept_blocks(entry), "{records}");
    }
}

#[test]
fn nothing_is_learned_once_the_settings_take_all_the_memory() {
    if !crate::testing::in_child() {
        return crate::testing::run_alone(
            "resolver::layers::below_nxdomain::tests::nothing_is_learned_once_the_settings_take_all_the_memory",
        );
    }
    let layer = BelowNxdomainLayer::new(64, 0, 86_400);
    let learn = || {
        let mut response = answer_message(
            1,
            Name::from_str("missing.example").unwrap(),
            RecordType::A,
            vec![],
        );
        response.header.rcode = ResponseCode::NXDomain.0;
        response.header.authentic_data = true;
        response.authorities = with_rrsigs(vec![
            soa_record("example"),
            nsec_record("example", "a.example", &[6, 46, 47]),
            nsec_record("a.example", "z.example", &[6, 46, 47]),
        ]);
        layer.learn(&query("missing.example", RecordType::A), &response);
        layer.nx.len()
    };
    assert_eq!(learn(), 1);
    let _taken = crate::testing::settings_that_take_all_the_memory();
    assert_eq!(learn(), 0);
}

#[test]
fn below_nxdomain_never_caches_zero_ttl_soa() {
    struct ZeroTtlNx {
        calls: AtomicU32,
    }
    impl Resolver for ZeroTtlNx {
        fn resolve(&self, req: &Message) -> Option<Message> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let q = req.questions.first().unwrap();
            let mut message = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
            message.header.rcode = ResponseCode::NXDomain.0;
            message.header.authentic_data = true;
            let mut soa = soa_record("example");
            soa.ttl = 0;
            message.authorities = with_rrsigs(vec![
                soa,
                nsec_record("example", "a.example", &[6, 46, 47]),
                nsec_record("a.example", "z.example", &[6, 46, 47]),
            ]);
            Some(message)
        }
    }

    let inner = Arc::new(ZeroTtlNx {
        calls: AtomicU32::new(0),
    });
    let layer = recursing(inner.clone(), BelowNxdomainLayer::new(16, 0, 86_400));
    layer.resolve(&query("gone.example", RecordType::A));
    layer.resolve(&query("child.gone.example", RecordType::AAAA));

    assert_eq!(inner.calls.load(Ordering::SeqCst), 2);
    assert_eq!(layer.nx.len(), 0);
}

#[test]
fn below_nxdomain_requires_replayable_signed_proof() {
    let denied_name = Name::from_str("gone.example").unwrap();
    let mut response = answer_message(1, denied_name.clone(), RecordType::A, vec![]);
    response.header.rcode = ResponseCode::NXDomain.0;
    response.header.authentic_data = true;
    response.authorities = with_rrsigs(vec![soa_record("example")]);

    assert!(
        BelowNxdomainLayer::authenticated_proof(&response, &denied_name, DnsClass::IN).is_none()
    );
}

#[test]
fn a_query_meets_what_was_learned_before_the_recursor() {
    use crate::native::testing::recursion;
    use crate::native::Base;
    use onetdns_core::test_sockets::udp_server;

    let asked = Arc::new(AtomicU32::new(0));
    let counted = asked.clone();
    let root = udp_server(([127, 0, 0, 1], 0), move |request| {
        counted.fetch_add(1, Ordering::SeqCst);
        let mut answer = Mock::new(1, 0).resolve(request)?;
        answer.header.authoritative = true;
        answer.answers = with_rrsigs(answer.answers);
        Some(answer)
    });
    let recursor = onetdns_recurse::Recursor::new(vec![root], Duration::from_secs(2))
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    let base = Base::Recurse(recursion(recursor, None));
    let layer = over(base, BelowNxdomainLayer::new(16, 0, 86_400));

    let gone = query("gone.example", RecordType::A);
    let signed = SignedNx {
        calls: AtomicU32::new(0),
    };
    layer.learn(&gone, &signed.resolve(&gone).unwrap());
    let denied = layer.resolve(&query("deep.gone.example", RecordType::A));
    assert_eq!(denied.unwrap().header.rcode, ResponseCode::NXDomain.0);
    assert_eq!(asked.load(Ordering::SeqCst), 0);

    let mut request = query("other", RecordType::A);
    assert_eq!(layer.resolve(&request).unwrap().answers.len(), 1);
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    let edns = Edns {
        dnssec_ok: true,
        ..Default::default()
    };
    request.additionals.push(edns.try_to_record().unwrap());
    assert_eq!(layer.resolve(&request).unwrap().answers.len(), 2);
}
