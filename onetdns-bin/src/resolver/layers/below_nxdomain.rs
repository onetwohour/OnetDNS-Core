//! RFC 8020: answers names below an NXDOMAIN name with a synthesized NXDOMAIN.

use std::sync::Arc;
use std::time::Duration;

use onetdns_core::Uptime;
use onetdns_proto::{DnsClass, Edns, Message, Name, RData, Record, RecordType, ResponseCode};

use super::{
    answer_message, is_zone_ancestor, name_class_key, nsec3_has_optout, outcome_to_option,
    retarget_message, suffix_starts, with_dnssec_records,
};
use crate::cache::BoundedReadMostly;
use crate::native::{ResolveFailure, ResolveOutcome, Resolver};

#[derive(Clone)]
struct BelowNxEntry {
    expiry: Uptime,
    /// Copied as is into synthesized answers.
    proof: Arc<[Record]>,
}

impl BelowNxEntry {
    /// Bytes the entry holds in memory, itself and the proof.
    fn footprint(&self) -> usize {
        std::mem::size_of::<Self>() + self.proof.iter().map(Record::footprint).sum::<usize>()
    }
}

/// When a name does not exist, no name below it can, so one confirmed NXDOMAIN answers every query
/// below it without asking upstream.
pub struct BelowNxdomainLayer {
    inner: Arc<dyn Resolver>,
    /// Keyed by `name_class_key`. Read for every ancestor of every query, so reads take no lock;
    /// an expired entry is skipped there and replaced or evicted by a later write.
    nx: BoundedReadMostly<BelowNxEntry>,
    neg_min_ttl: u32,
    neg_max_ttl: u32,
}

impl BelowNxdomainLayer {
    pub fn new(inner: Arc<dyn Resolver>, cap: usize, neg_min_ttl: u32, neg_max_ttl: u32) -> Self {
        BelowNxdomainLayer {
            inner,
            nx: BoundedReadMostly::new(cap),
            neg_min_ttl,
            neg_max_ttl,
        }
    }

    /// The nearest ancestor below the root with an NXDOMAIN on record.
    fn ancestor_nx(&self, qname: &Name, qclass: DnsClass) -> Option<BelowNxEntry> {
        let mut key = [0u8; 257];
        let key = name_class_key(qname, qclass, &mut key)?;
        let now = Uptime::now();
        for start in suffix_starts(key).skip(1) {
            let ancestor = &key[start..];
            if ancestor[0] == 0 {
                break;
            }
            let found = self.nx.with(ancestor, |entry| {
                (entry.expiry > now).then(|| entry.clone())
            });
            if let Some(entry) = found.flatten() {
                return Some(entry);
            }
        }
        None
    }

    /// A validating client accepts the synthesized answer only when the proof also covers the
    /// queried name; any other proof makes it reject the answer. The proof keeps the SOA and the
    /// records that deny the name, each with the signatures over it.
    fn authenticated_proof(
        response: &Message,
        denied_name: &Name,
        qclass: DnsClass,
    ) -> Option<Vec<Record>> {
        let mut relevant_soa = response.authorities.iter().filter(|record| {
            record.class == qclass
                && record.rtype == RecordType::SOA
                && is_zone_ancestor(&record.name, denied_name)
        });
        let soa = relevant_soa.next()?;
        if relevant_soa.next().is_some() {
            return None;
        }
        let in_zone = |rtype: RecordType| -> Vec<Record> {
            response
                .authorities
                .iter()
                .filter(|record| {
                    record.class == qclass
                        && record.rtype == rtype
                        && is_zone_ancestor(&soa.name, &record.name)
                })
                .cloned()
                .collect()
        };
        let denial = match onetdns_dnssec::nsec_name_nonexistent_proof(
            &in_zone(RecordType::NSEC),
            denied_name,
        ) {
            Some(denial) => denial,
            None => {
                let nsec3 = in_zone(RecordType::NSEC3);
                if nsec3_has_optout(&nsec3) {
                    return None;
                }
                onetdns_dnssec::nsec3_name_nonexistent_proof(&nsec3, denied_name)?
            }
        };
        let mut proof = vec![soa.clone()];
        proof.extend(denial);
        let signs = |signature: &Record, type_covered: u16, covered: &Record| {
            covered.name.eq_ignore_case(&signature.name) && covered.rtype.0 == type_covered
        };
        let now = onetdns_core::unix_now() as u32;
        let signatures: Vec<(&Record, u16)> = response
            .authorities
            .iter()
            .filter(|record| record.class == qclass && record.rtype == RecordType::RRSIG)
            .filter_map(|record| {
                let signature = onetdns_dnssec::Rrsig::from_record(record)?;
                (onetdns_dnssec::rrsig_time_valid(&signature, now)
                    && proof
                        .iter()
                        .any(|covered| signs(record, signature.type_covered, covered)))
                .then_some((record, signature.type_covered))
            })
            .collect();
        let unsigned = proof.iter().any(|covered| {
            !signatures
                .iter()
                .any(|&(signature, type_covered)| signs(signature, type_covered, covered))
        });
        if unsigned {
            return None;
        }
        proof.extend(
            signatures
                .into_iter()
                .map(|(signature, _)| signature.clone()),
        );
        Some(proof)
    }
}

impl Resolver for BelowNxdomainLayer {
    fn resolve(&self, req: &Message) -> Option<Message> {
        outcome_to_option(self.resolve_outcome(req))
    }

    fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
        let Some(q) = req.questions.first() else {
            return ResolveOutcome::Failure(ResolveFailure::Permanent(None));
        };
        if let Some(entry) = self.ancestor_nx(&q.name, q.qclass) {
            let mut m = answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
            m.header.rcode = ResponseCode::NXDomain.0;
            m.header.authentic_data = true;
            let ttl = entry
                .expiry
                .saturating_duration_since(Uptime::now())
                .as_secs() as u32;
            let dnssec_ok = req
                .opt()
                .and_then(Edns::from_record)
                .is_some_and(|edns| edns.dnssec_ok);
            m.authorities = entry
                .proof
                .iter()
                .filter(|record| dnssec_ok || record.rtype == RecordType::SOA)
                .cloned()
                .map(|mut record| {
                    record.ttl = record.ttl.min(ttl);
                    record
                })
                .collect();
            return ResolveOutcome::Response(retarget_message(m, req));
        }
        let outcome = self.inner.resolve_outcome(&with_dnssec_records(req));
        // An NXDOMAIN that came with a name server rule would answer the names below it without
        // the rule.
        if let ResolveOutcome::Response(resp) = &outcome {
            self.remember(req, q.qclass, resp);
        }
        outcome.map_answer(|resp| crate::native::strip_dnssec_unless_requested(req, resp))
    }
}

impl BelowNxdomainLayer {
    /// Only AD-validated NXDOMAIN answers are remembered.
    fn remember(&self, req: &Message, qclass: DnsClass, resp: &Message) {
        if resp.header.rcode == ResponseCode::NXDomain.0 && resp.header.authentic_data {
            let signature_ttl =
                crate::cache::dnssec_ttl_cap(&resp.answers, &resp.authorities, &resp.additionals);
            let denied_name = onetdns_proto::alias::chain_end(req, &resp.answers);
            if let (Some(signature_ttl), Some(denied_name)) = (signature_ttl, denied_name) {
                let Some(mut proof) = Self::authenticated_proof(resp, &denied_name, qclass) else {
                    return;
                };
                let Some((soa_ttl, soa_minimum)) = proof.iter().find_map(|record| {
                    let RData::Soa(soa) = &record.rdata else {
                        return None;
                    };
                    Some((record.ttl, soa.minimum))
                }) else {
                    return;
                };
                let ttl = soa_ttl
                    .min(soa_minimum)
                    .clamp(self.neg_min_ttl, self.neg_max_ttl)
                    .min(signature_ttl);
                if ttl == 0 {
                    return;
                }
                for record in &mut proof {
                    record.ttl = ttl;
                }
                let mut key = [0u8; 257];
                let Some(key) = name_class_key(&denied_name, qclass, &mut key) else {
                    return;
                };
                let entry = BelowNxEntry {
                    expiry: Uptime::now() + Duration::from_secs(u64::from(ttl)),
                    proof: proof.into(),
                };
                let bytes = entry.footprint();
                self.nx.insert(key, entry, bytes);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolver::layers::test_support::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use onetdns_core::FilterVerdict;
    use onetdns_proto::{DnsClass, Edns, Message, Name, RData, Record, RecordType, ResponseCode};

    use crate::native::Resolver;
    use crate::resolver::layers::answer_message;

    #[test]
    fn below_nxdomain_cache_preserves_raw_name_octets() {
        let layer = BelowNxdomainLayer::new(Mock::new(1, ResponseCode::NoError.0), 16, 0, 86_400);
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
        let layer = BelowNxdomainLayer::new(inner.clone() as Arc<dyn Resolver>, 1024, 0, 86_400);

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
                signed.extend((0..20).map(|i| {
                    nsec_record(&format!("z{i}.example"), &format!("z{i}a.example"), &[47])
                }));
                m.authorities = with_rrsigs(signed);
                m.authorities
                    .push(nsec_record("zz.example", "zzz.example", &[47]));
                Some(m)
            }
        }
        let inner = Arc::new(NxWithNoise {
            calls: AtomicU32::new(0),
        });
        let layer = BelowNxdomainLayer::new(inner.clone() as Arc<dyn Resolver>, 1024, 0, 86_400);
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

    #[test]
    /// An NXDOMAIN that came with a name server rule would answer the names below it without the
    /// rule.
    fn an_nxdomain_with_a_nameserver_rule_is_passed_up_stripped_and_not_remembered() {
        struct RuledNx {
            calls: AtomicU32,
        }
        impl Resolver for RuledNx {
            fn resolve(&self, _req: &Message) -> Option<Message> {
                None
            }

            fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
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
                ResolveOutcome::NsRule(m, FilterVerdict::Drop)
            }
        }
        let inner = Arc::new(RuledNx {
            calls: AtomicU32::new(0),
        });
        let layer = BelowNxdomainLayer::new(inner.clone() as Arc<dyn Resolver>, 1024, 0, 86_400);

        let outcome = layer.resolve_outcome(&query("gone.example", RecordType::A));
        assert!(
            matches!(&outcome, ResolveOutcome::NsRule(m, FilterVerdict::Drop)
                if m.authorities.iter().all(|r| r.rtype == RecordType::SOA)),
            "DO 없이 물은 클라이언트에게는 규칙이 붙은 답에서도 DNSSEC 레코드를 걷어 내야 합니다"
        );
        layer.resolve_outcome(&query("deep.gone.example", RecordType::A));
        assert_eq!(
            inner.calls.load(Ordering::SeqCst),
            2,
            "규칙과 함께 온 NXDOMAIN으로 아래 이름에 답하면 안 됩니다"
        );
    }

    #[test]
    /// Backends strip NSEC and RRSIG from answers to requests without DO; asking with the request
    /// as received would learn nothing from most clients.
    fn below_nxdomain_learns_from_clients_without_do() {
        /// Strips DNSSEC records for requests without DO, as the backends do.
        struct StrippingBackend {
            calls: AtomicU32,
        }
        impl Resolver for StrippingBackend {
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
                crate::native::strip_dnssec_unless_requested(req, &mut m);
                Some(m)
            }
        }
        let inner = Arc::new(StrippingBackend {
            calls: AtomicU32::new(0),
        });
        let layer = BelowNxdomainLayer::new(inner.clone() as Arc<dyn Resolver>, 1024, 0, 86_400);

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
        let layer = BelowNxdomainLayer::new(inner.clone(), 16, 0, 86_400);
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

        let layer = BelowNxdomainLayer::new(Arc::new(ShortNx), 16, 5, 5);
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
    /// A signer can attach signatures far larger than an answer to a proof, so each proof is
    /// charged what it holds and the layer keeps no more than its count of datagram-sized proofs
    /// would.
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
        let layer = BelowNxdomainLayer::new(Arc::new(HeavyNx), cap, 0, 86_400);
        for index in 0..1_024 {
            layer.resolve(&query(&format!("n{index}.example"), RecordType::A));
        }
        // Each proof holds at least its three signatures.
        let held = layer.nx.len();
        assert!(held > 0, "예산 안에 드는 증명도 저장하지 않았습니다");
        assert!(
            held * 3 * SIGNATURE <= cap * crate::cache::ENTRY_ALLOWANCE,
            "무거운 증명이 예산을 넘게 남았습니다: {held}"
        );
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
        let layer = BelowNxdomainLayer::new(inner.clone() as Arc<dyn Resolver>, 16, 0, 86_400);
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
            BelowNxdomainLayer::authenticated_proof(&response, &denied_name, DnsClass::IN)
                .is_none()
        );
    }
}
