use super::*;
use crate::resolver::layers::testing::*;
use std::sync::atomic::Ordering;

use onetdns_authority::{parse_zone, Zone};
use onetdns_dnssec::sign::{sign_zone_with, DenialMode, Nsec3Params, SignAlgorithm, ZoneSigner};
use onetdns_dnssec::{
    prove_nodata, rrsigs_over, validate_answer, validate_denial, Denial, Dnskey, Rrsig,
    VerificationBudget, ZoneKeys,
};
use onetdns_proto::{Edns, Message, Name, RData, Record, RecordType, ResponseCode};

const NOW: u32 = 1_700_000_000;

struct Signed {
    layer: Over<AuthorityLayer>,
    apex: Name,
    key: Dnskey,
}

impl Signed {
    fn new(hosts: &str, algorithm: SignAlgorithm, mode: &DenialMode) -> Self {
        let text = format!("$TTL 300\n@ IN SOA ns1 admin 1 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.1\n{hosts}");
        let unsigned = parse_zone(&text, "sec.test").unwrap();
        let apex = unsigned.origin().clone();
        let signer = ZoneSigner::generate_with(apex.clone(), [9; 32], algorithm);
        let records: Vec<Record> = unsigned.all_records().collect();
        let signed = sign_zone_with(&records, &signer, NOW.into(), mode);
        Self {
            layer: over(Mock::new(9, 0), zone_layer(Zone::from_records(signed))),
            apex,
            key: signer.dnskey(),
        }
    }

    fn ask(&self, name: &str, qtype: RecordType) -> Message {
        self.layer.resolve(&self.asking(name, qtype)).unwrap()
    }

    fn asking(&self, name: &str, qtype: RecordType) -> Message {
        let mut request = query(&format!("{name}.sec.test"), qtype);
        let mut edns = Edns::default();
        edns.udp_payload = onetdns_proto::UNFRAGMENTED_UDP_PAYLOAD;
        edns.dnssec_ok = true;
        request.additionals.push(edns.try_to_record().unwrap());
        request
    }

    fn named(name: &str) -> Name {
        Name::from_str(&format!("{name}.sec.test")).unwrap()
    }

    fn keys(&self) -> ZoneKeys<'_> {
        ZoneKeys {
            apex: &self.apex,
            keys: std::slice::from_ref(&self.key),
            now: NOW,
            nsec3_max_iterations: 0,
        }
    }

    fn vouches(&self, name: &str, rtype: RecordType, answers: &[Record], proof: &[Record]) -> bool {
        let budget = &mut VerificationBudget::default();
        validate_answer(
            &Self::named(name),
            rtype,
            answers,
            proof,
            &self.keys(),
            budget,
        )
        .is_some()
    }

    fn denies(&self, name: &str, rtype: RecordType, answer: &Message) -> bool {
        let nxdomain = answer.header.rcode == ResponseCode::NXDomain.0;
        let budget = &mut VerificationBudget::default();
        let proof = &answer.authorities;
        let denial = validate_denial(
            &Self::named(name),
            rtype,
            nxdomain,
            proof,
            &self.keys(),
            budget,
        );
        matches!(denial, Denial::Proven { .. })
    }
}

fn denial_modes() -> [DenialMode; 2] {
    let salted = Nsec3Params {
        iterations: 0,
        salt: vec![0xab, 0xcd],
    };
    [DenialMode::Nsec, DenialMode::Nsec3(salted)]
}

#[test]
fn authority_layer_refers_below_root_delegation_without_hitting_backend() {
    let root_text = "$TTL 3600\n. IN SOA ns.root. host.root. 1 3600 900 604800 3600\n. IN NS ns.root.\nns.root. IN A 127.0.1.1\ntest. IN NS ns.test.\nns.test. IN A 127.0.2.1\n";
    let backend = Mock::new(9, 2);
    let layer = over(backend.clone(), zone_layer(parse_zone(root_text, ".")));

    let resp = layer
        .resolve(&query("a00.z0007.test", RecordType::A))
        .expect("리퍼럴 응답");
    assert_eq!(resp.header.rcode, ResponseCode::NoError.0);
    assert!(!resp.header.authoritative);
    assert!(resp.answers.is_empty());
    let server = RData::Ns(Name::from_str("ns.test").unwrap());
    assert!(resp.authorities.iter().any(|record| record.rdata == server));
    assert_eq!(
        backend.calls.load(Ordering::SeqCst),
        0,
        "위임은 백엔드로 넘기지 않고 권한 리퍼럴로 응답"
    );
}

const HOSTS: &str = "\
www IN A 10.0.0.2
web IN HTTPS 0 svc
svc IN HTTPS 1 . port=443
svc IN A 10.0.0.3
old IN DNAME target
www.target IN A 10.0.0.4
to-other-type IN CNAME v6
v6 IN AAAA 2001:db8::1
to-missing IN CNAME missing
*.wild IN A 10.0.0.5
to-wild IN CNAME host.wild
*.wildalias IN CNAME missing
leaf.empty IN A 10.0.0.6
";

#[test]
fn signed_authority_serves_validatable_dnssec() {
    const A: RecordType = RecordType::A;
    for mode in denial_modes() {
        let zone = Signed::new(HOSTS, SignAlgorithm::EcdsaP256, &mode);
        let answers: [(&str, &[(&str, RecordType)]); 4] = [
            ("www", &[("www", A)]),
            ("www.old", &[("old", RecordType::DNAME), ("www.target", A)]),
            ("host.wild", &[("host.wild", A)]),
            (
                "to-wild",
                &[("to-wild", RecordType::CNAME), ("host.wild", A)],
            ),
        ];
        for (asked, steps) in answers {
            let answer = zone.ask(asked, A);
            for &(owner, rtype) in steps {
                assert!(
                    zone.vouches(owner, rtype, &answer.answers, &answer.authorities),
                    "{asked}: {owner} {rtype:?} {mode:?}"
                );
            }
        }
        let synthesized = Signed::named("www.old");
        let renamed = zone.ask("www.old", A).answers;
        assert!(rrsigs_over(&renamed, &synthesized, RecordType::CNAME).is_empty());

        let binding = zone.ask("web", RecordType::HTTPS);
        for rtype in [RecordType::HTTPS, A] {
            assert!(zone.vouches("svc", rtype, &binding.additionals, &[]));
        }
        let plain = zone.layer.resolve(&query("www.sec.test", A)).unwrap();
        assert_eq!(
            plain.answers.len(),
            1,
            "DO 가 없는 질의에 서명을 실었습니다"
        );
    }
}

#[test]
fn signed_authority_proves_wildcard_and_empty_nonterminal_answers() {
    const EXISTS: ResponseCode = ResponseCode::NoError;
    for mode in denial_modes() {
        let zone = Signed::new(HOSTS, SignAlgorithm::EcdsaP256, &mode);
        for (asked, rtype, denied, rcode) in [
            ("host.wild", RecordType::AAAA, "host.wild", EXISTS),
            ("empty", RecordType::AAAA, "empty", EXISTS),
            ("to-other-type", RecordType::A, "v6", EXISTS),
            (
                "to-missing",
                RecordType::A,
                "missing",
                ResponseCode::NXDomain,
            ),
            ("nope", RecordType::A, "nope", ResponseCode::NXDomain),
        ] {
            let answer = zone.ask(asked, rtype);
            assert_eq!(answer.header.rcode, rcode.0, "{asked} {mode:?}");
            assert!(zone.denies(denied, rtype, &answer), "{asked} {mode:?}");
        }
    }
}

#[test]
fn a_signed_wildcard_answer_carries_each_proof_record_once() {
    for mode in denial_modes() {
        let zone = Signed::new(HOSTS, SignAlgorithm::EcdsaP256, &mode);
        for asked in ["host.wild", "host.wildalias"] {
            let section = zone.ask(asked, RecordType::A).authorities;
            assert!(
                !section.is_empty()
                    && (0..section.len()).all(|at| !section[..at].contains(&section[at])),
                "{asked} 의 증명에 같은 레코드가 두 번 들었습니다"
            );
        }
    }
}

#[test]
fn a_post_quantum_signed_answer_moves_to_tcp() {
    let zone = Signed::new(HOSTS, SignAlgorithm::MlDsa44, &DenialMode::Nsec);
    let request = zone.asking("www", RecordType::A);
    let full = zone.layer.resolve(&request).unwrap();

    let mut writer = onetdns_proto::Writer::with_limit(onetdns_runtime::SERVER_UDP_MAX);
    let udp = onetdns_runtime::Transport::Do53Udp;
    let udp = onetdns_runtime::encode_for(udp, &request, &full, &mut writer);
    let udp = Message::parse(udp).unwrap();
    assert!(
        udp.header.truncated && udp.answers.is_empty(),
        "UDP 는 TC 와 빈 답"
    );

    let tcp = Message::parse(&full.try_encode().unwrap()).unwrap();
    assert!(zone.vouches("www", RecordType::A, &tcp.answers, &[]));
    let mut signatures = tcp.answers.iter().filter_map(Rrsig::from_record);
    assert!(signatures.all(|signature| signature.algorithm == 18));
}

#[test]
fn signed_delegation_serves_ds_and_its_signature() {
    let delegations = "child IN NS ns.child\nchild IN NS ns2.child\nns.child IN A 10.0.0.2\nns2.child IN A 10.0.0.3\nchild IN TYPE43 \\# 4 000d0200\nplain IN NS ns.plain\nns.plain IN A 10.0.0.4\n";
    let zone = Signed::new(delegations, SignAlgorithm::EcdsaP256, &DenialMode::Nsec);
    let has = |section: &[Record], rtype| section.iter().any(|record| record.rtype == rtype);

    let secure = zone.ask("host.child", RecordType::A);
    assert!(!secure.header.authoritative);
    let section = &secure.authorities;
    assert!(zone.vouches("child", RecordType::DS, section, &[]));
    assert!(!has(section, RecordType::NSEC));
    assert!(
        rrsigs_over(section, &Signed::named("child"), RecordType::NS).is_empty(),
        "부모 zone의 delegation NS RRset은 서명하지 않음"
    );

    let insecure = zone.ask("host.plain", RecordType::A);
    assert!(!insecure.header.authoritative);
    assert!(!has(&insecure.authorities, RecordType::DS));
    let mut proof = insecure.authorities.clone();
    assert!(zone.vouches("plain", RecordType::NSEC, &proof, &[]));
    proof.retain(|record| record.rtype == RecordType::NSEC);
    assert_eq!(proof.len(), 1, "위임점 DS 부재증명만 첨부");
    let plain = Signed::named("plain");
    assert!(prove_nodata(&proof, &plain, RecordType::DS.0));

    let direct = zone.ask("child", RecordType::DS);
    assert!(direct.header.authoritative);
    assert!(zone.vouches("child", RecordType::DS, &direct.answers, &[]));
}
