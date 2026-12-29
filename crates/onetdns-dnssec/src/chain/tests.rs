use super::*;
use ed25519_dalek::Signer;
use onetdns_proto::RData;

use crate::records::DS_DIGEST_CALLS;
use crate::testing::{a_record, dnskey_rec, nsec_record, p256_key, rrsig_rec, sign, test_key};
use crate::{signed_data, verify_rrsig};

/// The tag sums the RDATA's 16-bit words, so fixing the sum of the first two words gives
/// distinct keys one tag, as a KeyTrap attack would.
fn colliding_keys(count: usize, algorithm: u8) -> Vec<Dnskey> {
    (0..count)
        .map(|i| {
            let mut public_key = vec![0u8; 32];
            let first = i as u16 + 1;
            let second = 0x8000u16 - first;
            public_key[0..2].copy_from_slice(&first.to_be_bytes());
            public_key[2..4].copy_from_slice(&second.to_be_bytes());
            Dnskey {
                flags: 256,
                protocol: 3,
                algorithm,
                public_key,
            }
        })
        .collect()
}

#[test]
fn colliding_key_tags_cannot_force_unbounded_verifications() {
    let keys = colliding_keys(64, 15);
    let tag = keys[0].key_tag();
    assert!(
        keys.iter().all(|k| k.key_tag() == tag),
        "픽스처가 tag를 겹치게 만들지 못했다"
    );

    let rrset = vec![a_record("victim.test.", 3600, [10, 0, 0, 1])];
    let sigs: Vec<Rrsig> = (0..64)
        .map(|i| Rrsig {
            type_covered: 1,
            algorithm: 15,
            labels: 2,
            original_ttl: 3600,
            expiration: 0x7FFF_FFFF,
            inception: 0,
            key_tag: tag,
            signer: Name::from_str("victim.test.").unwrap(),
            signature: vec![i as u8; 64],
        })
        .collect();

    let started = std::time::Instant::now();
    let verdict = validate_rrset_in_zone(
        &rrset,
        &sigs,
        &keys,
        &Name::from_str("victim.test.").unwrap(),
        1_000,
    );
    let elapsed = started.elapsed();
    assert!(verdict.is_err(), "위조 서명이 통과하면 안 된다");

    assert!(
        elapsed < std::time::Duration::from_millis(200),
        "검증 예산이 걸리지 않았다: {elapsed:?}"
    );
}

#[test]
fn unrelated_rrsigs_do_not_consume_the_verification_budget() {
    let (sk, key) = p256_key(91);
    let owner = "host.example.";
    let answer = vec![a_record(owner, 3600, [192, 0, 2, 91])];
    let unrelated = vec![Record::new(
        Name::from_str(owner).unwrap(),
        3600,
        RData::Aaaa("2001:db8::91".parse().unwrap()),
    )];
    let unrelated_sig = sign(&sk, &key, "example.", RecordType::AAAA.0, &unrelated);
    assert_eq!(
        verify_rrsig(&unrelated, &unrelated_sig, &key),
        Ok(()),
        "공격 픽스처의 무관 서명 자체는 정상이어야 한다"
    );

    let mut signatures = vec![unrelated_sig; 3];
    signatures.push(sign(&sk, &key, "example.", RecordType::A.0, &answer));
    assert!(
        validate_rrset_in_zone(
            &answer,
            &signatures,
            &[key],
            &Name::from_str("example.").unwrap(),
            1,
        )
        .is_ok(),
        "다른 타입을 덮는 RRSIG는 이 RRset의 공개키 예산과 무관하다"
    );
}

#[test]
fn rollover_sized_key_set_still_validates() {
    let (sk, key) = test_key();
    let rrset = vec![a_record("host.example.", 3600, [10, 0, 0, 1])];
    let mut rrsig = Rrsig {
        type_covered: 1,
        algorithm: 15,
        labels: 2,
        original_ttl: 3600,
        expiration: 0x7FFF_FFFF,
        inception: 0,
        key_tag: key.key_tag(),
        signer: Name::from_str("example.").unwrap(),
        signature: vec![],
    };
    let data = signed_data(&rrsig, &rrset);
    rrsig.signature = sk.sign(&data).to_bytes().to_vec();

    let mut keys = colliding_keys(3, 15);
    for k in &mut keys {
        let mut bytes = k.public_key.clone();
        bytes.resize(key.public_key.len(), 0);
        k.public_key = bytes;
    }
    keys.push(key);
    assert!(
        validate_rrset(&rrset, &[rrsig], &keys, 1_000).is_ok(),
        "정상 롤오버 규모의 키 집합이 예산에 걸리면 안 된다"
    );
}

#[test]
fn dnskey_set_rejects_unusable_ksk_even_when_the_ds_matches() {
    let (sk, key) = p256_key(77);
    let zone = Name::from_str("example").unwrap();

    let good = dnskey_rec("example", &key);
    let good_sig = sign(&sk, &key, "example", RecordType::DNSKEY.0, &[good.clone()]);
    let good_ds = Ds::from_dnskey(&key, &zone, 2).unwrap();
    assert!(
        validate_dnskey_set(&[good], &[good_sig], &[good_ds], &zone, 1).is_ok(),
        "온전한 KSK는 받아들여야 한다"
    );

    let mut wrong_protocol = key.clone();
    wrong_protocol.protocol = 2;
    let mut not_zone_key = key.clone();
    not_zone_key.flags &= !0x0100;
    let mut revoked = key.clone();
    revoked.flags |= 0x0080;
    for unusable in [wrong_protocol, not_zone_key, revoked] {
        let record = dnskey_rec("example", &unusable);
        let sig = sign(
            &sk,
            &unusable,
            "example",
            RecordType::DNSKEY.0,
            &[record.clone()],
        );
        let ds = Ds::from_dnskey(&unusable, &zone, 2).unwrap();
        assert_eq!(
            validate_dnskey_set(&[record], &[sig], &[ds], &zone, 1),
            Err(DnssecError::Invalid),
            "flags={:#06x} protocol={}",
            unusable.flags,
            unusable.protocol
        );
    }
}

type MlDsa44Key = onetdns_core::ml_dsa::SigningKey<onetdns_core::ml_dsa::MlDsa44>;

fn ml_dsa_key(seed: u8) -> (MlDsa44Key, Dnskey) {
    let sk = MlDsa44Key::from_seed(&[seed; 32]);
    let dnskey = Dnskey {
        flags: 257,
        protocol: 3,
        algorithm: 18,
        public_key: sk.public_key().to_vec(),
    };
    (sk, dnskey)
}

fn sign_ml_dsa(
    sk: &MlDsa44Key,
    key: &Dnskey,
    signer: &str,
    type_covered: u16,
    rrset: &[Record],
) -> Rrsig {
    let mut rrsig = Rrsig {
        type_covered,
        algorithm: 18,
        labels: rrset[0].name.num_labels() as u8,
        original_ttl: 3600,
        expiration: 0x7FFF_FFFF,
        inception: 0,
        key_tag: key.key_tag(),
        signer: Name::from_str(signer).unwrap(),
        signature: vec![],
    };
    rrsig.signature = sk.sign(&signed_data(&rrsig, rrset));
    rrsig
}

#[test]
/// The zone is signed with P-256 and ML-DSA-44, and its DS set names both. A valid P-256 path
/// must not stand in for a broken ML-DSA-44 one, and the keys trusted afterwards are the
/// ML-DSA-44 ones only, so the zone's data needs an ML-DSA-44 signature too. A DS set naming
/// only P-256 keeps the any-algorithm rule.
fn a_post_quantum_ds_requires_a_post_quantum_path() {
    const ZONE: &str = "pq.example.";
    let zone = Name::from_str(ZONE).unwrap();
    let (classic_sk, classic) = p256_key(81);
    let (pq_sk, pq) = ml_dsa_key(82);
    let dnskeys = vec![dnskey_rec(ZONE, &classic), dnskey_rec(ZONE, &pq)];
    let classic_sig = sign(&classic_sk, &classic, ZONE, RecordType::DNSKEY.0, &dnskeys);
    let pq_sig = sign_ml_dsa(&pq_sk, &pq, ZONE, RecordType::DNSKEY.0, &dnskeys);
    let mut broken_pq_sig = pq_sig.clone();
    broken_pq_sig.signature[100] ^= 1;
    let both_ds = vec![
        Ds::from_dnskey(&classic, &zone, 2).unwrap(),
        Ds::from_dnskey(&pq, &zone, 2).unwrap(),
    ];
    let classic_ds = vec![both_ds[0].clone()];

    let keys = validate_dnskey_set(
        &dnskeys,
        &[classic_sig.clone(), pq_sig.clone()],
        &both_ds,
        &zone,
        1,
    )
    .expect("ML-DSA-44 경로가 유효하면 통과해야 합니다");
    assert_eq!(keys, vec![pq.clone()], "ML-DSA-44 키만 신뢰해야 합니다");

    assert_eq!(
        validate_dnskey_set(
            &dnskeys,
            &[classic_sig.clone(), broken_pq_sig.clone()],
            &both_ds,
            &zone,
            1,
        ),
        Err(DnssecError::BadSignature),
        "P-256 경로만 유효하면 다운그레이드로 거부해야 합니다"
    );

    let answer = vec![Record::new(
        zone.clone(),
        3600,
        RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    )];
    let classic_answer_sig = sign(&classic_sk, &classic, ZONE, 1, &answer);
    let pq_answer_sig = sign_ml_dsa(&pq_sk, &pq, ZONE, 1, &answer);
    assert!(
        validate_rrset_in_zone(&answer, &[classic_answer_sig.clone()], &keys, &zone, 1).is_err(),
        "P-256 서명만 있는 데이터는 거부해야 합니다"
    );
    assert!(validate_rrset_in_zone(
        &answer,
        &[classic_answer_sig, pq_answer_sig],
        &keys,
        &zone,
        1
    )
    .is_ok());

    let keys = validate_dnskey_set(
        &dnskeys,
        &[classic_sig, broken_pq_sig],
        &classic_ds,
        &zone,
        1,
    )
    .expect("DS가 P-256만 가리키면 P-256 경로로 충분합니다");
    assert_eq!(keys.len(), 2);
}

#[test]
fn dnskey_set_coalesces_repeated_ds_digest_work() {
    let (sk, key) = p256_key(78);
    let zone = Name::from_str("digest.example.").unwrap();
    let record = dnskey_rec("digest.example.", &key);
    let signature = sign(
        &sk,
        &key,
        "digest.example.",
        RecordType::DNSKEY.0,
        &[record.clone()],
    );
    let good_ds = Ds::from_dnskey(&key, &zone, 2).unwrap();
    let mut bad_ds = good_ds.clone();
    bad_ds.digest[0] ^= 0xFF;
    let mut trusted_ds = vec![bad_ds; 64];
    trusted_ds.push(good_ds);

    DS_DIGEST_CALLS.with(|calls| calls.set(0));
    assert!(
        validate_dnskey_set(&[record], &[signature], &trusted_ds, &zone, 1).is_ok(),
        "마지막의 정상 DS를 찾되 중복 다이제스트는 합쳐야 한다"
    );
    DS_DIGEST_CALLS.with(|calls| assert_eq!(calls.get(), 1));
}

#[test]
fn dnskey_set_hashes_each_named_key_once() {
    let zone = Name::from_str("digest-budget.example.").unwrap();
    let mut signing_key = None;
    let mut keys = Vec::new();
    let mut records = Vec::new();
    let mut trusted_ds = Vec::new();

    for seed in 1..=64 {
        let (sk, key) = p256_key(seed);
        if signing_key.is_none() {
            signing_key = Some(sk);
        }
        records.push(dnskey_rec("digest-budget.example.", &key));
        trusted_ds.push(Ds::from_dnskey(&key, &zone, 2).unwrap());
        keys.push(key);
    }
    let signature = sign(
        signing_key.as_ref().unwrap(),
        &keys[0],
        "digest-budget.example.",
        RecordType::DNSKEY.0,
        &records,
    );
    let mut broken = signature.clone();
    broken.signature[0] ^= 1;

    DS_DIGEST_CALLS.with(|calls| calls.set(0));
    assert!(
        validate_dnskey_set(&records, &[broken, signature], &trusted_ds, &zone, 1).is_ok(),
        "DS 마다 키가 있는 집합을 거부했습니다"
    );
    DS_DIGEST_CALLS.with(|calls| {
        assert_eq!(calls.get(), 1, "서명이 가리킨 키만 한 번 해시해야 합니다");
    });
}

/// A key of `like`'s kind whose public key starts with `marker` and whose tag is `tag`.
fn key_with_tag(like: &Dnskey, marker: u16, tag: u16) -> Dnskey {
    let mut key = Dnskey {
        public_key: vec![0; like.public_key.len()],
        ..like.clone()
    };
    key.public_key[0..2].copy_from_slice(&marker.to_be_bytes());
    let found = (0..=u16::MAX).any(|word| {
        key.public_key[2..4].copy_from_slice(&word.to_be_bytes());
        key.key_tag() == tag
    });
    assert!(found, "16비트 key tag 에 맞는 공개키 워드가 없습니다");
    key
}

#[test]
/// Only a key whose digest a DS holds is tried, so a ZSK that shares the KSK's tag costs nothing.
fn dnskey_set_trusts_only_keys_a_ds_digest_matches() {
    let (sk, ksk) = p256_key(79);
    let zone = Name::from_str("tag.example.").unwrap();
    let zsk = key_with_tag(&ksk, 1, ksk.key_tag());
    let records = vec![
        dnskey_rec("tag.example.", &zsk),
        dnskey_rec("tag.example.", &ksk),
    ];
    let signature = sign(&sk, &ksk, "tag.example.", RecordType::DNSKEY.0, &records);
    let mut zsk_signature = signature.clone();
    zsk_signature.signature[0] ^= 1;
    let ds = Ds::from_dnskey(&ksk, &zone, 2).unwrap();
    assert!(
        validate_dnskey_set(
            &records,
            &[zsk_signature, signature.clone()],
            std::slice::from_ref(&ds),
            &zone,
            1
        )
        .is_ok(),
        "KSK 와 태그가 같은 ZSK 의 서명 뒤에 오는 KSK 서명을 거부했습니다"
    );

    let mut wrong_digest = ds;
    wrong_digest.digest[0] ^= 0xFF;
    assert_eq!(
        validate_dnskey_set(&records, &[signature], &[wrong_digest], &zone, 1),
        Err(DnssecError::Invalid),
        "태그만 DS 와 맞는 키를 신뢰했습니다"
    );
}

#[test]
fn dnskey_set_validation_has_a_public_key_operation_budget() {
    let (sk, trusted_key) = p256_key(92);
    let zone = Name::from_str("budget.example.").unwrap();
    let mut keys: Vec<Dnskey> = (1..=2)
        .map(|marker| key_with_tag(&trusted_key, marker, trusted_key.key_tag()))
        .collect();
    keys.push(trusted_key.clone());

    let records: Vec<Record> = keys
        .iter()
        .map(|key| dnskey_rec("budget.example.", key))
        .collect();
    let signature = sign(
        &sk,
        &trusted_key,
        "budget.example.",
        RecordType::DNSKEY.0,
        &records,
    );
    let trusted_ds: Vec<Ds> = keys
        .iter()
        .map(|key| Ds::from_dnskey(key, &zone, 2).unwrap())
        .collect();

    assert_eq!(
        validate_dnskey_set(&records, &[signature], &trusted_ds, &zone, 1),
        Err(DnssecError::BadSignature),
        "틀린 키 둘에 실패한 뒤에도 세 번째 키를 검사했습니다"
    );

    let one_wrong_key: Vec<Record> = records[1..].to_vec();
    let signature = sign(
        &sk,
        &trusted_key,
        "budget.example.",
        RecordType::DNSKEY.0,
        &one_wrong_key,
    );
    assert!(
        validate_dnskey_set(&one_wrong_key, &[signature], &trusted_ds, &zone, 1).is_ok(),
        "같은 태그의 틀린 키 하나 뒤에 오는 진짜 키를 거부했습니다"
    );
}

fn ds_for(child_zone: &str, child_key: &Dnskey) -> (Record, Ds) {
    let owner = Name::from_str(child_zone).unwrap();
    let mut input = Vec::new();
    owner.push_canonical_key(&mut input);
    input.extend_from_slice(&child_key.rdata_bytes());
    let ds = Ds {
        key_tag: child_key.key_tag(),
        algorithm: 13,
        digest_type: 2,
        digest: digest(2, &input).unwrap(),
    };
    let rec = Record::new(owner, 3600, RData::Unknown(43, ds.rdata_bytes()));
    (rec, ds)
}

#[test]
fn chain_validates_root_to_leaf_and_tamper_is_bogus() {
    let (sk_root, k_root) = p256_key(1);
    let (sk_test, k_test) = p256_key(2);

    let (_, ds_root) = ds_for(".", &k_root);

    let root_dnskey = dnskey_rec(".", &k_root);
    let root_dnskey_rrsig = sign(&sk_root, &k_root, ".", 48, &[root_dnskey.clone()]);
    let (test_ds_rec, test_ds) = ds_for("test", &k_test);
    let test_ds_rrsig = sign(&sk_root, &k_root, ".", 43, &[test_ds_rec.clone()]);
    let root_link = ChainLink {
        zone: Name::from_str(".").unwrap(),
        dnskeys: vec![root_dnskey],
        dnskey_rrsigs: vec![root_dnskey_rrsig],
        ds_records: vec![test_ds_rec],
        ds_rrsigs: vec![test_ds_rrsig],
        ds_nsec_records: vec![],
        ds_denial_rrsigs: vec![],
        ds_nsec3_records: vec![],
        ds: vec![test_ds],
    };

    let test_dnskey = dnskey_rec("test", &k_test);
    let test_dnskey_rrsig = sign(&sk_test, &k_test, "test", 48, &[test_dnskey.clone()]);
    let test_link = ChainLink {
        zone: Name::from_str("test").unwrap(),
        dnskeys: vec![test_dnskey],
        dnskey_rrsigs: vec![test_dnskey_rrsig],
        ds_records: vec![],
        ds_rrsigs: vec![],
        ds_nsec_records: vec![],
        ds_denial_rrsigs: vec![],
        ds_nsec3_records: vec![],
        ds: vec![],
    };

    let answer = vec![a_record("host.test", 3600, [10, 0, 0, 5])];
    let answer_rrsig = sign(&sk_test, &k_test, "test", 1, &answer);

    let links = [root_link, test_link];

    let now = 1000u32;

    assert_eq!(
        validate_chain(
            &[ds_root.clone()],
            &links,
            &answer,
            &[answer_rrsig.clone()],
            now
        ),
        Ok(())
    );

    let wrong_signer_answer_rrsig = sign(&sk_test, &k_test, ".", 1, &answer);
    assert!(
        validate_chain(
            &[ds_root.clone()],
            &links,
            &answer,
            &[wrong_signer_answer_rrsig],
            now
        )
        .is_err(),
        "암호학적으로 유효해도 signer가 leaf apex와 다르면 bogus여야"
    );

    let tampered = vec![a_record("host.test", 3600, [10, 0, 0, 6])];
    assert!(
        validate_chain(
            &[ds_root.clone()],
            &links,
            &tampered,
            &[answer_rrsig.clone()],
            now
        )
        .is_err(),
        "변조된 답은 bogus여야"
    );

    assert!(
        validate_chain(
            &[ds_root.clone()],
            &links,
            &answer,
            &[answer_rrsig.clone()],
            0xFFFF_FFF0
        )
        .is_err(),
        "만료 서명은 bogus여야"
    );

    let (_, ds_wrong) = ds_for(".", &k_test);
    assert!(
        validate_chain(&[ds_wrong], &links, &answer, &[answer_rrsig], now).is_err(),
        "틀린 앵커는 bogus여야"
    );
}

#[test]
#[expect(clippy::too_many_lines)]
fn chain_status_secure_insecure_bogus() {
    let (sk_root, k_root) = p256_key(21);
    let (sk_test, k_test) = p256_key(22);
    let (_, ds_root) = ds_for(".", &k_root);
    let now = 1000u32;

    let root_dnskey = dnskey_rec(".", &k_root);
    let root_dnskey_rrsig = sign(&sk_root, &k_root, ".", 48, &[root_dnskey.clone()]);
    let test_dnskey = dnskey_rec("test", &k_test);
    let test_dnskey_rrsig = sign(&sk_test, &k_test, "test", 48, &[test_dnskey.clone()]);
    let (test_ds_rec, test_ds) = ds_for("test", &k_test);
    let test_ds_rrsig = sign(&sk_root, &k_root, ".", 43, &[test_ds_rec.clone()]);

    let mk_test_link = || ChainLink {
        zone: Name::from_str("test").unwrap(),
        dnskeys: vec![test_dnskey.clone()],
        dnskey_rrsigs: vec![test_dnskey_rrsig.clone()],
        ds_records: vec![],
        ds_rrsigs: vec![],
        ds_nsec_records: vec![],
        ds_denial_rrsigs: vec![],
        ds_nsec3_records: vec![],
        ds: vec![],
    };

    let mk_root_link = |with_ds: bool| ChainLink {
        zone: Name::from_str(".").unwrap(),
        dnskeys: vec![root_dnskey.clone()],
        dnskey_rrsigs: vec![root_dnskey_rrsig.clone()],
        ds_records: if with_ds {
            vec![test_ds_rec.clone()]
        } else {
            vec![]
        },
        ds_rrsigs: if with_ds {
            vec![test_ds_rrsig.clone()]
        } else {
            vec![]
        },
        ds_nsec_records: vec![],
        ds_denial_rrsigs: vec![],
        ds_nsec3_records: vec![],
        ds: if with_ds {
            vec![test_ds.clone()]
        } else {
            vec![]
        },
    };

    let secure = validate_chain_status(
        &[ds_root.clone()],
        &[mk_root_link(true), mk_test_link()],
        now,
    );
    assert!(
        matches!(secure, ChainStatus::Secure(_)),
        "정상 체인 → Secure"
    );

    let insec = validate_chain_status(
        &[ds_root.clone()],
        &[mk_root_link(false), mk_test_link()],
        now,
    );
    assert!(
        matches!(insec, ChainStatus::Insecure),
        "DS 없는 위임 → Insecure"
    );

    let parent_nsec = nsec_record("test", "zzz", &[2, 46, 47]);
    let parent_nsec_sig = sign(
        &sk_root,
        &k_root,
        ".",
        RecordType::NSEC.0,
        std::slice::from_ref(&parent_nsec),
    );
    let mut proven_insecure_root = mk_root_link(false);
    proven_insecure_root.ds_nsec_records = vec![parent_nsec.clone()];
    proven_insecure_root.ds_denial_rrsigs = vec![rrsig_rec("test", &parent_nsec_sig)];
    assert!(matches!(
        validate_chain_status_with_options(
            &[ds_root.clone()],
            &[proven_insecure_root, mk_test_link()],
            now,
            true,
        ),
        ChainStatus::Insecure
    ));

    let leaf_nsec = nsec_record("test", "zzz", &[1, 46, 47]);
    let leaf_nsec_sig = sign(
        &sk_root,
        &k_root,
        ".",
        RecordType::NSEC.0,
        std::slice::from_ref(&leaf_nsec),
    );
    let mut leaf_root = mk_root_link(false);
    leaf_root.ds_nsec_records = vec![leaf_nsec.clone()];
    leaf_root.ds_denial_rrsigs = vec![rrsig_rec("test", &leaf_nsec_sig)];
    assert!(
        matches!(
            validate_chain_status_with_options(
                &[ds_root.clone()],
                &[leaf_root, mk_test_link()],
                now,
                true,
            ),
            ChainStatus::Bogus
        ),
        "NS 없는 이름의 DS 부재는 서명되지 않은 위임의 증명이 아니다"
    );
    let root = Name::from_str(".").unwrap();
    let child = Name::from_str("test").unwrap();
    let classify = |records: &[Record], rrsigs: &[Record], name: &Name| {
        classify_ds_absence(
            &root,
            std::slice::from_ref(&k_root),
            &DenialEvidence {
                nsec: records,
                nsec3: &[],
                rrsigs,
            },
            name,
            now,
        )
    };
    assert_eq!(
        classify(
            std::slice::from_ref(&leaf_nsec),
            &[rrsig_rec("test", &leaf_nsec_sig)],
            &child
        ),
        DsAbsence::NotACut
    );
    assert_eq!(
        classify(
            std::slice::from_ref(&leaf_nsec),
            &[rrsig_rec("test", &leaf_nsec_sig)],
            &Name::from_str("tp").unwrap()
        ),
        DsAbsence::Nonexistent,
        "구간에 덮인 이름은 RRset이 없으므로 위임일 수 없다"
    );
    let apex_nsec = nsec_record("test", "zzz", &[2, 6, 46, 47]);
    let apex_nsec_sig = sign(
        &sk_root,
        &k_root,
        ".",
        RecordType::NSEC.0,
        std::slice::from_ref(&apex_nsec),
    );
    assert_eq!(
        classify(
            std::slice::from_ref(&apex_nsec),
            &[rrsig_rec("test", &apex_nsec_sig)],
            &child
        ),
        DsAbsence::Unproven,
        "SOA가 있는 NSEC은 자식 쪽 apex의 것이라 위임 증명이 아니다"
    );
    assert_eq!(
        classify(std::slice::from_ref(&leaf_nsec), &[], &child),
        DsAbsence::Unproven
    );

    let wrong_parent_signer = sign(
        &sk_root,
        &k_root,
        "test",
        RecordType::NSEC.0,
        std::slice::from_ref(&parent_nsec),
    );
    let mut forged_insecure_root = mk_root_link(false);
    forged_insecure_root.ds_nsec_records = vec![parent_nsec];
    forged_insecure_root.ds_denial_rrsigs = vec![rrsig_rec("test", &wrong_parent_signer)];
    assert!(matches!(
        validate_chain_status_with_options(
            &[ds_root.clone()],
            &[forged_insecure_root, mk_test_link()],
            now,
            true,
        ),
        ChainStatus::Bogus
    ));

    let unsupported_ds = Ds {
        key_tag: k_test.key_tag(),
        algorithm: 253,
        digest_type: 253,
        digest: vec![1, 2, 3],
    };
    let unsupported_rec = Record::new(
        Name::from_str("test").unwrap(),
        3600,
        RData::Unknown(43, unsupported_ds.rdata_bytes()),
    );
    let unsupported_sig = sign(
        &sk_root,
        &k_root,
        ".",
        RecordType::DS.0,
        &[unsupported_rec.clone()],
    );
    let unsupported_root = ChainLink {
        zone: Name::from_str(".").unwrap(),
        dnskeys: vec![root_dnskey.clone()],
        dnskey_rrsigs: vec![root_dnskey_rrsig.clone()],
        ds_records: vec![unsupported_rec],
        ds_rrsigs: vec![unsupported_sig],
        ds_nsec_records: vec![],
        ds_denial_rrsigs: vec![],
        ds_nsec3_records: vec![],
        ds: vec![unsupported_ds],
    };
    assert!(matches!(
        validate_chain_status(&[ds_root.clone()], &[unsupported_root, mk_test_link()], now),
        ChainStatus::Insecure
    ));

    let (_, ds_wrong) = ds_for(".", &k_test);
    let bogus = validate_chain_status(&[ds_wrong], &[mk_root_link(true), mk_test_link()], now);
    assert!(matches!(bogus, ChainStatus::Bogus), "틀린 앵커 → Bogus");
}

#[test]
/// A name that does not exist has nothing below it, so no cut can follow; below an empty
/// non-terminal names exist and a cut may. Below a cut or a DNAME the parent's chain says nothing.
fn names_at_any_depth_are_placed_by_the_parent_chain() {
    use crate::sign::{sign_zone_with, DenialMode, Nsec3Params, ZoneSigner};
    let now: u32 = 1_700_000_000;
    let name = |text: &str| Name::from_str(text).unwrap();
    let apex = name("example");
    let signer = ZoneSigner::generate(apex.clone(), [41; 32]);
    let zone = [
        Record::new(
            apex.clone(),
            3600,
            RData::soa(onetdns_proto::Soa {
                mname: name("ns.example"),
                rname: name("admin.example"),
                serial: 1,
                refresh: 3600,
                retry: 600,
                expire: 86400,
                minimum: 300,
            }),
        ),
        Record::new(apex.clone(), 3600, RData::Ns(name("ns.example"))),
        Record::new(name("ns.example"), 3600, RData::A([192, 0, 2, 1].into())),
        Record::new(name("a.b.example"), 3600, RData::A([192, 0, 2, 2].into())),
        Record::new(
            name("insecure.example"),
            3600,
            RData::Ns(name("ns.elsewhere")),
        ),
        Record::new(name("moved.example"), 3600, RData::Dname(name("elsewhere"))),
    ];
    for mode in [DenialMode::Nsec, DenialMode::Nsec3(Nsec3Params::default())] {
        let signed = sign_zone_with(&zone, &signer, u64::from(now), &mode);
        let records = |rtype: RecordType| -> Vec<Record> {
            signed
                .iter()
                .filter(|record| record.rtype == rtype)
                .cloned()
                .collect()
        };
        let (nsec, nsec3) = (records(RecordType::NSEC), records(RecordType::NSEC3));
        let rrsigs = records(RecordType::RRSIG);
        let classify = |child: &str| {
            classify_ds_absence(
                &apex,
                &signer.dnskeys(),
                &DenialEvidence {
                    nsec: &nsec,
                    nsec3: &nsec3,
                    rrsigs: &rrsigs,
                },
                &name(child),
                now,
            )
        };
        assert_eq!(
            classify("b.example"),
            DsAbsence::NotACut,
            "{mode:?}: 빈 중간 노드 아래에는 이름이 있습니다"
        );
        for child in ["c.example", "x.c.example"] {
            assert_eq!(
                classify(child),
                DsAbsence::Nonexistent,
                "{mode:?}: {child} 는 없는 이름입니다"
            );
        }
        assert_eq!(
            classify("a.b.example"),
            DsAbsence::NotACut,
            "{mode:?}: 두 라벨 아래의 이름도 부모 영역 안에 있습니다"
        );
        assert_eq!(classify("insecure.example"), DsAbsence::InsecureDelegation);
        for below in ["x.y.insecure.example", "x.moved.example"] {
            assert_eq!(
                classify(below),
                DsAbsence::Unproven,
                "{mode:?}: {below} 는 위임이나 DNAME 아래라서 부모의 체인이 말해 주지 않습니다"
            );
        }
    }
}
