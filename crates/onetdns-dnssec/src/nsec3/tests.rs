use super::*;
use crate::testing::nsec3_record;

#[test]
fn nsec3_max_iterations_returns_max() {
    let a = nsec3_record(&[0x11; 20], "example", &[0xaa], 5, &[0xff; 20], &[1]);
    let b = nsec3_record(&[0x22; 20], "example", &[0xaa], 200, &[0xff; 20], &[1]);
    let malformed_high = Record::new(
        Name::from_str("broken.example").unwrap(),
        60,
        RData::Unknown(RecordType::NSEC3.0, vec![1, 0, 0xff, 0xff]),
    );
    NSEC3_PARSE_CALLS.with(|calls| calls.set(0));
    assert_eq!(
        nsec3_max_iterations(&[a.clone(), b.clone(), malformed_high]),
        u16::MAX,
        "잘린 RDATA도 반복 횟수 헤더가 높으면 해시 전에 보수적으로 차단한다"
    );
    assert_eq!(nsec3_max_iterations(&[a]), 5);

    assert_eq!(nsec3_max_iterations(&[]), 0);
    NSEC3_PARSE_CALLS.with(|calls| {
        assert_eq!(
            calls.get(),
            0,
            "반복 상한 판정은 전체 RDATA를 할당 파싱하지 않는다"
        )
    });
}

#[test]
fn nsec3_exact_match_hash_cost_is_independent_of_record_count() {
    let salt = [0xde, 0xad];
    let iterations = 150;
    let qname = Name::from_str("host.example").unwrap();
    let query_hash = nsec3_hash(&qname, &salt, iterations);
    let mut records = Vec::new();
    for marker in 0..96u8 {
        let mut owner = [marker; 20];
        if owner.as_slice() == query_hash.as_slice() {
            owner[0] ^= 0xff;
        }
        records.push(nsec3_record(
            &owner,
            "example",
            &salt,
            iterations,
            &[0xff; 20],
            &[RecordType::AAAA.0, RecordType::RRSIG.0, RecordType::NSEC3.0],
        ));
    }
    records.push(nsec3_record(
        &query_hash,
        "example",
        &salt,
        iterations,
        &[0xff; 20],
        &[RecordType::AAAA.0, RecordType::RRSIG.0, RecordType::NSEC3.0],
    ));

    NSEC3_HASH_CALLS.with(|calls| calls.set(0));
    NSEC3_PARSE_CALLS.with(|calls| calls.set(0));
    assert_eq!(
        nsec3_nodata_proof(&records, &qname, RecordType::A.0)
            .expect("마지막 NSEC3 exact match")
            .len(),
        1
    );
    let calls = NSEC3_HASH_CALLS.with(std::cell::Cell::get);
    assert_eq!(
        calls, 1,
        "공통 salt/iteration의 같은 이름을 레코드마다 다시 해시하면 안 된다"
    );
    let parses = NSEC3_PARSE_CALLS.with(std::cell::Cell::get);
    assert_eq!(
        parses,
        records.len(),
        "증명 입력은 레코드마다 한 번만 완전히 파싱해야 한다"
    );
}

#[test]
fn nsec3_total_hash_round_budget_is_fail_closed() {
    let qname = Name::from_labels((0..127).map(|_| vec![b'a']).collect()).unwrap();
    let root = Name::from_labels(Vec::new()).unwrap();
    let records = |iterations| {
        let root_hash = nsec3_hash(&root, &[], iterations);
        [
            nsec3_record(&root_hash, "", &[], iterations, &[0xff; 20], &[2, 6]),
            nsec3_record(&[0; 20], "", &[], iterations, &[0xff; 20], &[46]),
        ]
    };

    let within_budget = records(62);
    NSEC3_HASH_CALLS.with(|calls| calls.set(0));
    assert!(nsec3_name_nonexistent_proof(&within_budget, &qname).is_some());
    NSEC3_HASH_CALLS.with(|calls| {
        assert_eq!(
            calls.get(),
            129,
            "127개 closest 후보와 next·wildcard를 각각 한 번 해시한다"
        )
    });

    let over_budget = records(63);
    NSEC3_HASH_CALLS.with(|calls| calls.set(0));
    assert!(
        nsec3_name_nonexistent_proof(&over_budget, &qname).is_none(),
        "129×64 SHA-1은 8,192회 예산 다음 연산에서 닫혀야 한다"
    );
    NSEC3_HASH_CALLS.with(|calls| assert_eq!(calls.get(), 128));

    let shallow = Name::from_str("host.example").unwrap();
    let too_many_iterations = nsec3_record(
        &nsec3_hash(&shallow, &[], MAX_NSEC3_ITERATIONS + 1),
        "example",
        &[],
        MAX_NSEC3_ITERATIONS + 1,
        &[0xff; 20],
        &[46],
    );
    NSEC3_HASH_CALLS.with(|calls| calls.set(0));
    assert!(!prove_nodata_nsec3(
        &[too_many_iterations],
        &shallow,
        RecordType::A.0
    ));
    NSEC3_HASH_CALLS.with(|calls| {
        assert_eq!(
            calls.get(),
            0,
            "반복 하드 상한은 해시를 시작하기 전에 적용한다"
        )
    });
}

#[test]
fn nsec3_hash_rfc5155_vector() {
    for (name, hash) in [
        ("example", "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom"),
        ("a.example", "35mthgpgcu1qg68fab165klnsnk3dpvl"),
        ("ai.example", "gjeqe526plbf1g8mklp59enfd789njgi"),
        ("ns1.example", "2t7b4g4vsa5smi47k61mv5bv1a22bojr"),
        ("ns2.example", "q04jkcevqvmu85r014c7dkba38o0ji5r"),
        ("w.example", "k8udemvp1j2f7eg6jebps17vp3n8i58h"),
        ("*.w.example", "r53bq7cc2uvmubfu5ocmm6pers9tk9en"),
        ("x.w.example", "b4um86eghhds6nea196smvmlo4ors995"),
        ("y.w.example", "ji6neoaepv8b5o6k4ev33abha8ht9fgc"),
        ("x.y.w.example", "2vptu5timamqttgl4luu9kg21e0aor3s"),
        ("xx.example", "t644ebqk9bibcna874givr6joj62mlhv"),
    ] {
        let computed = nsec3_hash(
            &Name::from_str(name).unwrap(),
            &[0xaa, 0xbb, 0xcc, 0xdd],
            12,
        );
        assert_eq!(
            computed,
            base32hex_decode(hash.as_bytes()).unwrap(),
            "{name} 의 해시가 RFC 5155 부록과 다릅니다"
        );
    }
    assert_eq!(
        base32hex_encode(&nsec3_hash(&Name::from_str("EXAMPLE").unwrap(), &[], 0)),
        "3msev9usmd4br9s97v51r2tdvmr9iqo1"
    );
}

#[test]
fn base32hex_roundtrip() {
    let data = [0x00, 0x44, 0x32, 0x14, 0xc7, 0x42, 0x54, 0xb6, 0x35, 0xcf];
    let enc = base32hex_encode(&data);
    assert_eq!(base32hex_decode(enc.as_bytes()).unwrap(), data);
    assert_eq!(base32hex_decode(b"00"), Some(vec![0]));
    assert_eq!(base32hex_decode(b"0"), None, "불가능한 5-bit 잔여 길이");
    assert_eq!(base32hex_decode(b"01"), None, "0이 아닌 padding bit");
    assert_eq!(
        base32hex_decode(&[b'0'; 33]),
        None,
        "비정규 SHA-1 hash label 길이"
    );
}

#[test]
fn nsec3_proves_nodata_and_nonexistence() {
    let salt: &[u8] = &[0xde, 0xad];
    let iter = 5u16;
    let qname = Name::from_str("host.example").unwrap();
    let qh = nsec3_hash(&qname, salt, iter);

    let nd = nsec3_record(&qh, "example", salt, iter, &[0xff; 20], &[28, 46]);
    assert!(prove_nodata_nsec3(&[nd.clone()], &qname, 1));
    assert_eq!(
        nsec3_nodata_proof(&[nd.clone()], &qname, 1).unwrap().len(),
        1
    );
    assert!(!prove_nodata_nsec3(&[nd], &qname, 28));

    let ce = Name::from_str("example").unwrap();
    let ce_hash = nsec3_hash(&ce, salt, iter);
    let ce_rec = nsec3_record(&ce_hash, "example", salt, iter, &[0xff; 20], &[6, 2]);
    let wide = nsec3_record(&[0x00; 20], "example", salt, iter, &[0xff; 20], &[46]);
    NSEC3_HASH_CALLS.with(|calls| calls.set(0));
    NSEC3_PARSE_CALLS.with(|calls| calls.set(0));
    assert!(prove_name_nonexistent_nsec3(
        &[ce_rec.clone(), wide.clone()],
        &qname
    ));
    NSEC3_PARSE_CALLS.with(|calls| assert_eq!(calls.get(), 2));
    NSEC3_HASH_CALLS.with(|calls| {
        assert_eq!(
            calls.get(),
            3,
            "closest·next·wildcard 이름은 각각 한 번만 해시해야 한다"
        )
    });
    let selected = nsec3_name_nonexistent_proof(&[ce_rec.clone(), wide.clone()], &qname).unwrap();
    assert!(selected.len() <= 3);
    assert!(prove_name_nonexistent_nsec3(&selected, &qname));

    assert!(!prove_name_nonexistent_nsec3(&[wide.clone()], &qname));

    let wild_hash = nsec3_hash(&Name::from_str("*.example").unwrap(), salt, iter);
    let wild_match = nsec3_record(&wild_hash, "example", salt, iter, &[0xff; 20], &[1, 46]);
    assert!(!prove_name_nonexistent_nsec3(
        &[ce_rec.clone(), wide.clone(), wild_match],
        &qname
    ));

    let wildcard_nodata = nsec3_record(&wild_hash, "example", salt, iter, &[0xff; 20], &[28, 46]);
    assert!(prove_nodata_nsec3(
        &[ce_rec.clone(), wide.clone(), wildcard_nodata],
        &qname,
        RecordType::A.0
    ));

    let child = Name::from_str("unsigned.example").unwrap();
    let mut opt_out = wide.clone();
    if let RData::Unknown(_, raw) = &mut opt_out.rdata {
        raw[1] = 1;
    }
    assert!(!prove_nodata_nsec3(
        &[ce_rec.clone(), opt_out.clone()],
        &child,
        RecordType::DS.0
    ));
    assert!(prove_ds_absence_nsec3(
        &[ce_rec.clone(), opt_out.clone()],
        &child
    ));
    assert!(!prove_ds_absence_nsec3(&[ce_rec, wide], &child));
}

#[test]
fn nsec3_nxdomain_covered_only_by_opt_out_is_not_authenticated_denial() {
    let salt: &[u8] = &[0xde, 0xad];
    let iter = 5u16;
    let qname = Name::from_str("host.example").unwrap();
    let ce = Name::from_str("example").unwrap();
    let ce_hash = nsec3_hash(&ce, salt, iter);

    let mut ce_next = ce_hash.clone();
    for byte in ce_next.iter_mut().rev() {
        if *byte == 0xff {
            *byte = 0;
        } else {
            *byte += 1;
            break;
        }
    }
    let ce_rec = nsec3_record(&ce_hash, "example", salt, iter, &ce_next, &[6, 2]);
    let wide = nsec3_record(&[0x00; 20], "example", salt, iter, &[0xff; 20], &[46]);

    assert!(prove_name_nonexistent_nsec3(
        &[ce_rec.clone(), wide.clone()],
        &qname
    ));
    assert!(!nsec3_denial_relies_on_opt_out(
        &[ce_rec.clone(), wide.clone()],
        &qname
    ));
    assert_eq!(
        nsec3_name_nonexistent_proof_status(&[ce_rec.clone(), wide.clone()], &qname)
            .map(|(_, relies)| relies),
        Some(false)
    );

    let mut opt_out = wide.clone();
    if let RData::Unknown(_, raw) = &mut opt_out.rdata {
        raw[1] = 1;
    }
    assert!(nsec3_denial_relies_on_opt_out(
        &[ce_rec.clone(), opt_out.clone()],
        &qname
    ));
    assert_eq!(
        nsec3_name_nonexistent_proof_status(&[ce_rec.clone(), opt_out.clone()], &qname)
            .map(|(_, relies)| relies),
        Some(true)
    );

    assert!(!nsec3_denial_relies_on_opt_out(
        &[ce_rec.clone(), opt_out.clone(), wide.clone()],
        &qname
    ));
    assert_eq!(
        nsec3_name_nonexistent_proof_status(&[ce_rec.clone(), opt_out, wide], &qname)
            .map(|(_, relies)| relies),
        Some(false)
    );

    assert!(!nsec3_denial_relies_on_opt_out(&[ce_rec], &qname));
}

#[test]
fn nsec3_proof_rejects_unknown_algorithm_flags_and_mixed_parameters() {
    let qname = Name::from_str("host.example").unwrap();
    let salt_a = [0x11];
    let salt_b = [0x22];
    let iter = 1;
    let qh = nsec3_hash(&qname, &salt_a, iter);
    let valid = nsec3_record(&qh, "example", &salt_a, iter, &[0xff; 20], &[28, 46]);

    let mut unknown_algorithm = valid.clone();
    if let RData::Unknown(_, raw) = &mut unknown_algorithm.rdata {
        raw[0] = 2;
    }
    assert!(!prove_nodata_nsec3(&[unknown_algorithm], &qname, 1));

    let mut unknown_flags = valid;
    if let RData::Unknown(_, raw) = &mut unknown_flags.rdata {
        raw[1] = 2;
    }
    assert!(!prove_nodata_nsec3(&[unknown_flags], &qname, 1));

    let ce = Name::from_str("example").unwrap();
    let ce_hash = nsec3_hash(&ce, &salt_a, iter);
    let ce_record = nsec3_record(&ce_hash, "example", &salt_a, iter, &[0xff; 20], &[6, 2]);
    let mixed_cover = nsec3_record(&[0x00; 20], "example", &salt_b, iter, &[0xff; 20], &[46]);
    assert!(
        !prove_name_nonexistent_nsec3(&[ce_record, mixed_cover], &qname),
        "서로 다른 salt의 NSEC3 레코드를 한 증명으로 결합하면 안 됨"
    );

    let outside = Name::from_str("host.outside").unwrap();
    let outside_hash = nsec3_hash(&outside, &salt_a, iter);
    let wrong_zone = nsec3_record(
        &outside_hash,
        "example",
        &salt_a,
        iter,
        &[0xff; 20],
        &[28, 46],
    );
    assert!(!prove_nodata_nsec3(&[wrong_zone], &outside, 1));
}

#[test]
fn a_delegation_nsec3_speaks_only_for_the_ds() {
    use crate::sign::{sign_zone_with, DenialMode, Nsec3Params, ZoneSigner};
    let name = |text: &str| Name::from_str(text).unwrap();
    let signer = ZoneSigner::generate(name("example.test"), [46u8; 32]);
    let signed = sign_zone_with(
        &[
            Record::new(
                name("child.example.test"),
                300,
                RData::Ns(name("ns.example.net")),
            ),
            Record::new(
                name("www.example.test"),
                300,
                RData::A([192, 0, 2, 1].into()),
            ),
        ],
        &signer,
        1_700_000_000,
        &DenialMode::Nsec3(Nsec3Params {
            iterations: 0,
            salt: Vec::new(),
        }),
    );
    let chain: Vec<Record> = signed
        .into_iter()
        .filter(|record| record.rtype == RecordType::NSEC3)
        .collect();
    let cut = name("child.example.test");
    assert!(
        nsec3_nodata_proof(&chain, &cut, RecordType::DS.0).is_some(),
        "위임 지점의 DS 부재를 증명하지 못했습니다"
    );
    assert!(
        nsec3_nodata_proof(&chain, &cut, RecordType::A.0).is_none(),
        "자식 영역의 데이터를 부모의 NSEC3 로 부정했습니다"
    );
    assert!(
        nsec3_name_nonexistent_proof(&chain, &name("www.child.example.test")).is_none(),
        "위임 아래 이름을 부모의 NSEC3 로 부정했습니다"
    );
    assert!(
        nsec3_name_nonexistent_proof(&chain, &name("missing.example.test")).is_some(),
        "영역 안의 없는 이름을 증명하지 못했습니다"
    );
}
