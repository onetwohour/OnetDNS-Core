use super::*;
use crate::testing::nsec3_record;
use onetdns_proto::RData;

thread_local! {
    pub(super) static HASH_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static PARSE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[test]
fn nsec3_max_iterations_returns_max() {
    let a = nsec3_record(&[0x11; 20], "example", &[0xaa], 5, &[0xff; 20], &[1]);
    let b = nsec3_record(&[0x22; 20], "example", &[0xaa], 200, &[0xff; 20], &[1]);
    let malformed_high = Record::new(
        Name::from_str("broken.example").unwrap(),
        60,
        RData::Unknown(RecordType::NSEC3.0, vec![1, 0, 0xff, 0xff]),
    );
    PARSE_CALLS.with(|calls| calls.set(0));
    assert_eq!(
        nsec3_max_iterations(&[a.clone(), b.clone(), malformed_high]),
        u16::MAX,
        "잘린 RDATA도 반복 횟수 헤더가 높으면 해시 전에 보수적으로 차단한다"
    );
    assert_eq!(nsec3_max_iterations(&[a]), 5);

    assert_eq!(nsec3_max_iterations(&[]), 0);
    PARSE_CALLS.with(|calls| {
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

    HASH_CALLS.with(|calls| calls.set(0));
    PARSE_CALLS.with(|calls| calls.set(0));
    assert_eq!(
        nsec3_nodata_proof(&records, &qname, RecordType::A.0)
            .expect("마지막 NSEC3 exact match")
            .len(),
        1
    );
    let calls = HASH_CALLS.with(std::cell::Cell::get);
    assert_eq!(
        calls, 1,
        "공통 salt/iteration의 같은 이름을 레코드마다 다시 해시하면 안 된다"
    );
    let parses = PARSE_CALLS.with(std::cell::Cell::get);
    assert_eq!(
        parses,
        records.len(),
        "증명 입력은 레코드마다 한 번만 완전히 파싱해야 한다"
    );
}

fn denial_of(zone: &str, salt: &[u8], iterations: u16) -> Vec<Record> {
    let encloser = Name::from_str(zone).unwrap();
    let wildcard = Name::from_str(&format!("*.{zone}")).unwrap();
    let hash = |name| nsec3_hash(name, salt, iterations);
    let record = |owner: &[u8], types: &[u16]| {
        nsec3_record(owner, zone, salt, iterations, &[0xff; 20], types)
    };
    vec![
        record(&hash(&encloser), &[2, 6]),
        record(&hash(&wildcard), &[RecordType::TXT.0]),
        record(&[0; 20], &[46]),
    ]
}

fn hash_calls<T>(run: impl FnOnce() -> T) -> (T, usize) {
    HASH_CALLS.with(|calls| calls.set(0));
    let result = run();
    (result, HASH_CALLS.with(std::cell::Cell::get))
}

#[test]
fn a_proof_may_cost_what_the_deepest_names_in_use_take_and_no_more() {
    let reverse = Name::from_str(&("0.".repeat(32) + "ip6.arpa")).unwrap();
    let nodata = |records: &[Record], name: &Name| {
        hash_calls(|| nsec3_nodata_proof(records, name, RecordType::A.0).is_some())
    };
    let deepest = denial_of("arpa", &[7; 35], MAX_NSEC3_ITERATIONS);
    assert_eq!(
        nodata(&deepest, &reverse),
        (true, 35),
        "이름과 조상과 와일드카드를 한 번씩 해시한다"
    );

    let long_salt = denial_of("arpa", &[7; 36], MAX_NSEC3_ITERATIONS);
    let (proven, calls) = nodata(&long_salt, &reverse);
    assert!(!proven, "솔트가 길어 두 배가 된 비용이 묶이지 않았습니다");
    assert_eq!(calls, 17);

    let deep = Name::from_str(&("a.".repeat(124) + "arpa")).unwrap();
    let (proven, calls) = nodata(&denial_of("arpa", &[], MAX_NSEC3_ITERATIONS), &deep);
    assert!(!proven && calls < 36);
    assert!(nodata(&denial_of("arpa", &[], 0), &deep).0);
}

#[test]
fn a_denial_takes_the_hashes_already_computed_for_its_name() {
    let name = Name::from_str("host.example").unwrap();
    let records = denial_of("example", &[7], 3);
    let mut hashes = Nsec3Hashes::new(&name, &[7], 3);
    let (_, calls) = hash_calls(|| {
        hashes.ancestor(2).unwrap();
        hashes.ancestor(1).unwrap();
        hashes.wildcard(1).unwrap()
    });
    assert_eq!(calls, 3);
    let deny = |records: &[Record], qtype: RecordType, hashes: &mut Nsec3Hashes| {
        hash_calls(|| nsec3_denial(records, qtype.0, hashes).map(|(rcode, _)| rcode))
    };
    assert_eq!(
        deny(&records, RecordType::A, &mut hashes),
        (Some(ResponseCode::NoError), 0)
    );
    assert_eq!(deny(&records, RecordType::TXT, &mut hashes), (None, 0));
    let without_wildcard = [records[0].clone(), records[2].clone()];
    assert_eq!(
        deny(&without_wildcard, RecordType::TXT, &mut hashes),
        (Some(ResponseCode::NXDomain), 0)
    );

    for (salt, iterations) in [(&[8], 3), (&[7], 4)] {
        let mut other = Nsec3Hashes::new(&name, salt, iterations);
        assert_eq!(
            deny(&records, RecordType::A, &mut other),
            (None, 0),
            "다른 매개변수로 계산한 해시를 썼습니다"
        );
    }

    let mut opt_out = without_wildcard;
    for record in &mut opt_out {
        if let RData::Unknown(_, raw) = &mut record.rdata {
            raw[1] = 1;
        }
    }
    assert_eq!(deny(&opt_out, RecordType::TXT, &mut hashes), (None, 0));
}

#[test]
fn names_above_the_zone_are_not_hashed() {
    let records = [nsec3_record(
        &[0; 20],
        "b.example",
        &[],
        0,
        &[0xff; 20],
        &[46],
    )];
    let name = Name::from_str("x.y.b.example").unwrap();
    let (proven, calls) = hash_calls(|| prove_name_nonexistent_nsec3(&records, &name));
    assert_eq!((proven, calls), (false, 2));
}

#[test]
fn an_unproven_ds_does_not_hash_its_names_again() {
    let name = Name::from_str("x.y.example").unwrap();
    let records = denial_of("example", &[], 0);
    let (proven, calls) = hash_calls(|| prove_ds_absence_nsec3(&records[..1], &name));
    assert_eq!((proven, calls), (false, 4));
}

#[test]
fn too_many_iterations_are_refused_before_any_hash() {
    let shallow = Name::from_str("host.example").unwrap();
    let too_many_iterations = nsec3_record(
        &nsec3_hash(&shallow, &[], MAX_NSEC3_ITERATIONS + 1),
        "example",
        &[],
        MAX_NSEC3_ITERATIONS + 1,
        &[0xff; 20],
        &[46],
    );
    HASH_CALLS.with(|calls| calls.set(0));
    assert!(!prove_nodata_nsec3(
        &[too_many_iterations],
        &shallow,
        RecordType::A.0
    ));
    HASH_CALLS.with(|calls| {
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
            onetdns_core::from_base32hex(hash.as_bytes()).unwrap(),
            computed,
            "{name} 의 해시가 RFC 5155 부록과 다릅니다"
        );
    }
    assert_eq!(
        onetdns_core::to_base32hex(&nsec3_hash(&Name::from_str("EXAMPLE").unwrap(), &[], 0)),
        "3msev9usmd4br9s97v51r2tdvmr9iqo1"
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
    HASH_CALLS.with(|calls| calls.set(0));
    PARSE_CALLS.with(|calls| calls.set(0));
    assert!(prove_name_nonexistent_nsec3(
        &[ce_rec.clone(), wide.clone()],
        &qname
    ));
    PARSE_CALLS.with(|calls| assert_eq!(calls.get(), 2));
    HASH_CALLS.with(|calls| {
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

    let mut ce_next = ce_hash;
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
    assert_eq!(
        nsec3_name_nonexistent_proof_status(&[ce_rec.clone(), wide.clone()], &qname)
            .map(|(_, relies)| relies),
        Some(false)
    );

    let mut opt_out = wide.clone();
    if let RData::Unknown(_, raw) = &mut opt_out.rdata {
        raw[1] = 1;
    }
    assert_eq!(
        nsec3_name_nonexistent_proof_status(&[ce_rec.clone(), opt_out.clone()], &qname)
            .map(|(_, relies)| relies),
        Some(true)
    );

    assert_eq!(
        nsec3_name_nonexistent_proof_status(&[ce_rec.clone(), opt_out, wide], &qname)
            .map(|(_, relies)| relies),
        Some(false)
    );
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
