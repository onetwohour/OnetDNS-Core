use super::*;
use crate::testing::{nsec3_record, nsec_record};
use crate::verify::owner_for_signing;
use crate::Nsec3;
use onetdns_proto::RData;

#[test]
fn wildcard_construction_preserves_raw_name_octets() {
    let parent = Name::from_labels(vec![vec![0xff], b"test".to_vec()]).unwrap();
    let wildcard = wildcard_name(&parent).unwrap();
    let wildcard_labels: Vec<&[u8]> = wildcard.labels().collect();
    assert_eq!(wildcard_labels[0], b"*");
    assert_eq!(wildcard_labels[1], [0xff]);

    let source = Name::from_labels(vec![b"host".to_vec(), vec![0xff], b"test".to_vec()]).unwrap();
    let owner = owner_for_signing(&source, 2);
    let owner_labels: Vec<&[u8]> = owner.labels().collect();
    assert_eq!(owner_labels[0], b"*");
    assert_eq!(owner_labels[1], [0xff]);
}

#[test]
fn nsec_bitmap_and_canonical_order() {
    let rec = nsec_record("a.test", "c.test", &[1, 28, 46, 47]);
    let nsec = Nsec::from_record(&rec).unwrap();
    assert_eq!(nsec.next.to_ascii_lower(), "c.test");
    assert!(nsec.has_type(1) && nsec.has_type(28) && nsec.has_type(47));
    assert!(!nsec.has_type(15));

    let cmp = |a: &str, b: &str| {
        Name::from_str(a)
            .unwrap()
            .canonical_cmp(&Name::from_str(b).unwrap())
    };
    assert_eq!(cmp("example.com", "a.example.com"), Ordering::Less);
    assert_eq!(cmp("a.example.com", "b.example.com"), Ordering::Less);
    assert_eq!(cmp("a.com", "a.net"), Ordering::Less);
    assert_eq!(cmp("example.com", "example.com"), Ordering::Equal);
}

#[test]
fn type_bitmap_lookup_stays_inside_its_window() {
    let two_windows = [0, 1, 0x40, 1, 1, 0x80];
    assert!(type_bitmap_has(&two_windows, 1));
    assert!(type_bitmap_has(&two_windows, 256));
    for absent in [15, 8, 9, 257, 43, 65] {
        assert!(
            !type_bitmap_has(&two_windows, absent),
            "타입 {absent} 는 다음 window 의 헤더를 비트맵으로 읽지 않고 없다고 판단해야 합니다"
        );
    }

    let last_bit = [
        0, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 1,
    ];
    assert!(type_bitmap_has(&last_bit, 255));
    assert!(!type_bitmap_has(&last_bit, 254));
    assert!(!type_bitmap_has(&last_bit, 256));
}

#[test]
fn type_bitmap_lookup_matches_the_decoded_type_set() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..2_000 {
        let mut windows = [[0u8; 32]; 4];
        let window_ids = [0u8, 1, 2, 255];
        for _ in 0..next() % 12 {
            let pick = next();
            let (window, bit) = ((pick % 4) as usize, (pick >> 8) as usize % 256);
            windows[window][bit / 8] |= 0x80 >> (bit % 8);
        }
        let mut bitmap = Vec::new();
        for (window, bits) in window_ids.iter().zip(&windows) {
            if let Some(last) = bits.iter().rposition(|&byte| byte != 0) {
                bitmap.extend_from_slice(&[*window, last as u8 + 1]);
                bitmap.extend_from_slice(&bits[..=last]);
            }
        }
        let types = parse_type_bitmaps(&bitmap).expect("정규 인코딩");
        for window in window_ids {
            for low in 0..=255u16 {
                let rtype = u16::from(window) << 8 | low;
                assert_eq!(
                    type_bitmap_has(&bitmap, rtype),
                    types.contains(&rtype),
                    "{bitmap:02x?} 에서 타입 {rtype}"
                );
            }
        }
    }
}

#[test]
fn denial_type_bitmaps_reject_noncanonical_and_truncated_encodings() {
    assert_eq!(
        parse_type_bitmaps(&[0, 1, 0x40, 1, 1, 0x80]),
        Some(vec![1, 256])
    );

    for invalid in [
        vec![0],
        vec![0, 0],
        vec![0, 33],
        vec![0, 2, 0x80],
        vec![0, 2, 0x80, 0],
        vec![1, 1, 0x80, 0, 1, 0x80],
        vec![0, 1, 0x80, 0, 1, 0x40],
    ] {
        assert_eq!(parse_type_bitmaps(&invalid), None, "{invalid:02x?}");
    }

    let mut malformed_nsec = nsec_record("host.test", "next.test", &[1, 46]);
    if let RData::Unknown(_, raw) = &mut malformed_nsec.rdata {
        raw.push(0);
    }
    assert!(Nsec::from_record(&malformed_nsec).is_none());

    let mut malformed_nsec3 = nsec3_record(&[0x11; 20], "test", &[], 0, &[0x22; 20], &[1, 46]);
    if let RData::Unknown(_, raw) = &mut malformed_nsec3.rdata {
        raw.push(0);
    }
    assert!(Nsec3::from_record(&malformed_nsec3).is_none());
}

#[test]
fn nsec_proves_nodata_and_nonexistence() {
    let nd = nsec_record("host.test", "next.test", &[28, 46]);
    let host = Name::from_str("host.test").unwrap();
    assert!(prove_nodata(&[nd.clone()], &host, 1));
    assert_eq!(nsec_nodata_proof(&[nd.clone()], &host, 1).unwrap().len(), 1);
    assert!(!prove_nodata(&[nd.clone()], &host, 28));

    let nd_cname = nsec_record("host.test", "next.test", &[5, 46]);
    assert!(!prove_nodata(&[nd_cname], &host, 1));

    let cover_name = nsec_record("a.test", "c.test", &[1, 46]);
    let cover_wild = nsec_record("test", "a.test", &[6, 46, 47]);
    let proof = [cover_wild.clone(), cover_name.clone()];
    let missing = Name::from_str("b.test").unwrap();
    assert!(prove_name_nonexistent(&proof, &missing));
    let selected = nsec_name_nonexistent_proof(&proof, &missing).unwrap();
    assert!(selected.len() <= 3);
    assert!(prove_name_nonexistent(&selected, &missing));

    assert!(!prove_name_nonexistent(
        &[cover_name.clone()],
        &Name::from_str("b.test").unwrap()
    ));

    assert!(!prove_name_nonexistent(
        &proof,
        &Name::from_str("z.test").unwrap()
    ));

    let wild_exists = nsec_record("*.test", "a.test", &[1, 46]);
    assert!(!prove_name_nonexistent(
        &[wild_exists, cover_name],
        &Name::from_str("b.test").unwrap()
    ));

    // The covering NSEC implies the closest encloser; it needs no NSEC of its own.
    let inferred_encloser = [
        nsec_record("!.test", "a.test", &[1, 46]),
        nsec_record("a.test", "c.test", &[1, 46]),
    ];
    assert!(prove_name_nonexistent(
        &inferred_encloser,
        &Name::from_str("b.test").unwrap()
    ));

    let wildcard_nodata = [
        nsec_record("test", "a.test", &[6, 46, 47]),
        nsec_record("a.test", "c.test", &[1, 46]),
        nsec_record("*.test", "a.test", &[28, 46]),
    ];
    assert!(prove_nodata(
        &wildcard_nodata,
        &Name::from_str("b.test").unwrap(),
        RecordType::A.0
    ));
    let selected = nsec_nodata_proof(
        &wildcard_nodata,
        &Name::from_str("b.test").unwrap(),
        RecordType::A.0,
    )
    .unwrap();
    assert!(selected.len() <= 3);

    let [apex, stale, wildcard] = wildcard_nodata;
    let has_the_type = nsec_record("b.test", "c.test", &[1, 46]);
    assert!(
        !prove_nodata(
            &[apex, stale, has_the_type, wildcard],
            &Name::from_str("b.test").unwrap(),
            RecordType::A.0
        ),
        "이름에 그 타입이 있다는 NSEC보다 그 이름을 건너뛰는 NSEC을 믿었습니다"
    );
}

#[test]
fn an_empty_non_terminal_exists_without_data() {
    // x.y.example.test exists, so y.example.test is an empty non-terminal.
    let chain = [
        nsec_record("example.test", "x.y.example.test", &[2, 6, 46, 47]),
        nsec_record("x.y.example.test", "example.test", &[1, 46, 47]),
    ];
    let ent = Name::from_str("y.example.test").unwrap();
    assert_eq!(
        nsec_nodata_proof(&chain, &ent, RecordType::A.0).map(|proof| proof.len()),
        Some(1),
        "빈 중간 노드의 NODATA 를 증명하지 못했습니다"
    );
    assert!(
        !prove_name_nonexistent(&chain, &ent),
        "있는 빈 중간 노드를 없다고 증명했습니다"
    );
}

#[test]
fn a_wildcard_that_is_an_empty_non_terminal_answers_without_data() {
    let chain = [
        nsec_record("example.test", "x.*.example.test", &[2, 6, 46, 47]),
        nsec_record("x.*.example.test", "example.test", &[1, 46, 47]),
    ];
    let answered = Name::from_str("q.example.test").unwrap();
    let proof = |records: &[Record]| {
        nsec_nodata_proof(records, &answered, RecordType::A.0).map(|proof| proof.len())
    };
    assert_eq!(proof(&chain), Some(2));
    assert_eq!(proof(&chain[1..]), None);
}

#[test]
fn a_wildcard_below_an_empty_non_terminal_cannot_be_denied() {
    // y.example.test exists only because *.y.example.test does.
    let chain = [
        nsec_record("example.test", "*.y.example.test", &[2, 6, 46, 47]),
        nsec_record("*.y.example.test", "example.test", &[1, 46, 47]),
    ];
    let answered = Name::from_str("q.y.example.test").unwrap();
    assert!(
        !prove_name_nonexistent(&chain, &answered),
        "와일드카드가 답하는 이름을 없다고 증명했습니다"
    );
    assert!(
        !prove_name_nonexistent(&chain[..1], &answered),
        "꼭대기 NSEC 하나로 와일드카드가 답하는 이름을 부정했습니다"
    );
    assert!(prove_wildcard_expansion(&chain, &answered, 3));
    assert!(
        !prove_wildcard_expansion(&chain, &answered, 2),
        "빈 중간 노드를 건너뛴 와일드카드 확장을 받아들였습니다"
    );
}

#[test]
fn a_delegation_nsec_speaks_only_for_the_ds() {
    // child.example.test is an unsigned delegation: NS without DS or SOA.
    let chain = [
        nsec_record("example.test", "child.example.test", &[2, 6, 46, 47]),
        nsec_record("child.example.test", "example.test", &[2, 46, 47]),
    ];
    let cut = Name::from_str("child.example.test").unwrap();
    let below = Name::from_str("www.child.example.test").unwrap();
    assert!(
        prove_nodata(&chain, &cut, RecordType::DS.0),
        "위임 지점의 DS 부재를 증명하지 못했습니다"
    );
    assert!(
        !prove_nodata(&chain, &cut, RecordType::A.0),
        "자식 영역의 데이터를 부모의 NSEC 으로 부정했습니다"
    );
    assert!(
        !prove_name_nonexistent(&chain, &below),
        "위임 아래 이름을 부모의 NSEC 으로 부정했습니다"
    );
    assert!(!prove_nodata(&chain, &below, RecordType::A.0));

    let dname = [
        nsec_record("example.test", "old.example.test", &[2, 6, 46, 47]),
        nsec_record("old.example.test", "example.test", &[39, 46, 47]),
    ];
    assert!(
        !prove_name_nonexistent(&dname, &Name::from_str("www.old.example.test").unwrap()),
        "DNAME 아래 이름을 없다고 증명했습니다"
    );
}

#[test]
fn a_zone_apex_nsec_cannot_deny_its_own_ds() {
    let apex = [nsec_record(
        "child.example.test",
        "www.child.example.test",
        &[2, 6, 46, 47, 48],
    )];
    let child = Name::from_str("child.example.test").unwrap();
    assert!(
        !prove_nodata(&apex, &child, RecordType::DS.0),
        "자식 영역의 NSEC 으로 DS 부재를 증명했습니다"
    );
    assert!(prove_nodata(&apex, &child, RecordType::A.0));
    let root = [nsec_record(".", "com", &[2, 6, 46, 47, 48])];
    assert!(
        prove_nodata(&root, &Name::root(), RecordType::DS.0),
        "부모가 없는 루트는 꼭대기 NSEC 으로 DS 부재를 증명합니다"
    );
}
