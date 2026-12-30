use super::*;

#[test]
fn the_name_index_counts_its_keys_so_lookups_for_others_skip_the_lock() {
    let index = LeaseNameIndex::default();
    let lease = |ip: u32, expiry: u64, name: &str| Lease {
        mac: [0; 6],
        ip,
        expiry,
        hostname: Some(name.into()),
        changed: 0,
    };
    let (tv, tv_again, other_tv) = (lease(10, 1, "TV"), lease(10, 2, "TV"), lease(11, 1, "tv"));
    index.write().learn(&tv);
    index.write().learn(&other_tv);
    assert!(index.may_hold_name(b"tv"));
    assert!(index.may_hold_address(Ipv4Addr::from(10)));
    assert_eq!(
        index.present.total(),
        3,
        "이름 하나와 주소 둘을 세야 합니다"
    );

    index.write().replace(Some(&tv), &tv_again);
    assert_eq!(
        index.present.total(),
        3,
        "만료 시각만 바뀌면 세는 수가 같아야 합니다"
    );
    index.write().forget(&tv_again);
    assert!(
        index.may_hold_name(b"tv"),
        "다른 임대가 같은 이름을 들고 있으면 이름은 남아야 합니다"
    );
    assert_eq!(index.present.total(), 2);
    index.write().replace(Some(&other_tv), &lease(11, 1, "pc"));
    assert!(index.may_hold_name(b"pc"));
    assert_eq!(index.present.total(), 2);
    index.write().forget(&lease(11, 1, "pc"));
    assert_eq!(
        index.present.total(),
        0,
        "임대가 모두 사라지면 카운터도 모두 0이어야 합니다"
    );
}
