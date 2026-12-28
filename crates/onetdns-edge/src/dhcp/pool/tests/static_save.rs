//! Static assignment changes whose file cannot be written.

use super::*;

#[test]
/// A client could get an assignment a restart forgets. One set aside for other settings stays in
/// the file.
fn a_change_that_cannot_be_saved_is_undone() {
    let dir = ScratchDir::new();
    let folder = dir.join("static");
    std::fs::create_dir(&folder).unwrap();
    let (applied, set_aside) = (identity_for(1), identity_for(2));
    let text = format!(
        "{RESERVATION_HEADER}{} 192.168.1.50 hostname=printer\n{} 10.0.0.5\n",
        applied.to_text(),
        set_aside.to_text()
    );
    let mut c = cfg();
    c.range_end = c.range_start;
    c.static_file = Some(static_file(&folder, "undo", &text));
    let mut pool = LeasePool::new(&c);
    std::fs::remove_dir_all(&folder).unwrap();

    let only = u32::from(c.range_start);
    for identity in [&applied, &set_aside] {
        let save = pool.add_reservation(identity.clone(), only, None).unwrap();
        assert!(pool.write_or_undo(save).is_err());
        let save = pool.remove_reservation(identity).unwrap().unwrap();
        assert!(pool.write_or_undo(save).is_err());
    }
    let listed: Vec<_> = pool
        .reservations()
        .into_iter()
        .map(|entry| (entry.identity, u32::from(entry.ip), entry.hostname))
        .collect();
    assert_eq!(
        listed,
        [(
            applied,
            u32::from(Ipv4Addr::new(192, 168, 1, 50)),
            Some("printer".to_string())
        )],
        "저장하지 못한 변경이 할당을 바꿨습니다"
    );
    assert_eq!(
        pool.allocate(&identity_for(3)),
        Some(only),
        "되돌린 할당이 주소를 쥐고 있습니다"
    );

    std::fs::create_dir(&folder).unwrap();
    let save = pool.add_reservation(identity_for(4), only, None).unwrap();
    pool.write_or_undo(save).unwrap();
    let saved = std::fs::read_to_string(c.static_file.as_ref().unwrap()).unwrap();
    assert!(
        saved.contains(&format!("{} 10.0.0.5", set_aside.to_text())),
        "되돌린 변경이 제쳐 둔 할당을 파일에서 지웠습니다: {saved}"
    );
}
