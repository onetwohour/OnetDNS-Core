use super::*;

#[test]
fn contact_is_recorded_only_for_configured_peers() {
    let contacts = Contacts::new([2].into_iter());
    assert!(!contacts.within(2, Duration::MAX));
    contacts.record(2, "1.0.0");
    contacts.record(9, "1.0.0");
    assert!(contacts.within(2, Duration::MAX));
    assert!(
        !contacts.within(9, Duration::MAX),
        "설정에 없는 노드는 적지 않는다"
    );
}

#[test]
fn a_contact_counts_until_the_window_has_passed() {
    let window = Duration::from_secs(60 * 60);
    let mut contacts = Contacts::new([2].into_iter());
    contacts.record(2, "1.0.0");
    assert!(contacts.within(2, window));
    contacts.origin -= window * 3 / 4;
    assert!(contacts.within(2, window));
    contacts.origin -= window / 4 + Duration::from_millis(1);
    assert!(!contacts.within(2, window));
}

#[test]
fn peer_version_is_noted_only_when_it_changes() {
    let contacts = Contacts::new([2].into_iter());
    assert_eq!(contacts.version(2), None);
    assert!(contacts.record(2, "1.0.0"), "처음 받은 버전");
    assert!(!contacts.record(2, "1.0.0"));
    assert!(contacts.record(2, "1.1.0"));
    assert_eq!(contacts.version(2).as_deref(), Some("1.1.0"));
    assert!(
        !contacts.record(9, "1.0.0"),
        "설정에 없는 노드는 적지 않는다"
    );
    assert_eq!(contacts.version(9), None);
}
