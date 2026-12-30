use super::*;

#[test]
fn contact_is_recorded_only_for_configured_peers() {
    let contacts = Contacts::new([2].into_iter());
    assert_eq!(contacts.since(2), None);
    contacts.record(2, "1.0.0");
    contacts.record(9, "1.0.0");
    assert!(contacts.since(2).expect("기록") < Duration::from_secs(5));
    assert_eq!(contacts.since(9), None, "설정에 없는 노드는 적지 않는다");
}

#[test]
/// The version log fires only on a change, which relies on this.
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
