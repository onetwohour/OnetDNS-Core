use super::*;

#[test]
fn contact_is_recorded_only_for_configured_peers() {
    let contacts = Contacts::new([2].into_iter());
    let now = contacts.origin;
    assert!(!contacts.within(2, Duration::MAX, now));
    contacts.record(2, "1.0.0", now);
    contacts.record(9, "1.0.0", now);
    assert!(contacts.within(2, Duration::MAX, now));
    assert!(
        !contacts.within(9, Duration::MAX, now),
        "설정에 없는 노드는 적지 않는다"
    );
}

#[test]
fn a_contact_counts_until_the_window_has_passed() {
    let window = Duration::from_secs(1);
    let contacts = Contacts::new([2].into_iter());
    let heard = contacts.origin + Duration::from_secs(60 * 60);
    contacts.record(2, "1.0.0", heard);
    assert!(contacts.within(2, window, heard + window));
    let past = window + Duration::from_millis(1);
    assert!(!contacts.within(2, window, heard + past));
}

#[test]
fn peer_version_is_noted_only_when_it_changes() {
    let contacts = Contacts::new([2].into_iter());
    let now = contacts.origin;
    assert_eq!(contacts.version(2), None);
    assert!(contacts.record(2, "1.0.0", now), "처음 받은 버전");
    assert!(!contacts.record(2, "1.0.0", now));
    assert!(contacts.record(2, "1.1.0", now));
    assert_eq!(contacts.version(2).as_deref(), Some("1.1.0"));
    assert!(
        !contacts.record(9, "1.0.0", now),
        "설정에 없는 노드는 적지 않는다"
    );
    assert_eq!(contacts.version(9), None);
}
