use super::*;

#[test]
/// A silent peer with no reason to send is not dead and must stay unknown.
fn peer_health_follows_authenticated_contact() {
    let window = Duration::from_millis(400);
    let recent = Some(Duration::from_millis(50));
    let old = Some(Duration::from_secs(5));
    assert_eq!(peer_health(recent, window, true), Some(true));
    assert_eq!(peer_health(recent, window, false), Some(true));
    assert_eq!(peer_health(old, window, true), Some(false));
    assert_eq!(peer_health(None, window, true), Some(false));
    assert_eq!(peer_health(old, window, false), None);
    assert_eq!(peer_health(None, window, false), None);
}
