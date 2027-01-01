use super::*;

#[test]
fn a_repeated_failure_is_logged_once_a_minute() {
    let mut warnings = PersistWarnings::default();
    let now = Instant::now();
    let path = Path::new("unwritable.json");
    assert!(warnings.should_log(path, "denied", now));
    assert!(!warnings.should_log(path, "denied", now));
    assert!(warnings.should_log(path, "read-only", now));
    assert!(!warnings.should_log(path, "read-only", now + Duration::from_secs(59)));
    assert!(warnings.should_log(path, "read-only", now + Duration::from_secs(60)));
    assert!(warnings.should_log(Path::new("other.json"), "read-only", now));
    warnings.forget();
    assert!(warnings.should_log(Path::new("other.json"), "read-only", now));
}
