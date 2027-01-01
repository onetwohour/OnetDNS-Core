use super::*;

#[test]
fn startup_failures_are_bounded() {
    let mut policy = RestartPolicy::default();
    for expected_ms in [10, 20, 40, 80] {
        assert_eq!(
            policy.child_exited(false, Duration::from_millis(1)),
            RestartDecision::RestartAfter(Duration::from_millis(expected_ms))
        );
    }
    assert_eq!(
        policy.child_exited(false, Duration::from_millis(1)),
        RestartDecision::GiveUp
    );
}

#[test]
fn ready_child_resets_startup_failures_and_backoff_is_capped() {
    let mut policy = RestartPolicy::default();
    for _ in 0..3 {
        let _ = policy.child_exited(false, Duration::from_millis(1));
    }
    let _ = policy.child_exited(true, Duration::from_secs(1));
    for _ in 0..20 {
        assert_ne!(
            policy.child_exited(true, Duration::from_secs(1)),
            RestartDecision::GiveUp
        );
    }
    assert_eq!(
        policy.child_exited(true, Duration::from_secs(1)),
        RestartDecision::RestartAfter(MAX_RESTART_DELAY)
    );
}

#[test]
fn stable_runtime_resets_restart_delay() {
    let mut policy = RestartPolicy::default();
    let _ = policy.child_exited(true, Duration::from_secs(1));
    let _ = policy.child_exited(true, Duration::from_secs(1));
    assert_eq!(
        policy.child_exited(true, STABLE_RUNTIME),
        RestartDecision::RestartAfter(BASE_RESTART_DELAY)
    );
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[test]
fn a_successor_needs_as_much_memory_again() {
    assert!(room_for_successor(Some((2 << 30, 1 << 30))).is_ok());
    assert!(room_for_successor(Some((1 << 30, 1 << 30))).is_ok());
    assert!(room_for_successor(Some((1 << 30, 2 << 30))).is_err());
    assert!(
        room_for_successor(None).is_ok(),
        "읽지 못한 값은 막지 않습니다"
    );
}
