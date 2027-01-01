use super::*;

#[test]
fn diagnostic_post_requests_do_not_take_the_mutation_lock() {
    for path in [
        "/v1/config/validate",
        "/v1/config/diff",
        "/v1/config/set/diff",
        "/v1/explain",
        "/v1/policies/simulate",
        "/v1/tls/validate",
        "/v1/tls/revocation-check",
        "/v1/client-setup/stamps",
        "/v1/client-setup/apple-profile",
        "/v1/upstreams/test",
    ] {
        assert!(!is_state_changing_request("POST", path), "{path}");
    }
    assert!(is_state_changing_request("POST", "/v1/config/set"));
    assert!(is_state_changing_request("PATCH", "/v1/clients"));
    assert!(!is_state_changing_request("GET", "/v1/config"));
}

#[test]
fn raft_changes_use_log_ordering_instead_of_the_http_mutation_lock() {
    for path in ["/v1/cluster/propose", "/v1/cluster/voters"] {
        assert!(is_state_changing_request("POST", path));
        assert!(!requires_control_mutation_lock("POST", path));
    }
    assert!(requires_control_mutation_lock("POST", "/v1/config/set"));
}

#[test]
fn adding_a_blocklist_locks_only_its_own_save() {
    assert!(is_state_changing_request(
        "POST",
        "/v1/filter/subscriptions"
    ));
    assert!(!requires_control_mutation_lock(
        "POST",
        "/v1/filter/subscriptions"
    ));
    for method in ["PATCH", "DELETE"] {
        assert!(requires_control_mutation_lock(
            method,
            "/v1/filter/subscriptions"
        ));
    }
}

#[test]
fn refreshing_one_list_does_not_hold_up_other_changes() {
    assert!(is_state_changing_request(
        "POST",
        "/v1/filter/subscriptions/refresh"
    ));
    assert!(!requires_control_mutation_lock(
        "POST",
        "/v1/filter/subscriptions/refresh"
    ));
}
