use super::*;
use crate::api::route::is_state_changing_request;
use crate::api::testing::{call, test_state};

impl RequestFailures {
    fn counted(&self, method: &str, path: &str, status: u16) -> u64 {
        let shape = (operation(method, path), status);
        self.0.lock_recover().get(&shape).copied().unwrap_or(0)
    }
}

#[test]
fn repeated_failures_are_counted_and_diagnostics_are_not_mutations() {
    let st = test_state("adm", "ro");
    for _ in 0..20 {
        assert_eq!(call(&st, "POST", "/v1/block", "", "{}").0, 401);
    }
    assert_eq!(
        st.audit.failures().counted("POST", "/v1/block", 401),
        20,
        "실패를 세지 않으면 억제할 기준이 없습니다"
    );

    for path in ["/v1/resolve", "/v1/explain", "/v1/policies/simulate"] {
        assert!(
            !is_state_changing_request("POST", path),
            "{path}는 아무것도 바꾸지 않습니다"
        );
    }
    // Control: a real change stays a change.
    assert!(is_state_changing_request("POST", "/v1/block"));
    assert!(is_state_changing_request("DELETE", "/v1/tokens"));
}

#[test]
fn failures_are_counted_by_operation_not_by_path() {
    let failures = RequestFailures::default();
    let mut sampled = Vec::new();
    for index in 1..=64_u64 {
        let count = failures.count("GET", &format!("/__unlisted/{index}"), 404);
        assert_eq!(
            count, index,
            "문서에 없는 경로는 상태마다 한 횟수를 함께 써야 합니다"
        );
        if should_log_repeated_failure(count) {
            sampled.push(count);
        }
    }
    assert_eq!(sampled, [1, 2, 4, 8, 16, 32, 64]);
    assert_eq!(failures.count("GET", "/v1/jobs/1", 404), 1);
    assert_eq!(
        failures.count("GET", "/v1/jobs/2", 404),
        2,
        "한 작업의 경로는 한 횟수를 써야 합니다"
    );
    assert_eq!(
        failures.count("GET", "/v1/jobs/1", 500),
        1,
        "상태가 다르면 따로 셉니다"
    );
    assert_eq!(failures.0.lock_recover().len(), 3);
}
