//! Counts of failed control requests and transport errors, for sampling their logs.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock};

use onetdns_core::MutexExt;

use super::openapi::operation;

/// Transport errors per stage, for sampling their logs.
static CONTROL_ERROR_COUNTS: OnceLock<Mutex<HashMap<&'static str, u64>>> = OnceLock::new();

/// Failed requests by the API document's operation and the status. Paths outside the document
/// share one count per status, so the counts are bounded by the document, not by what requests
/// send.
#[derive(Default)]
pub(super) struct RequestFailures(Mutex<HashMap<(Option<usize>, u16), u64>>);

impl RequestFailures {
    /// Which failure of this shape this is, from 1.
    pub(super) fn count(&self, method: &str, path: &str, status: u16) -> u64 {
        let shape = (operation(method, path), status);
        let mut counts = self.0.lock_recover();
        let count = counts.entry(shape).or_insert(0);
        *count = count.saturating_add(1);
        *count
    }

    #[cfg(test)]
    pub(super) fn counted(&self, method: &str, path: &str, status: u16) -> u64 {
        let shape = (operation(method, path), status);
        self.0.lock_recover().get(&shape).copied().unwrap_or(0)
    }
}

pub(super) fn should_log_repeated_failure(count: u64) -> bool {
    count == 1 || count.is_power_of_two()
}

/// Counts transport errors and logs only the 1st, 2nd, 4th, ... one.
pub(super) fn record_control_error(
    stage: &'static str,
    peer: Option<SocketAddr>,
    detail: impl std::fmt::Display,
) {
    let count = {
        let mut counts = CONTROL_ERROR_COUNTS
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock_recover();
        let count = counts.entry(stage).or_insert(0);
        *count = count.saturating_add(1);
        *count
    };
    if count == 1 || count.is_power_of_two() {
        let peer = peer
            .map(|value| value.to_string())
            .unwrap_or_else(|| "-".to_string());
        onetdns_core::warn!(event = "control.transport_error",
            transport = "control",
            stage = stage,
            peer = %peer,
            count = count,
            error = %detail,
            "Error on a dashboard connection"
        );
    }
}

#[cfg(test)]
pub(super) fn control_error_count(stage: &str) -> u64 {
    CONTROL_ERROR_COUNTS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock_recover()
        .get(stage)
        .copied()
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::route::is_state_changing_request;
    use crate::api::testing::{call, test_state};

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
}
