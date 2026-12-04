//! Counts of failed control requests, kept to a fixed number of request shapes.

use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::hash::BuildHasher;
use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock};

use onetdns_core::MutexExt;

/// Request shapes whose failures are counted individually.
const MAX_REQUEST_FAILURE_COUNTS: usize = 256;

/// Transport errors per stage, for sampling their logs.
static CONTROL_ERROR_COUNTS: OnceLock<Mutex<HashMap<&'static str, u64>>> = OnceLock::new();

/// Repeated request failures, by a bounded number of fingerprints.
static REQUEST_FAILURE_COUNTS: OnceLock<Mutex<RequestFailureCounts>> = OnceLock::new();

struct RequestFailureCounts {
    /// Keyed by request shape; the raw request is not kept.
    counts: HashMap<u64, u64>,
    /// Per-process seed, so attackers cannot pick colliding fingerprints.
    fingerprint_state: RandomState,
    /// New shapes seen after the tracking limit.
    overflow: u64,
}

impl Default for RequestFailureCounts {
    fn default() -> Self {
        Self {
            counts: HashMap::new(),
            fingerprint_state: RandomState::new(),
            overflow: 0,
        }
    }
}

impl RequestFailureCounts {
    fn fingerprint(&self, method: &str, path: &str, status: u16) -> u64 {
        self.fingerprint_state.hash_one((method, path, status))
    }

    /// Returns the new count.
    fn increment(&mut self, method: &str, path: &str, status: u16) -> u64 {
        let fingerprint = self.fingerprint(method, path, status);
        if let Some(count) = self.counts.get_mut(&fingerprint) {
            *count = count.saturating_add(1);
            return *count;
        }

        if self.counts.len() < MAX_REQUEST_FAILURE_COUNTS {
            self.counts.insert(fingerprint, 1);
            return 1;
        }

        self.overflow = self.overflow.saturating_add(1);
        self.overflow
    }

    #[cfg(test)]
    /// Count for a shape already tracked.
    fn count(&self, method: &str, path: &str, status: u16) -> u64 {
        self.counts
            .get(&self.fingerprint(method, path, status))
            .copied()
            .unwrap_or(0)
    }
}

/// Which failure of this shape this is, from 1. Peer addresses and raw paths are not kept;
/// shapes beyond the tracking limit share one saturating counter.
pub(super) fn repeated_failure_count(method: &str, path: &str, status: u16) -> u64 {
    REQUEST_FAILURE_COUNTS
        .get_or_init(|| Mutex::new(RequestFailureCounts::default()))
        .lock_recover()
        .increment(method, path, status)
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
fn request_failure_count(method: &str, path: &str, status: u16) -> u64 {
    REQUEST_FAILURE_COUNTS
        .get_or_init(|| Mutex::new(RequestFailureCounts::default()))
        .lock_recover()
        .count(method, path, status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::route::is_state_changing_request;
    use crate::api::testing::{call, test_state};

    #[test]
    fn repeated_failures_are_counted_and_diagnostics_are_not_mutations() {
        let st = test_state("adm", "ro");
        // The counter is process-wide, so a real path would mix in 401s from tests running in
        // parallel.
        let probe = "/v1/__repeated_failure_probe";
        let before = request_failure_count("POST", probe, 401);
        for _ in 0..20 {
            assert_eq!(call(&st, "POST", probe, "", "{}").0, 401);
        }
        assert_eq!(
            request_failure_count("POST", probe, 401),
            before + 20,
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
    fn request_failure_tracking_has_a_fixed_cardinality() {
        let mut counts = RequestFailureCounts::default();
        let method = "GET";
        for index in 0..MAX_REQUEST_FAILURE_COUNTS {
            let path = format!("/__failure_cardinality_probe/{index}");
            assert_eq!(counts.increment(method, &path, 404), 1);
        }
        assert_eq!(counts.counts.len(), MAX_REQUEST_FAILURE_COUNTS);
        assert_eq!(
            counts.increment(method, "/__failure_cardinality_probe/0", 404),
            2,
            "상한에 닿아도 이미 추적 중인 실패의 개별 횟수는 유지해야 합니다"
        );

        let mut sampled = Vec::new();
        for index in 1..=64_u64 {
            let path = format!("/__failure_cardinality_overflow/{index}");
            let count = counts.increment(method, &path, 404);
            assert_eq!(
                count, index,
                "상한 밖 실패는 단일 포화 카운터로 묶어야 합니다"
            );
            if should_log_repeated_failure(count) {
                sampled.push(count);
            }
        }
        assert_eq!(counts.counts.len(), MAX_REQUEST_FAILURE_COUNTS);
        assert_eq!(sampled, [1, 2, 4, 8, 16, 32, 64]);
    }
}
