use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock};

use onetdns_core::MutexExt;

use super::openapi::operation;

pub(super) static CONTROL_ERROR_COUNTS: OnceLock<Mutex<HashMap<&'static str, u64>>> =
    OnceLock::new();

/// Paths outside the API document share one count, so requests cannot grow the map.
#[derive(Default)]
pub(super) struct RequestFailures(Mutex<HashMap<(Option<usize>, u16), u64>>);

impl RequestFailures {
    pub(super) fn count(&self, method: &str, path: &str, status: u16) -> u64 {
        let shape = (operation(method, path), status);
        let mut counts = self.0.lock_recover();
        let count = counts.entry(shape).or_insert(0);
        *count = count.saturating_add(1);
        *count
    }
}

pub(super) fn should_log_repeated_failure(count: u64) -> bool {
    count == 1 || count.is_power_of_two()
}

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
#[path = "../../tests/unit/api/failures.rs"]
mod tests;
