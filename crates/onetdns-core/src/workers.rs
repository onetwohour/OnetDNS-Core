//! Threads started to wait on upstreams: workers a pool adds while all of its own are busy, and
//! threads that run one exchange each. Outsiders decide how many queries wait, so the process
//! bounds these threads together.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

/// std's default thread stack, the one base workers resolve on.
pub const STACK_BYTES: usize = 2 << 20;

/// How long an extra worker stays without work: shorter starts threads for every burst, longer
/// keeps a burst's stacks after it.
pub const IDLE: Duration = Duration::from_secs(30);

static RUNNING: AtomicUsize = AtomicUsize::new(0);

/// Extra workers the process may run at once. Each may grow its stack to `STACK_BYTES` and waits
/// on at least one upstream socket, so the smaller of the two shares bounds them.
pub fn limit() -> usize {
    static LIMIT: OnceLock<usize> = OnceLock::new();
    *LIMIT.get_or_init(|| {
        let stacks = crate::memory::Holder::ExtraWorkers.bytes() / STACK_BYTES;
        stacks.min(crate::udp::upstream_socket_limit())
    })
}

/// The place of one extra worker; dropping it gives the place back.
#[must_use]
pub struct Extra(());

impl Extra {
    /// None while the process runs as many extra workers as it may.
    pub fn try_new() -> Option<Self> {
        RUNNING
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |running| {
                (running < limit()).then_some(running + 1)
            })
            .ok()
            .map(|_| Self(()))
    }
}

impl Drop for Extra {
    fn drop(&mut self) {
        RUNNING.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_run_out_at_the_limit_and_come_back_when_dropped() {
        // Other tests may hold places, so count from what is free now.
        let mut held = Vec::new();
        while let Some(extra) = Extra::try_new() {
            held.push(extra);
        }
        assert!(!held.is_empty(), "추가 워커를 하나도 띄울 수 없습니다");
        assert!(
            held.len() <= limit(),
            "상한보다 많은 추가 워커를 허락했습니다"
        );
        held.pop();
        assert!(
            Extra::try_new().is_some(),
            "돌려준 자리를 다시 쓰지 못했습니다"
        );
    }
}
