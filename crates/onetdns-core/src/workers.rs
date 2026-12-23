//! Threads started to wait on upstreams: workers a pool adds while all of its own are busy, and
//! threads that run one exchange each. Outsiders decide how many queries wait, so the process
//! bounds these threads together.

use std::sync::OnceLock;
use std::time::Duration;

use crate::places::{Place, Places};

/// std's default thread stack, the one base workers resolve on.
pub const STACK_BYTES: usize = 2 << 20;

/// How long an extra worker stays without work: shorter starts threads for every burst, longer
/// keeps a burst's stacks after it.
pub const IDLE: Duration = Duration::from_secs(30);

static RUNNING: Places = Places::new();

/// Extra workers the process may run at once. Each may grow its stack to `STACK_BYTES` and waits
/// on at least one upstream socket, so the smaller of the two shares bounds them.
pub fn limit() -> usize {
    static LIMIT: OnceLock<usize> = OnceLock::new();
    *LIMIT.get_or_init(|| {
        let stacks = crate::memory::Holder::ExtraWorkers.bytes() / STACK_BYTES;
        stacks.min(crate::upstream::limit())
    })
}

/// The place of one extra worker; dropping it gives the place back.
#[must_use]
pub struct Extra {
    _place: Place<'static>,
}

impl Extra {
    /// None while the process runs as many extra workers as it may.
    pub fn try_new() -> Option<Self> {
        RUNNING.take(limit()).map(|place| Self { _place: place })
    }
}
