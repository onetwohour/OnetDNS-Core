#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TtlLifetime {
    expires_at_millis: u64,
}

impl TtlLifetime {
    pub(crate) fn new(ttl_secs: u32) -> Self {
        Self {
            expires_at_millis: cache_now_millis()
                .saturating_add(u64::from(ttl_secs).saturating_mul(1_000)),
        }
    }

    /// Rounded up, so an answer never goes out with TTL 0.
    pub(crate) fn remaining_secs(self, now_millis: u64) -> Option<u32> {
        let millis = self.expires_at_millis.checked_sub(now_millis)?;
        (millis > 0).then(|| millis.div_ceil(1_000).min(u64::from(u32::MAX)) as u32)
    }

    pub(crate) fn is_live(self, now_millis: u64) -> bool {
        self.expires_at_millis > now_millis
    }
}

/// Since boot, so setting the clock does not move expiry and a sleep counts.
pub(crate) fn cache_now_millis() -> u64 {
    onetdns_core::uptime().as_millis() as u64
}

pub(crate) fn min_optional_ttl(left: Option<u32>, right: Option<u32>) -> Option<u32> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (Some(ttl), None) | (None, Some(ttl)) => Some(ttl),
        (None, None) => None,
    }
}

pub(crate) fn now_secs() -> u32 {
    onetdns_core::unix_now() as u32
}

#[cfg(test)]
#[path = "../tests/unit/ttl.rs"]
mod tests;
