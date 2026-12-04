pub use onetdns_core::rng::fill_random;

/// Panics when the OS cannot supply randomness: a handshake without it would derive predictable
/// secrets.
pub fn random_32() -> [u8; 32] {
    onetdns_core::rng::random_array::<32>()
}

/// Unix time in seconds; 0 when the clock reads before 1970.
pub(crate) fn now_epoch() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
