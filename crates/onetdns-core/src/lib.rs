//! Policy traits and primitives shared by the upper crates.
//!
//! This is the layer right above onetdns-proto. Its traits are the boundary between the data
//! plane and the filter, ACL and rate-limit implementations, so upper crates meet only here.

/// Per-client connection limits shared by the TCP and QUIC listeners.
pub mod admission;
mod base32hex;
/// Bounded caches.
pub mod bounded_map;
pub mod client;
mod counter;
pub mod flight;
pub mod fs;
#[cfg(feature = "fuzz")]
pub mod fuzz;
mod hex;
pub mod ipnet;
/// Confines a panic to the query that caused it.
pub mod isolation;
pub mod json;
mod key_counts;
/// Listening sockets; the unspecified IPv6 address takes IPv4 too.
pub mod listen;
pub mod lock;
pub mod log;
pub mod mac;
pub mod memory;
/// ML-DSA signing and verification.
pub mod ml_dsa;
/// The HTTPS origin the dashboard is published under.
pub mod origin;
pub mod pace;
pub mod places;
/// What ACLs, rate limits and blocking must guarantee.
pub mod policy;
/// Waiting for sockets to become readable or writable.
pub mod poll;
#[cfg(unix)]
pub mod posix;
mod readers;
pub mod rng;
/// RSA signature verification.
pub mod rsa;
/// A secret string whose clones share one buffer.
pub mod secret;
pub mod sharded;
pub mod signal;
/// A value that is replaced as a whole.
pub mod snapshot;
pub mod state_line;
pub mod system_log;
#[cfg(unix)]
/// An allocator with a small per-thread cache.
pub mod talloc;
/// TCP streams that honor an absolute deadline and a stop signal, and connects that do not block.
pub mod tcp;
#[cfg(feature = "test-alloc")]
pub mod test_alloc;
#[cfg(any(test, feature = "test-scratch"))]
pub mod test_scratch;
#[cfg(any(test, feature = "test-sockets"))]
pub mod test_sockets;
pub mod timers;
pub mod token;
/// UDP sockets that ICMP errors cannot break.
pub mod udp;
pub mod upstream;
#[cfg(windows)]
mod winsock;
pub mod workers;

pub use base32hex::{from_base32hex, from_base32hex_array, to_base32hex};
pub use bounded_map::BoundedMap;
pub use client::{
    canonical_client_id, ClientId, ClientIds, ClientIndex, ClientInfo, ClientSource, Transport,
};
pub use counter::Counter;
pub use hex::{from_hex, from_hex_array, from_lower_hex_array, push_hex, to_hex};
pub use ipnet::{is_globally_routable, IpNet, NetIndex};
pub use key_counts::KeyCounts;
pub use origin::{dashboard_path_overlap, HttpsOrigin, DASHBOARD_PATHS};
pub use policy::{
    AccessControl, AclDecision, BlockResponse, CnameTarget, DropReason, FilterEngine,
    FilterExplanation, FilterVerdict, MatchStage, RateDecision, RateLimiter, RewriteTarget,
};
pub use readers::{Readers, Reading};
pub use rng::{
    ephemeral_random_array, fill_ephemeral_random, fill_random, random_array, try_fill_random,
    try_random_array,
};
pub use secret::{split_url_credentials, SecretBytes, SecretString};
pub use sharded::{Hashed, HashedMap, Sharded};
pub use snapshot::{slot_count, thread_slot, Snapshot, SnapshotCell};

use std::collections::HashMap;
use std::hash::Hash;

/// Size classes of the thread-local allocator. A request is rounded up to one of these so that
/// freed blocks of the same class can be reused.
pub const ALLOC_SIZE_CLASSES: [usize; 12] =
    [16, 32, 48, 64, 96, 128, 192, 256, 384, 512, 1024, 2048];

/// Largest alignment the size classes handle; larger ones go to the system allocator.
pub const ALLOC_MAX_ALIGN: usize = 16;

/// The smallest class that fits `size`, or `size` itself when no class fits or the alignment is
/// too large.
pub fn alloc_class_size(size: usize, align: usize) -> usize {
    if size == 0 || align > ALLOC_MAX_ALIGN {
        return size;
    }
    match ALLOC_SIZE_CLASSES.iter().find(|&&class| size <= class) {
        Some(&class) => class,
        None => size,
    }
}

/// Locks a mutex even when a panicking thread poisoned it.
///
/// Unwrapping a poisoned lock would spread one request's panic to every later request that
/// takes the lock. Recovery does not make the data consistent: state behind these locks must
/// stay usable after a partial update.
pub trait MutexExt<T: ?Sized> {
    fn lock_recover(&self) -> std::sync::MutexGuard<'_, T>;
}

impl<T: ?Sized> MutexExt<T> for std::sync::Mutex<T> {
    fn lock_recover(&self) -> std::sync::MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Returns bucket memory after a peak: shrinks to room for twice the entries once that needs fewer
/// slots, about when a quarter of the room is used, so it does not churn. Removed entries keep
/// slots that `HashMap::capacity` leaves out, so only `shrink_to` can tell.
pub fn shrink_if_sparse<K: Eq + Hash, V>(map: &mut HashMap<K, V>) {
    if map.is_empty() {
        map.shrink_to_fit();
        return;
    }
    map.shrink_to(map.len().saturating_mul(2));
}

/// Seconds since 1970; 0 when the clock reads earlier.
pub fn unix_now() -> u64 {
    since_epoch().as_secs()
}

/// [`unix_now`] in milliseconds.
pub fn unix_now_ms() -> u64 {
    since_epoch().as_millis() as u64
}

/// [`unix_now`] in microseconds.
pub fn unix_now_us() -> u64 {
    since_epoch().as_micros() as u64
}

/// [`unix_now`] in nanoseconds.
pub fn unix_now_ns() -> u64 {
    since_epoch().as_nanos() as u64
}

fn since_epoch() -> std::time::Duration {
    std::time::UNIX_EPOCH.elapsed().unwrap_or_default()
}

/// Time since boot. Unlike the wall clock it never steps, and unlike `Instant` on Linux and macOS
/// it keeps counting while the system sleeps.
pub fn uptime() -> std::time::Duration {
    Uptime::now().since_boot()
}

/// A point on the [`uptime`] clock in nanoseconds, to measure ages with as `Instant` does.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Uptime(u64);

impl Uptime {
    pub fn now() -> Self {
        // Miri runs no foreign function, so `Instant` stands in, counting from the first call.
        #[cfg(miri)]
        let since_boot = {
            static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
            START.get_or_init(std::time::Instant::now).elapsed()
        };
        #[cfg(all(windows, not(miri)))]
        let since_boot = {
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn GetTickCount64() -> u64;
            }
            // SAFETY: GetTickCount64 takes no arguments and cannot fail.
            std::time::Duration::from_millis(unsafe { GetTickCount64() })
        };
        #[cfg(all(unix, not(miri)))]
        let since_boot = {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            const CLOCK: libc::clockid_t = libc::CLOCK_BOOTTIME;
            // Apple's CLOCK_MONOTONIC counts sleep.
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;
            // SAFETY: All-zero bits are a valid timespec.
            let mut now: libc::timespec = unsafe { std::mem::zeroed() };
            // SAFETY: `now` is a live timespec for the call to fill.
            let rc = unsafe { libc::clock_gettime(CLOCK, &mut now) };
            assert_eq!(rc, 0, "every supported kernel has this clock");
            std::time::Duration::new(now.tv_sec as u64, now.tv_nsec as u32)
        };
        Uptime(Self::nanos(since_boot).unwrap_or(u64::MAX))
    }

    /// None past the 584 years that a `u64` of nanoseconds holds.
    fn nanos(duration: std::time::Duration) -> Option<u64> {
        u64::try_from(duration.as_nanos()).ok()
    }

    pub fn since_boot(self) -> std::time::Duration {
        std::time::Duration::from_nanos(self.0)
    }

    /// Zero when `earlier` is later.
    pub fn saturating_duration_since(self, earlier: Uptime) -> std::time::Duration {
        std::time::Duration::from_nanos(self.0.saturating_sub(earlier.0))
    }

    pub fn elapsed(self) -> std::time::Duration {
        Uptime::now().saturating_duration_since(self)
    }

    pub fn checked_add(self, duration: std::time::Duration) -> Option<Uptime> {
        self.0.checked_add(Self::nanos(duration)?).map(Uptime)
    }

    pub fn checked_sub(self, duration: std::time::Duration) -> Option<Uptime> {
        self.0.checked_sub(Self::nanos(duration)?).map(Uptime)
    }
}

/// Saturates: a lifetime too long to count never ends.
impl std::ops::Add<std::time::Duration> for Uptime {
    type Output = Uptime;

    fn add(self, duration: std::time::Duration) -> Uptime {
        self.checked_add(duration).unwrap_or(Uptime(u64::MAX))
    }
}

/// Stops at boot.
impl std::ops::Sub<std::time::Duration> for Uptime {
    type Output = Uptime;

    fn sub(self, duration: std::time::Duration) -> Uptime {
        self.checked_sub(duration).unwrap_or(Uptime(0))
    }
}

/// `now` plus `wait`. A wait past the last instant `Instant` can hold is cut to at least half of
/// the time left before it.
pub fn instant_after(now: std::time::Instant, mut wait: std::time::Duration) -> std::time::Instant {
    loop {
        match now.checked_add(wait) {
            Some(at) => return at,
            None => wait /= 2,
        }
    }
}

/// Both clocks in one unit, read together to move deadlines between them: the wall clock outlives a
/// restart, and uptime does not move when the wall clock is set. On both, `u64::MAX` means never.
#[derive(Clone, Copy, Debug)]
pub struct Clocks {
    pub wall: u64,
    pub uptime: u64,
}

/// Wall clock less uptime in whole seconds, kept by [`Clocks::now`]; `i64::MIN` until it runs.
static WALL_LESS_UPTIME: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(i64::MIN);

impl Clocks {
    /// In seconds. The difference between the two clocks is kept from one read to the next until
    /// the wall clock moves ([`Clocks::wall_moved_since`]), so a time moved to the other clock and
    /// back is the time it was. `wall` never runs ahead of the wall clock, so a time saved with it
    /// is never in the future to the next process.
    pub fn now() -> Self {
        Self::read(since_epoch(), uptime(), &WALL_LESS_UPTIME)
    }

    /// `uptime` in both clocks, by the difference `kept` holds unless the wall clock moved from it.
    fn read(
        wall: std::time::Duration,
        uptime: std::time::Duration,
        kept: &std::sync::atomic::AtomicI64,
    ) -> Self {
        use std::sync::atomic::Ordering::Relaxed;
        let apart = wall.as_millis() as i64 - uptime.as_millis() as i64;
        let mut held = kept.load(Relaxed);
        // A second to spare, or a difference near a whole second would move at every read.
        if !(0..2_000).contains(&apart.saturating_sub(held.saturating_mul(1_000))) {
            held = apart.div_euclid(1_000);
            kept.store(held, Relaxed);
        }
        let uptime = uptime.as_secs();
        Clocks {
            wall: uptime.saturating_add_signed(held),
            uptime,
        }
    }

    /// The uptime second a wall-clock deadline falls on; one already past is now.
    pub fn uptime_of(self, wall: u64) -> u64 {
        if wall == u64::MAX {
            return u64::MAX;
        }
        self.uptime.saturating_add(wall.saturating_sub(self.wall))
    }

    /// The wall-clock second an uptime deadline falls on; one already past is now.
    pub fn wall_of(self, uptime: u64) -> u64 {
        if uptime == u64::MAX {
            return u64::MAX;
        }
        self.wall.saturating_add(uptime.saturating_sub(self.uptime))
    }

    /// Whether the wall clock moved against uptime since `earlier`, both read by [`Clocks::now`]:
    /// someone set it, or a time service slewed it.
    pub fn wall_moved_since(self, earlier: Clocks) -> bool {
        let apart = |clocks: Clocks| clocks.wall.wrapping_sub(clocks.uptime);
        apart(self) != apart(earlier)
    }
}

#[cfg(test)]
#[path = "../tests/unit/root.rs"]
mod tests;
