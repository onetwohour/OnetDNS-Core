pub mod admission;
mod ascii;
mod base32hex;
mod base64;
pub mod bounded_map;
mod change;
pub mod client;
mod counter;
pub mod date;
pub mod error;
pub mod flight;
pub mod fs;
#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz;
mod hex;
pub mod http_field;
pub mod ipnet;
pub mod isolation;
pub mod jobs;
pub mod json;
mod key_counts;
pub mod listen;
pub mod localtime;
pub mod lock;
pub mod log;
pub mod mac;
pub mod memory;
pub mod ml_dsa;
pub mod order;
pub mod origin;
pub mod pace;
pub mod parallel;
pub mod pem;
pub mod places;
pub mod policy;
pub mod poll;
#[cfg(unix)]
pub mod posix;
pub mod quota;
mod readers;
pub mod rng;
pub mod rsa;
pub mod secret;
pub mod sharded;
pub mod signal;
pub mod slab;
pub mod snapshot;
pub mod state_line;
#[cfg(unix)]
pub mod talloc;
pub mod tcp;
#[cfg(feature = "test-alloc")]
pub mod test_alloc;
#[cfg(any(test, feature = "test-process"))]
pub mod test_process;
#[cfg(any(test, feature = "test-scratch"))]
pub mod test_scratch;
#[cfg(any(test, feature = "test-sockets"))]
pub mod test_sockets;
#[cfg(any(test, feature = "test-threads"))]
pub mod test_threads;
#[cfg(any(test, feature = "test-time"))]
pub mod test_time;
pub mod timers;
pub mod token;
pub mod udp;
pub mod upstream;
#[cfg(windows)]
mod winsock;
pub mod workers;

pub use ascii::{from_decimal, push_ascii, push_decimal};
pub use base32hex::{
    base32hex_digits, from_base32hex, from_base32hex_array, read_base32hex, to_base32hex,
};
pub use base64::{
    from_base64, from_base64url, push_base64, read_base64, read_base64url, to_base64, to_base64url,
};
pub use bounded_map::{BoundedMap, Prehashed};
pub use change::ChangeError;
pub use client::{
    canonical_client_id, ClientId, ClientIds, ClientIndex, ClientInfo, ClientSource, Transport,
};
pub use counter::Counter;
pub use hex::{from_hex, from_hex_array, from_lower_hex_array, push_hex, read_hex, to_hex};
pub use ipnet::{is_globally_routable, IpNet, NetIndex};
pub use key_counts::KeyCounts;
pub use origin::{dashboard_path_overlap, HttpsOrigin, DASHBOARD_PATHS};
pub use policy::{
    AclDecision, BlockResponse, CnameTarget, DropReason, FilterExplanation, FilterVerdict,
    MatchStage, RateDecision, RateLimiter, RewriteTarget,
};
pub use readers::{Readers, Reading};
pub use rng::{
    ephemeral_random_array, fill_ephemeral_random, fill_random, random_array, try_fill_random,
    try_random_array,
};
pub use secret::{ct_eq, split_url_credentials, SecretBytes, SecretString};
pub use sharded::{Hashed, HashedMap, Sharded};
pub use snapshot::{slot_count, thread_slot, Snapshot, SnapshotCell};

use std::collections::HashMap;
use std::hash::Hash;

/// Crate names cannot use it: mixed case trips `non_snake_case`.
pub const PRODUCT_NAME: &str = "OnetDNS";

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub const ALLOC_SIZE_CLASSES: [usize; 12] =
    [16, 32, 48, 64, 96, 128, 192, 256, 384, 512, 1024, 2048];

pub const ALLOC_MAX_ALIGN: usize = 16;

pub fn alloc_class_size(size: usize, align: usize) -> usize {
    if size == 0 || align > ALLOC_MAX_ALIGN {
        return size;
    }
    match ALLOC_SIZE_CLASSES.iter().find(|&&class| size <= class) {
        Some(&class) => class,
        None => size,
    }
}

/// Unwrapping would spread one request's panic to all; the state may be half updated.
pub trait MutexExt<T: ?Sized> {
    fn lock_recover(&self) -> std::sync::MutexGuard<'_, T>;
}

impl<T: ?Sized> MutexExt<T> for std::sync::Mutex<T> {
    fn lock_recover(&self) -> std::sync::MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Removed entries keep slots that `HashMap::capacity` leaves out.
pub fn shrink_if_sparse<K: Eq + Hash, V>(map: &mut HashMap<K, V>) {
    if map.is_empty() {
        map.shrink_to_fit();
        return;
    }
    map.shrink_to(map.len().saturating_mul(2));
}

/// 0 when the clock reads before 1970.
pub fn unix_now() -> u64 {
    since_epoch().as_secs()
}

pub fn unix_now_ms() -> u64 {
    since_epoch().as_millis() as u64
}

pub fn unix_now_us() -> u64 {
    since_epoch().as_micros() as u64
}

pub fn unix_now_ns() -> u64 {
    since_epoch().as_nanos() as u64
}

fn since_epoch() -> std::time::Duration {
    std::time::UNIX_EPOCH.elapsed().unwrap_or_default()
}

/// Never steps, and counts the time the system sleeps, as `Instant` may not.
pub fn uptime() -> std::time::Duration {
    Uptime::now().since_boot()
}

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

    fn nanos(duration: std::time::Duration) -> Option<u64> {
        u64::try_from(duration.as_nanos()).ok()
    }

    pub fn since_boot(self) -> std::time::Duration {
        std::time::Duration::from_nanos(self.0)
    }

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

impl std::ops::Add<std::time::Duration> for Uptime {
    type Output = Uptime;

    fn add(self, duration: std::time::Duration) -> Uptime {
        self.checked_add(duration).unwrap_or(Uptime(u64::MAX))
    }
}

/// `Instant` overflows on a wait too long, so that one is cut.
pub fn instant_after(now: std::time::Instant, mut wait: std::time::Duration) -> std::time::Instant {
    loop {
        match now.checked_add(wait) {
            Some(at) => return at,
            None => wait /= 2,
        }
    }
}

/// `u64::MAX` means never on both.
#[derive(Clone, Copy, Debug)]
pub struct Clocks {
    pub wall: u64,
    pub uptime: u64,
}

/// In whole seconds; `i64::MIN` until `Clocks::now` runs.
static WALL_LESS_UPTIME: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(i64::MIN);

impl Clocks {
    /// The difference is kept until the clock moves, so a time converted both ways is itself.
    pub fn now() -> Self {
        Self::read(since_epoch(), uptime(), &WALL_LESS_UPTIME)
    }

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

    pub fn uptime_of(self, wall: u64) -> u64 {
        if wall == u64::MAX {
            return u64::MAX;
        }
        self.uptime.saturating_add(wall.saturating_sub(self.wall))
    }

    pub fn wall_of(self, uptime: u64) -> u64 {
        if uptime == u64::MAX {
            return u64::MAX;
        }
        self.wall.saturating_add(uptime.saturating_sub(self.uptime))
    }

    pub fn wall_moved_since(self, earlier: Clocks) -> bool {
        let apart = |clocks: Clocks| clocks.wall.wrapping_sub(clocks.uptime);
        apart(self) != apart(earlier)
    }
}

#[cfg(test)]
#[path = "../tests/unit/root.rs"]
mod tests;
