//! Response cache, plus coalescing of identical queries in flight: when the same query arrives
//! several times at once, one goes upstream and the rest share its result. A hit takes no lock other
//! threads share; a store locks one shard.
//!
//! The key must hold everything that changes the response: holding less gives one query another's
//! answer, and holding more makes the cache miss. A response is stored only when what was asked is
//! actually in it, and a negative one only with the authority record that proves it.

mod answer;
mod entry;
mod handle;
mod key;
mod layer;
pub(crate) mod redis;
mod sharded;
mod store;
mod table;
#[cfg(test)]
#[path = "../tests/unit/cache/testing.rs"]
pub(crate) mod testing;
mod ttl;
/// Wire-form storage for the UDP fast path.
pub(crate) mod wire;

pub(crate) use answer::retarget;
pub use handle::CacheHandle;
pub(crate) use handle::CacheSlot;
pub(crate) use handle::WireHit;
pub(crate) use key::{FlightKey, NormalizedRequestKey};
pub(crate) use layer::note_shared_hit;
pub use layer::CacheLayer;
pub(crate) use sharded::{BoundedReadMostly, ReadMostly};
pub(crate) use store::{failure_ttl, CacheEpoch, ENTRY_ALLOWANCE};
pub(crate) use ttl::{cache_dnssec_ttl_cap, dnssec_ttl_cap};
