//! The key must hold everything that changes the response, and nothing else.

mod answer;
mod entry;
mod handle;
mod key;
mod layer;
mod marks;
pub(crate) mod redis;
mod sharded;
mod stale;
mod store;
mod table;
#[cfg(test)]
#[path = "../tests/unit/cache/testing.rs"]
pub(crate) mod testing;
mod ttl;
pub(crate) mod wire;

pub(crate) use answer::retarget;
pub use handle::CacheHandle;
pub(crate) use handle::CacheSlot;
pub(crate) use handle::{WireHit, WireStamp};
pub(crate) use key::NormalizedRequestKey;
pub use layer::CacheLayer;
pub(crate) use layer::{Lead, Turn};
pub(crate) use sharded::{BoundedReadMostly, ReadMostly};
pub(crate) use stale::StaleRules;
pub(crate) use store::{failure_ttl, ENTRY_ALLOWANCE};
pub(crate) use ttl::{cache_dnssec_ttl_cap, dnssec_ttl_cap};
