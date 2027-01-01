//! The key must hold everything that changes the response, and nothing else.

mod capacity;
mod entry;
mod handle;
mod key;
mod layer;
mod marks;
pub mod redis;
mod sharded;
mod stale;
mod store;
mod table;
#[cfg(any(test, feature = "testing"))]
#[path = "../tests/unit/cache/testing.rs"]
pub mod testing;
mod ttl;
pub mod wire;

pub use capacity::Capacity;
pub(crate) use capacity::ENTRY_ALLOWANCE;
pub use handle::{CacheHandle, CacheSlot};
pub(crate) use key::NormalizedRequestKey;
pub use key::MAX_LARGE_QUERY_BYTES;
pub(crate) use layer::Found;
pub(crate) use layer::Lead;
pub use layer::{CacheLayer, Turn};
pub(crate) use sharded::{BoundedReadMostly, ReadMostly};
pub use stale::StaleRules;
pub(crate) use ttl::{cache_dnssec_ttl_cap, dnssec_ttl_cap, failure_ttl};
