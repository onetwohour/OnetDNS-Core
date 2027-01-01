//! Blocking happens above the caches, so none can skip a per-client policy.

mod admission;
mod authority;
pub mod config;
mod edns;
mod handler;
mod lane;
mod observe;
mod query;
mod relay;
mod response;
mod rewrite;
mod scope;
mod views;
mod wire;

pub use admission::Admission;
pub use observe::QueryLog;
pub use relay::Relays;
pub use response::{block_rcode, rcode_str};
pub use views::{NativeView, Views};

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;

use onetdns_control::Recorder;
use onetdns_core::workers::{Closures, Pool};
use onetdns_core::{NetIndex, SnapshotCell};
use onetdns_filter::BlockEngine;
use onetdns_proto::suffix_map::SuffixSet;
use onetdns_proto::{Message, RecordType};
use onetdns_resolver::chain::Chains;
use onetdns_resolver::net::{self, LaneNet};
use onetdns_security::CookieKeeper;
use onetdns_zones::ZoneState;

pub(crate) use wire::LaneGates;

#[derive(Clone, Copy)]
pub(crate) struct Cx<'a, 'p> {
    pub(crate) net: &'a LaneNet<'p>,
    pub(crate) log: &'a QueryLog<'a>,
}

impl<'a, 'p> Cx<'a, 'p> {
    fn resolving(&self) -> net::Cx<'a, 'p> {
        net::Cx {
            net: self.net,
            trace: &self.log.trace,
        }
    }
}

/// Until the config arrives, the size a response fits in without fragmenting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdnsBuffer(pub u16);

impl Default for EdnsBuffer {
    fn default() -> Self {
        EdnsBuffer(onetdns_proto::UNFRAGMENTED_UDP_PAYLOAD)
    }
}

#[derive(Clone, Default)]
pub struct CookiePolicy {
    pub keeper: Option<Arc<CookieKeeper>>,
    pub strict: bool,
}

#[derive(Clone, Default)]
/// One value: a new cache seen with old gates would keep answers of old conditions.
pub struct NativeFeatures {
    pub block_aaaa: bool,
    pub dns64_prefix: Option<[u8; 16]>,
    pub dns64_synthall: bool,
    pub rebind_protection: bool,
    pub rebind_allow: SuffixSet,
    pub bogus_nxdomain: NetIndex,
    pub recurse_deny_answers: NetIndex,
    pub recurse_allow_answers: NetIndex,
    pub rrset_roundrobin: bool,
    pub nsid: Option<Vec<u8>>,
    pub cookies: CookiePolicy,

    pub inflight_max: usize,

    pub dnstap: Option<Arc<onetdns_control::DnstapWriter>>,

    pub edns_buffer: EdnsBuffer,

    pub hide_identity: bool,
    pub hide_version: bool,

    pub server_identity: Vec<u8>,
    pub server_version: Vec<u8>,

    /// Accepting ANY invites amplification through large answers.
    pub allow_any: bool,
    /// So the size does not reveal the content.
    pub padding_block: usize,
    pub tcp_keepalive_100ms: Option<u16>,
    pub ecs_in_use: bool,
    pub harden_large_queries: bool,
    pub(crate) recursion_offered: bool,

    pub admission: Admission,
    pub relays: Arc<Relays>,
    pub chains: Arc<Chains>,
    pub wire: wire::Gates,
}

impl NativeFeatures {
    /// UPDATE reserves the bit (RFC 2136), and NOTIFY has nothing to recurse.
    pub(crate) fn recursion_available(&self, opcode: u8) -> bool {
        self.recursion_offered && opcode == 0
    }

    /// Refusal is not among the ways of RFC 8482. DO needs signatures, which HINFO lacks.
    pub(crate) fn minimal_any(&self, request: &Message) -> bool {
        !self.allow_any && request.questions[0].qtype == RecordType::ANY && !request.dnssec_ok()
    }
}

struct InflightGuard<'a>(Option<&'a AtomicUsize>);

impl<'a> InflightGuard<'a> {
    fn take(count: &'a AtomicUsize, max: usize) -> Option<Self> {
        if max == 0 {
            return Some(Self(None));
        }
        let guard = Self(Some(count));
        (count.fetch_add(1, Ordering::Relaxed) < max).then_some(guard)
    }
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        if let Some(count) = self.0 {
            count.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

pub(crate) fn policy_transport(t: onetdns_core::Transport) -> onetdns_policy::QueryTransport {
    use onetdns_core::Transport as T;
    use onetdns_policy::QueryTransport as Q;
    match t {
        T::Do53Udp => Q::Do53Udp,
        T::Do53Tcp => Q::Do53Tcp,
        T::DoT => Q::Dot,
        T::DoH => Q::Doh,
        T::DoH3 => Q::Doh3,
        T::DoQ => Q::Doq,
        T::DnsCrypt => Q::DnsCrypt,
    }
}

pub trait GatePresence {
    fn gate_present(&self) -> bool;
}

impl GatePresence for onetdns_policy::PolicyEngine {
    fn gate_present(&self) -> bool {
        !self.is_empty()
    }
}

/// Loading to check for emptiness would cost a clone per query.
pub struct GatedSwap<T> {
    swap: SnapshotCell<T>,
    present: AtomicBool,
}

impl<T: GatePresence> GatedSwap<T> {
    pub fn from_pointee(value: T) -> Self {
        let present = value.gate_present();
        GatedSwap {
            swap: SnapshotCell::from_pointee(value),
            present: AtomicBool::new(present),
        }
    }

    pub fn new(value: Arc<T>) -> Self {
        let present = value.gate_present();
        GatedSwap {
            swap: SnapshotCell::new(value),
            present: AtomicBool::new(present),
        }
    }

    pub fn load(&self) -> onetdns_core::Snapshot<T> {
        self.swap.load()
    }

    pub fn load_present(&self) -> Option<onetdns_core::Snapshot<T>> {
        self.present().then(|| self.swap.load())
    }

    pub fn present(&self) -> bool {
        self.present.load(Ordering::Acquire)
    }

    pub fn store(&self, value: Arc<T>) {
        let present = value.gate_present();
        if present {
            self.present.store(true, Ordering::Release);
            self.swap.store(value);
        } else {
            self.swap.store(value);
            self.present.store(false, Ordering::Release);
        }
    }
}

pub struct NativeServer {
    pub filter: Arc<SnapshotCell<BlockEngine>>,

    pub block_ttl: Arc<AtomicU32>,
    pub local_ttl: Arc<AtomicU32>,
    pub features: Arc<SnapshotCell<NativeFeatures>>,
    recorder: Option<Recorder>,
    mac_cache: Arc<onetdns_edge::mac::MacCache>,
    safe_search: Arc<AtomicBool>,
    inflight: AtomicUsize,
    rotor: AtomicUsize,

    pub policy: Arc<GatedSwap<onetdns_policy::PolicyEngine>>,

    pub zones: ZoneState,

    seen_signatures: Arc<std::sync::Mutex<authority::SeenSignatures>>,

    updates: Arc<authority::WaitingUpdates>,

    pub views: Arc<GatedSwap<Views>>,

    blocking: Arc<Pool<Closures>>,
}

impl NativeServer {
    pub fn new(
        filter: Arc<SnapshotCell<BlockEngine>>,
        features: NativeFeatures,
        block_ttl: u32,
    ) -> Self {
        NativeServer {
            filter,
            block_ttl: Arc::new(AtomicU32::new(block_ttl)),
            local_ttl: Arc::new(AtomicU32::new(300)),
            features: Arc::new(SnapshotCell::from_pointee(features)),
            recorder: None,
            mac_cache: Arc::default(),
            safe_search: Arc::new(AtomicBool::new(false)),
            inflight: AtomicUsize::new(0),
            rotor: AtomicUsize::new(0),
            policy: Arc::new(GatedSwap::from_pointee(
                onetdns_policy::PolicyEngine::default(),
            )),
            zones: ZoneState::default(),
            seen_signatures: Arc::new(std::sync::Mutex::new(authority::SeenSignatures::new())),
            updates: Arc::default(),
            views: Arc::new(GatedSwap::from_pointee(Views::default())),
            blocking: Pool::new("dns-blocking", Closures, usize::MAX),
        }
    }

    pub fn with_ttl_sources(
        mut self,
        block_ttl: Arc<AtomicU32>,
        local_ttl: Arc<AtomicU32>,
    ) -> Self {
        self.block_ttl = block_ttl;
        self.local_ttl = local_ttl;
        self
    }

    pub fn with_views(mut self, views: Views) -> Self {
        self.views = Arc::new(GatedSwap::from_pointee(views));
        self
    }

    pub fn with_zones(mut self, zones: ZoneState) -> Self {
        self.zones = zones;
        self
    }

    pub fn with_recorder(mut self, recorder: Option<Recorder>) -> Self {
        self.recorder = recorder;
        self
    }

    pub fn with_mac_cache(mut self, mac_cache: Arc<onetdns_edge::mac::MacCache>) -> Self {
        self.mac_cache = mac_cache;
        self
    }

    pub fn with_safe_search(mut self, safe_search: Arc<AtomicBool>) -> Self {
        self.safe_search = safe_search;
        self
    }

    /// None when nobody watches, as building a record costs every query.
    pub fn events(&self) -> Option<&Recorder> {
        self.recorder.as_ref().filter(|r| r.collecting())
    }

    /// The simulation must read this slot, not a copy.
    pub fn with_policy(mut self, policy: Arc<GatedSwap<onetdns_policy::PolicyEngine>>) -> Self {
        self.policy = policy;
        self
    }
}

#[cfg(any(test, feature = "testing"))]
#[path = "../tests/unit/testing/mod.rs"]
pub mod testing;

#[cfg(test)]
#[path = "../tests/unit/root/mod.rs"]
mod tests;
