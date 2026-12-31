//! Blocking happens above the caches, so none can skip a per-client policy.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::SystemTime;

use onetdns_control::Recorder;
use onetdns_core::workers::{Closures, Pool};
use onetdns_core::{AccessControl, ClientIndex, ClientInfo, IpNet, RateLimiter, SnapshotCell};
use onetdns_filter::SharedFilter;
use onetdns_proto::{Message, Name as ApName, RecordType as ApRt};
use onetdns_security::CookieKeeper;

use crate::cache::wire::WireEntryFactory;
use crate::cache::CacheHandle;
use crate::resolver::chain::Chain;

mod alone;
mod authority;
pub(crate) mod backend;
pub(crate) mod config;
mod handler;
mod lane;
mod net;
mod observe;
mod query;
mod response;
mod views;

pub(crate) use alone::{alone, Alone};
pub(crate) use authority::{NotifyKick, NotifySources, UpdateRule, ZoneJournal};
pub(crate) use backend::{
    failure_diagnosis, note_dnssec_bogus, strip_dnssec_unless_requested, DNSSEC_BOGUS_TOTAL,
};
pub use backend::{Base, ForwardSlot, Recursion, ResolveFailure, ResolveOutcome};
pub(crate) use net::{aside, Cx, LaneNet};
pub(crate) use observe::{AnsweredBy, QueryLog};
pub(crate) use query::RelayAdmission;
use response::records_resp;
pub(crate) use response::{
    block_rcode, error_resp, local_only_negative_response, negative_soa, rcode_str,
};
pub use views::{NativeView, Views};

const OPT_COOKIE: u16 = 10;

/// Until the config arrives, the size a response fits in without fragmenting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdnsBuffer(pub u16);

impl Default for EdnsBuffer {
    fn default() -> Self {
        EdnsBuffer(onetdns_proto::UNFRAGMENTED_UDP_PAYLOAD)
    }
}

/// Root name 1 + type 2 + class 2 + TTL 4 + length 2.
const EMPTY_OPT_WIRE_LEN: usize = 11;
const OPT_NSID: u16 = 3;

/// Lowercase.
const DDR_OWNER_WIRE: &[u8] = b"\x04_dns\x08resolver\x04arpa\x00";

/// Anything longer carries bytes no answer depends on.
pub(crate) const MAX_LARGE_QUERY_BYTES: usize = {
    use onetdns_proto::name::MAX_NAME_LEN as NAME;
    // Type, class, TTL and RDATA length of a record; code and length of an EDNS option.
    const RR: usize = 10;
    const OPTION: usize = 4;
    let header = 12;
    let question = NAME + 4;
    // An IXFR request carries the client's SOA: two names and five 32-bit fields.
    let ixfr_soa = NAME + RR + 2 * NAME + 5 * 4;
    // RFC 8467 has clients pad to the next 128 octets.
    let options = OPTION
        + (OPTION + onetdns_security::cookie::MAX_COOKIE_LEN)
        + OPTION
        + (OPTION + 4 + 16)
        + (OPTION + 127);
    header
        + question
        + ixfr_soa
        + EMPTY_OPT_WIRE_LEN
        + options
        + onetdns_dnssec::tsig::MAX_REQUEST_TSIG_LEN
};

#[derive(Clone, Default)]
pub struct CookiePolicy {
    pub keeper: Option<Arc<CookieKeeper>>,
    pub strict: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct SchedWindow {
    pub days: u8,
    pub start_min: u32,
    pub end_min: u32,
}

#[derive(Debug, Default)]
pub struct Schedule {
    pub windows: Vec<SchedWindow>,
}

impl Schedule {
    /// A window past midnight also counts under the previous day.
    pub fn is_active(&self, now: SystemTime) -> bool {
        if self.windows.is_empty() {
            return false;
        }
        let (dow, tod_min) = crate::os::localtime::local_weekday_minute(now);
        let tod_min = u32::from(tod_min);
        self.windows.iter().any(|w| {
            if w.start_min < w.end_min {
                (w.days & (1 << dow)) != 0 && tod_min >= w.start_min && tod_min < w.end_min
            } else {
                let previous_dow = (dow + 6) % 7;
                ((w.days & (1 << dow)) != 0 && tod_min >= w.start_min)
                    || ((w.days & (1 << previous_dow)) != 0 && tod_min < w.end_min)
            }
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LaneGates {
    pub(crate) wire: bool,
    pub(crate) authority: bool,
}

impl LaneGates {
    fn bits(self) -> u8 {
        u8::from(self.wire) | u8::from(self.authority) << 1
    }

    fn from_bits(bits: u8) -> Self {
        LaneGates {
            wire: bits & 1 != 0,
            authority: bits & 2 != 0,
        }
    }
}

impl Default for LaneGates {
    fn default() -> Self {
        LaneGates {
            wire: true,
            authority: true,
        }
    }
}

#[derive(Clone, Default)]
/// One value: a new cache seen with old gates would keep answers of old conditions.
pub struct NativeFeatures {
    pub block_aaaa: bool,
    pub dns64_prefix: Option<[u8; 16]>,
    pub dns64_synthall: bool,
    pub rebind_protection: bool,
    pub rebind_allow: Vec<ApName>,
    pub bogus_nxdomain: Vec<IpNet>,
    pub recurse_deny_answers: Vec<IpNet>,
    pub recurse_allow_answers: Vec<IpNet>,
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
    pub minimal_responses: bool,
    /// So the size does not reveal the content.
    pub padding_block: usize,
    pub tcp_keepalive_100ms: Option<u16>,
    pub ecs_in_use: bool,
    pub harden_large_queries: bool,
    pub(crate) recursion_offered: bool,

    pub ddr_enabled: bool,
    pub(crate) lease_names: Option<crate::resolver::layers::LeaseNameScope>,
    pub(crate) ipset_names: Option<Arc<crate::resolver::layers::TrackedDomains>>,

    pub(crate) chain: Arc<Chain>,
    pub(crate) wire: Option<(WireEntryFactory, CacheHandle)>,
    pub(crate) lanes: LaneGates,
    /// Bumped by every setting that changes responses, so older entries do not go out.
    pub(crate) wire_epoch: u32,
}

impl NativeFeatures {
    /// UPDATE reserves the bit (RFC 2136), and NOTIFY has nothing to recurse.
    pub(crate) fn recursion_available(&self, opcode: u8) -> bool {
        self.recursion_offered && opcode == 0
    }

    /// A stored answer would hide a later lease, or skip filling an ipset.
    pub(crate) fn chain_only(&self, qname: &[u8], qtype: u16) -> bool {
        self.lease_names
            .as_ref()
            .is_some_and(|scope| scope.takes(qname, qtype))
            || self
                .ipset_names
                .as_ref()
                .is_some_and(|names| names.covers(qname))
    }

    /// Refusal is not among the ways of RFC 8482. DO needs signatures, which HINFO lacks.
    pub(crate) fn minimal_any(&self, request: &Message) -> bool {
        !self.allow_any && request.questions[0].qtype == ApRt::ANY && !request.dnssec_ok()
    }

    pub(crate) fn wire_tag(&self, filter: &onetdns_filter::BlockEngine) -> u64 {
        (filter.id() << 32) | u64::from(self.wire_epoch)
    }

    pub(crate) fn adopt_chain(&mut self, chain: Chain, factory: WireEntryFactory) {
        self.wire = chain.cache().map(|cache| (factory, cache.clone()));
        self.chain = Arc::new(chain);
    }
}

pub struct NativeFeatureSwap {
    swap: SnapshotCell<NativeFeatures>,
    /// `lanes` of the stored set, so a closed fast path costs no load.
    lanes: AtomicU8,
    #[cfg(test)]
    test_loads: AtomicUsize,
}

impl NativeFeatureSwap {
    fn from_pointee(value: NativeFeatures) -> Self {
        Self {
            lanes: AtomicU8::new(value.lanes.bits()),
            swap: SnapshotCell::from_pointee(value),
            #[cfg(test)]
            test_loads: AtomicUsize::new(0),
        }
    }

    pub fn load(&self) -> onetdns_core::Snapshot<NativeFeatures> {
        #[cfg(test)]
        self.test_loads.fetch_add(1, Ordering::Relaxed);
        self.swap.load()
    }

    pub fn store(&self, value: Arc<NativeFeatures>) {
        let lanes = value.lanes.bits();
        self.swap.store(value);
        self.lanes.store(lanes, Ordering::Relaxed);
    }

    /// A hint: it may disagree with the set while a store is in flight.
    pub(crate) fn lanes_hint(&self) -> LaneGates {
        LaneGates::from_bits(self.lanes.load(Ordering::Relaxed))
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

pub(crate) fn is_single_label(name: &ApName) -> bool {
    name.num_labels() == 1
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

/// None for invalid characters, which are not repaired.
pub(crate) fn normalized_text_name(name: &ApName) -> Option<String> {
    let mut out = String::new();
    for (index, label) in name.labels().iter().enumerate() {
        let label = std::str::from_utf8(label).ok()?;
        if index > 0 {
            out.push('.');
        }
        out.extend(label.chars().map(|c| c.to_ascii_lowercase()));
    }
    Some(out)
}

fn reverse_v4_octets(name: &ApName) -> Option<(Vec<u8>, bool)> {
    let mut labels = name.labels().rev();
    if !labels.next()?.eq_ignore_ascii_case(b"arpa")
        || !labels.next()?.eq_ignore_ascii_case(b"in-addr")
    {
        return None;
    }
    let mut octets = Vec::new();
    for label in labels {
        match std::str::from_utf8(label)
            .ok()
            .and_then(|text| text.parse::<u8>().ok())
        {
            Some(octet) => octets.push(octet),
            None => return Some((octets, false)),
        }
    }
    Some((octets, true))
}

fn is_private_v4(octets: &[u8]) -> bool {
    matches!(
        octets,
        [10, ..] | [127, ..] | [192, 168, ..] | [169, 254, ..]
    ) || matches!(octets, [172, b, ..] if (16u8..=31).contains(b))
}

pub(crate) fn is_private_reverse(name: &ApName) -> bool {
    if let Some((octets, whole)) = reverse_v4_octets(name) {
        return whole && is_private_v4(&octets);
    }
    let labels: Vec<String> = name
        .labels()
        .iter()
        .map(|l| String::from_utf8_lossy(l).to_ascii_lowercase())
        .collect();
    let n = labels.len();
    if n < 3 {
        return false;
    }
    if labels[n - 2] == "ip6" && labels[n - 1] == "arpa" {
        let nibs = &labels[..n - 2];
        let hi = nibs.last().map(String::as_str);
        let hi2 = (nibs.len() >= 2).then(|| nibs[nibs.len() - 2].as_str());
        if hi == Some("f") {
            if matches!(hi2, Some("c") | Some("d")) {
                return true;
            }
            if hi2 == Some("e") && nibs.len() >= 3 {
                return matches!(nibs[nibs.len() - 3].as_str(), "8" | "9" | "a" | "b");
            }
        }
        return false;
    }
    false
}

pub(crate) fn is_empty_zone(name: &ApName) -> bool {
    if let Some((octets, _)) = reverse_v4_octets(name) {
        // RFC 7793 splits 100.64.0.0/10 into 64 zones. DNS-SD asks names below these octets.
        if is_private_v4(&octets)
            || matches!(octets.as_slice(), [100, b, ..] if (64u8..=127).contains(b))
        {
            return true;
        }
    } else if is_private_reverse(name) {
        return true;
    }
    let s = name.to_ascii_lower();
    let s = s.trim_end_matches('.');
    const ZONES: &[&str] = &[
        "home.arpa",
        "empty.as112.arpa",
        "0.in-addr.arpa",
        "255.in-addr.arpa",
        "2.0.192.in-addr.arpa",
        "100.51.198.in-addr.arpa",
        "113.0.203.in-addr.arpa",
        "8.e.f.ip6.arpa",
        "9.e.f.ip6.arpa",
        "a.e.f.ip6.arpa",
        "b.e.f.ip6.arpa",
        "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
        "8.b.d.0.1.0.0.2.ip6.arpa",
    ];
    ZONES
        .iter()
        .any(|z| s == *z || s.ends_with(&format!(".{z}")))
}

pub struct ClientUpstream {
    pub nets: Vec<IpNet>,
    pub ids: Vec<String>,
    /// Without one the default chain answers, but no later profile takes the client.
    pub chain: Option<Chain>,
}

#[derive(Default)]
pub struct ClientRoutes {
    list: Vec<ClientUpstream>,
    index: ClientIndex,
}

impl ClientRoutes {
    pub fn new(list: Vec<ClientUpstream>) -> Self {
        let index = ClientIndex::new(list.iter().map(|route| (route.nets.as_slice(), &route.ids)));
        Self { list, index }
    }

    pub(crate) fn find(&self, client: &ClientInfo) -> Option<&Chain> {
        self.list.get(self.index.first(client)?)?.chain.as_ref()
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
    pub filter: Arc<SharedFilter>,
    pub acl: Arc<dyn AccessControl>,
    pub rate_limiters: Vec<Arc<dyn RateLimiter>>,

    pub client_upstreams: ClientRoutes,

    pub block_ttl: Arc<AtomicU32>,
    pub local_ttl: Arc<AtomicU32>,
    pub features: Arc<NativeFeatureSwap>,
    recorder: Option<Recorder>,
    mac_cache: Arc<crate::os::mac::MacCache>,
    safe_search: Arc<AtomicBool>,
    inflight: AtomicUsize,
    rotor: AtomicUsize,

    pub policy: Arc<GatedSwap<onetdns_policy::PolicyEngine>>,

    pub xfr_store: Option<Arc<SnapshotCell<onetdns_authority::ZoneStore>>>,

    pub authority: Arc<SnapshotCell<AuthoritySettings>>,

    seen_signatures: Arc<std::sync::Mutex<authority::SeenSignatures>>,

    pub update_notify: Option<Arc<dyn Fn(&ApName, u32) + Send + Sync>>,

    pub notify_kick: Arc<NotifyKick>,

    pub ledger: crate::zones::SharedLedger,

    pub views: Arc<GatedSwap<Views>>,

    authority_wire_path: Option<Arc<SnapshotCell<onetdns_authority::ZoneStore>>>,

    blocking: Arc<Pool<Closures>>,
}

#[derive(Clone, Default)]
/// One by one, a request could meet the ranges of one config and the keys of another.
pub struct AuthoritySettings {
    pub xfr_allow: onetdns_core::NetIndex,
    pub tsig_keys: crate::zones::tsig::TsigKeys,
    pub xfr_tsig_required: bool,
    pub update_allow: onetdns_core::NetIndex,
    pub update_policy: Vec<UpdateRule>,
    pub update_tsig_required: bool,
    pub zonemd: crate::zones::ZonemdPolicy,
    pub notify: NotifySources,
    pub zone_signers: Vec<(ApName, crate::zones::signing::ZoneSigningCtx)>,
}

impl NativeServer {
    pub fn new(
        filter: Arc<SharedFilter>,
        acl: Arc<dyn AccessControl>,
        rate_limiters: Vec<Arc<dyn RateLimiter>>,
        features: NativeFeatures,
        block_ttl: u32,
    ) -> Self {
        NativeServer {
            filter,
            acl,
            rate_limiters,
            client_upstreams: ClientRoutes::default(),
            block_ttl: Arc::new(AtomicU32::new(block_ttl)),
            local_ttl: Arc::new(AtomicU32::new(300)),
            features: Arc::new(NativeFeatureSwap::from_pointee(features)),
            recorder: None,
            mac_cache: Arc::default(),
            safe_search: Arc::new(AtomicBool::new(false)),
            inflight: AtomicUsize::new(0),
            rotor: AtomicUsize::new(0),
            policy: Arc::new(GatedSwap::from_pointee(
                onetdns_policy::PolicyEngine::default(),
            )),
            xfr_store: None,
            authority: Arc::new(SnapshotCell::from_pointee(AuthoritySettings::default())),
            seen_signatures: Arc::new(std::sync::Mutex::new(authority::SeenSignatures::new())),
            update_notify: None,
            notify_kick: Arc::new(NotifyKick::default()),
            ledger: Arc::default(),
            views: Arc::new(GatedSwap::from_pointee(Views::default())),
            authority_wire_path: None,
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

    pub fn with_authority_wire_path(
        mut self,
        store: Option<Arc<SnapshotCell<onetdns_authority::ZoneStore>>>,
    ) -> Self {
        self.authority_wire_path = store;
        self
    }

    pub fn with_views(mut self, views: Views) -> Self {
        self.views = Arc::new(GatedSwap::from_pointee(views));
        self
    }

    pub fn with_ledger(mut self, ledger: crate::zones::SharedLedger) -> Self {
        self.ledger = ledger;
        self
    }

    pub fn with_notify_kick(mut self, kick: Arc<NotifyKick>) -> Self {
        self.notify_kick = kick;
        self
    }

    pub fn with_recorder(mut self, recorder: Option<Recorder>) -> Self {
        self.recorder = recorder;
        self
    }

    pub fn with_mac_cache(mut self, mac_cache: Arc<crate::os::mac::MacCache>) -> Self {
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

    pub fn with_client_upstreams(mut self, client_upstreams: Vec<ClientUpstream>) -> Self {
        self.client_upstreams = ClientRoutes::new(client_upstreams);
        self
    }

    /// The simulation must read this slot, not a copy.
    pub fn with_policy(mut self, policy: Arc<GatedSwap<onetdns_policy::PolicyEngine>>) -> Self {
        self.policy = policy;
        self
    }

    fn edit_authority(&self, edit: impl FnOnce(&mut AuthoritySettings)) {
        let mut next = (*self.authority.load()).clone();
        edit(&mut next);
        self.authority.store(Arc::new(next));
    }

    pub fn replace_authority(&self, settings: AuthoritySettings) {
        self.authority.store(Arc::new(settings));
    }

    pub fn with_xfr(
        mut self,
        store: Arc<SnapshotCell<onetdns_authority::ZoneStore>>,
        allow: Vec<IpNet>,
    ) -> Self {
        self.xfr_store = Some(store);
        self.edit_authority(|a| a.xfr_allow = onetdns_core::NetIndex::new(&allow));
        self
    }

    pub fn with_update_notify(mut self, notify: Arc<dyn Fn(&ApName, u32) + Send + Sync>) -> Self {
        self.update_notify = Some(notify);
        self
    }

    fn resolver_mode(&self, client: &ClientInfo) -> &'static str {
        if self.client_upstreams.find(client).is_some() {
            "client_route"
        } else {
            "backend"
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/native/testing.rs"]
pub(crate) mod testing;

#[cfg(test)]
#[path = "../../tests/unit/native/mod.rs"]
mod tests;
