//! State and resolution backends of the query handler every transport feeds into. `NativeServer`
//! holds the config, the feature swap, and the backend choice; the `query` module applies access
//! control, rate limits, cookies, policy, blocking, safe search, and client subnet before passing a
//! query down the chain.
//!
//! Blocking happens up here, so caches below cannot skip per-client policy. Fast paths send
//! cache-hit UDP queries without parsing and simple queries for this server's zones without
//! assembly; any feature that changes the response turns them off.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::SystemTime;

use onetdns_control::Recorder;
use onetdns_core::{
    AccessControl, ClientIndex, ClientInfo, FilterVerdict, IpNet, RateLimiter, SnapshotCell,
};
use onetdns_filter::{BlockEngine, SharedFilter};
use onetdns_forward::Forwarder;
use onetdns_proto::{Message, Name as ApName, Record as ApRecord, RecordType as ApRt};
use onetdns_recurse::{NsContext, Recursor};
use onetdns_security::CookieKeeper;

mod authority;
/// Builds query handler parts from config.
pub(crate) mod config;
mod handler;
#[cfg(unix)]
mod lane;
mod observe;
mod query;
mod response;
mod views;

pub(crate) use authority::{NotifyKick, NotifySources, UpdateRule, ZoneJournal};
pub(crate) use query::RelayAdmission;
use response::{answer_ips, records_resp};
pub(crate) use response::{
    block_rcode, error_resp, local_only_negative_response, rcode_str, rdata_brief,
};
pub use views::{NativeView, Views};

const OPT_COOKIE: u16 = 10;

/// The UDP receive size this server advertises, from `edns_buffer_size`. Until the config arrives,
/// the size a response fits in without fragmenting.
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

/// Compares case-insensitively, without allocating.
#[cfg_attr(not(unix), allow(dead_code))]
fn ddr_owner(name: &ApName) -> bool {
    name.as_uncompressed_wire()
        .eq_ignore_ascii_case(DDR_OWNER_WIRE)
}

/// The longest query this server makes use of; anything longer carries bytes no answer depends on.
const MAX_LARGE_QUERY_BYTES: usize = {
    use onetdns_proto::name::MAX_NAME_LEN as NAME;
    // Type, class, TTL and RDATA length of a record; code and length of an EDNS option.
    const RR: usize = 10;
    const OPTION: usize = 4;
    let header = 12;
    let question = NAME + 4;
    // An IXFR request carries the client's SOA record, whose data is two names and five 32-bit fields.
    let ixfr_soa = NAME + RR + 2 * NAME + 5 * 4;
    // NSID and TCP keepalive are empty in a query, client subnet holds at most an IPv6 address, and
    // padding fills to the next 128-octet block, as RFC 8467 asks of clients.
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
    /// Without a keeper, cookies are off.
    pub keeper: Option<Arc<CookieKeeper>>,
    /// Rejects queries with a missing or wrong cookie.
    pub strict: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct SchedWindow {
    /// Bitmask.
    pub days: u8,
    /// Minutes since midnight.
    pub start_min: u32,
    /// Minutes since midnight.
    pub end_min: u32,
}

#[derive(Debug, Default)]
/// Windows when service blocking pauses.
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
/// Set by `evaluate_lane_gates` from the config and facts outside it.
pub(crate) struct LaneGates {
    /// Cache-hit UDP queries.
    pub(crate) wire: bool,
    /// Simple queries for this server's zones.
    pub(crate) authority: bool,
    /// Recursive cold misses, without holding a thread while waiting.
    pub(crate) reactor: bool,
}

impl LaneGates {
    fn bits(self) -> u8 {
        u8::from(self.wire) | u8::from(self.authority) << 1 | u8::from(self.reactor) << 2
    }

    fn from_bits(bits: u8) -> Self {
        LaneGates {
            wire: bits & 1 != 0,
            authority: bits & 2 != 0,
            reactor: bits & 4 != 0,
        }
    }
}

impl Default for LaneGates {
    /// Opens all three; used by handlers not yet configured. A running server sets the result of
    /// `evaluate_lane_gates` at start and on every config swap.
    fn default() -> Self {
        LaneGates {
            wire: true,
            authority: true,
            reactor: true,
        }
    }
}

#[derive(Clone, Default)]
/// Response features decided by one config, swapped together on reload. State that carries over
/// between generations, such as the in-flight count, the recorder, and the safe search switch,
/// lives in `NativeServer` instead; kept here, it would have to be carried over on every config
/// change, and one missed would reset.
///
/// Fast paths read their gates, the chain generation, and the wire generation from this one value.
/// If a new chain generation were visible with the old gates, the new chain's cache would store
/// answers built under the old conditions and serve them for their whole TTL.
pub struct NativeFeatures {
    pub block_aaaa: bool,
    /// Synthesizes IPv6 answers from IPv4 ones.
    pub dns64_prefix: Option<[u8; 16]>,
    /// Synthesizes even when an IPv6 answer exists.
    pub dns64_synthall: bool,
    /// Blocks outside names that point to private addresses.
    pub rebind_protection: bool,
    pub rebind_allow: Vec<ApName>,
    /// Answers with these addresses become NXDOMAIN.
    pub bogus_nxdomain: Vec<IpNet>,
    pub recurse_deny_answers: Vec<IpNet>,
    pub recurse_allow_answers: Vec<IpNet>,
    pub rrset_roundrobin: bool,
    pub nsid: Option<Vec<u8>>,
    pub cookies: CookiePolicy,

    pub inflight_max: usize,

    /// dnstap output.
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
    /// How long DNS over TCP and DoT connections stay idle, advertised in EDNS TCP Keepalive. None
    /// advertises nothing and leaves each transport its own idle limit.
    pub tcp_keepalive_100ms: Option<u16>,
    /// ECS is in use, so responses echo the client's option.
    pub ecs_in_use: bool,
    pub harden_large_queries: bool,
    /// The server resolves names outside its zones; answers say so with RA.
    pub(crate) recursion_offered: bool,

    /// When on, `_dns.resolver.arpa` skips the fast paths so the DDR layer answers it.
    pub ddr_enabled: bool,
    /// Questions the DHCP lease layer answers skip the fast paths; None without that layer.
    pub(crate) lease_names: Option<crate::resolver::layers::LeaseNameScope>,
    /// Names whose answers fill ipsets skip the fast paths; None without that layer.
    pub(crate) ipset_names: Option<Arc<crate::resolver::layers::TrackedDomains>>,

    /// Cache and recursive resolver of the current chain generation.
    pub(crate) lane_runtime: Option<Arc<LaneRuntime>>,
    pub(crate) lanes: LaneGates,
    /// Bumped whenever a setting that changes responses changes, so entries from an earlier
    /// generation carry another tag and do not go out again.
    pub(crate) wire_epoch: u32,
}

impl NativeFeatures {
    /// RA for a response with this opcode. Only QUERY carries it: UPDATE reserves the bit (RFC
    /// 2136), and NOTIFY has nothing to recurse.
    pub(crate) fn recursion_available(&self, opcode: u8) -> bool {
        self.recursion_offered && opcode == 0
    }

    /// Questions a layer must see even when a fast path has an answer: a stored answer would hide a
    /// lease that came later, or skip filling an ipset. `qname` is uncompressed wire in any case.
    pub(crate) fn chain_only(&self, qname: &[u8], qtype: u16) -> bool {
        self.lease_names
            .as_ref()
            .is_some_and(|scope| scope.takes(qname, qtype))
            || self
                .ipset_names
                .as_ref()
                .is_some_and(|names| names.covers(qname))
    }

    /// The reactor lane is open and this generation has a resolver it can drive.
    #[cfg(unix)]
    pub(crate) fn reactor_resolves(&self) -> bool {
        self.lanes.reactor
            && self
                .lane_runtime
                .as_ref()
                .is_some_and(|runtime| runtime.resolver.is_some())
    }

    /// Equal only when both the block engine and the config generation match.
    pub(crate) fn wire_tag(&self, filter: &onetdns_filter::BlockEngine) -> u64 {
        (filter.id() << 32) | u64::from(self.wire_epoch)
    }

    /// Moves the fast paths to the new chain generation's cache and resolver.
    pub(crate) fn adopt_chain(
        &mut self,
        factory: crate::cache::wire::WireEntryFactory,
        cache: crate::cache::CacheHandle,
        resolver: Option<LaneResolver>,
    ) {
        self.lane_runtime = Some(Arc::new(LaneRuntime {
            factory: Some(factory),
            cache,
            resolver,
        }));
    }
}

pub struct NativeFeatureSwap {
    swap: SnapshotCell<NativeFeatures>,
    /// `lanes` of the stored set, so a closed fast path costs no load.
    lanes: AtomicU8,
    /// So tests can pin the number of snapshots per query.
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

    /// Returns the count since the last call and resets it.
    #[cfg(test)]
    fn take_test_loads(&self) -> usize {
        self.test_loads.swap(0, Ordering::Relaxed)
    }

    pub fn store(&self, value: Arc<NativeFeatures>) {
        let lanes = value.lanes.bits();
        self.swap.store(value);
        self.lanes.store(lanes, Ordering::Relaxed);
    }

    /// A hint: while a store is in flight it may disagree with the set. A stale open costs a load
    /// and the set's own gate; a stale closed sends the query to `handle()`, which serves anything.
    pub(crate) fn lanes_hint(&self) -> LaneGates {
        LaneGates::from_bits(self.lanes.load(Ordering::Relaxed))
    }
}

/// Counts a query in flight until dropped.
struct InflightGuard<'a>(&'a AtomicUsize);
impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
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

/// Reads a name under in-addr.arpa from the first octet, stopping at the first label that is not an
/// octet. None outside in-addr.arpa; otherwise the octets read and whether every label below was
/// one.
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

/// False when octets are missing.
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

/// Names that must not be asked upstream.
pub(crate) fn is_empty_zone(name: &ApName) -> bool {
    if let Some((octets, _)) = reverse_v4_octets(name) {
        // The zone is set by its top octets, and labels below them are inside it even when they are
        // not octets: DNS-SD asks names like lb._dns-sd._udp.0.1.168.192.in-addr.arpa per subnet.
        // 100.64.0.0/10 is the carrier-grade NAT shared space, which RFC 7793 splits into 64 zones.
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Decides whether a fallback path is tried: only a transport failure is worth asking again, and
/// anything else would get the same result.
pub enum ResolveFailure {
    /// Worth asking another way.
    TransportExhausted,

    /// Asking again gives the same; carries the reason code for the client.
    Permanent(Option<u16>),

    /// No socket was free to ask upstream. Another way would need one too, and the name may
    /// resolve once one is free.
    Busy,
}

impl ResolveFailure {
    /// Whether the failure is about the question, so the same question may be failed again for a
    /// while without asking.
    pub(crate) fn is_remembered(self) -> bool {
        self != Self::Busy
    }
}

#[derive(Clone)]
pub enum ResolveOutcome {
    Response(Message),
    /// An answer whose resolution met a name server an RPZ rule names, with that rule. Only the
    /// response policy, which knows the client, may hand the answer out without applying the rule.
    NsRule(Message, FilterVerdict),
    Failure(ResolveFailure),
}

impl ResolveOutcome {
    /// Changes the answer, keeping the rule that came with it.
    pub fn map_answer(mut self, change: impl FnOnce(&mut Message)) -> Self {
        if let Self::Response(answer) | Self::NsRule(answer, _) = &mut self {
            change(answer);
        }
        self
    }
}

/// One slot in the resolution chain.
pub trait Resolver: Send + Sync {
    /// None when it cannot answer.
    fn resolve(&self, request: &Message) -> Option<Message>;

    /// By default, no answer counts as a permanent failure.
    fn resolve_outcome(&self, request: &Message) -> ResolveOutcome {
        match self.resolve(request) {
            Some(response) => ResolveOutcome::Response(response),
            None => ResolveOutcome::Failure(ResolveFailure::Permanent(None)),
        }
    }

    /// Resolves whatever is stored, to replace an answer before it expires. A layer that stores
    /// answers passes this on and keeps what comes back; the others resolve as usual.
    fn refresh(&self, request: &Message) -> ResolveOutcome {
        self.resolve_outcome(request)
    }
}

#[derive(Clone)]
/// The forward backend, swapped on reload without rebuilding the chain. The chain and the reactor
/// lane both take the forwarder from here. Empty while the backend does not forward, so switching
/// it to forward or split fills the slot without a restart. Queries already holding a forwarder
/// finish on it.
pub struct ForwardSlot {
    inner: Arc<SnapshotCell<Option<Arc<Forwarder>>>>,
}

impl Default for ForwardSlot {
    fn default() -> Self {
        Self::new(None)
    }
}

impl ForwardSlot {
    pub fn new(forwarder: Option<Arc<Forwarder>>) -> Self {
        Self {
            inner: Arc::new(SnapshotCell::from_pointee(forwarder)),
        }
    }

    pub fn forwarder(&self) -> Option<Arc<Forwarder>> {
        (*self.inner.load()).clone()
    }

    /// The next query uses the new one.
    pub fn replace(&self, forwarder: Arc<Forwarder>) {
        self.inner.store(Arc::new(Some(forwarder)));
    }
}

impl Resolver for ForwardSlot {
    fn resolve(&self, request: &Message) -> Option<Message> {
        crate::resolver::layers::outcome_to_option(self.resolve_outcome(request))
    }

    fn resolve_outcome(&self, request: &Message) -> ResolveOutcome {
        match &*self.inner.load() {
            Some(forwarder) => forward(forwarder, request),
            None => ResolveOutcome::Failure(ResolveFailure::Permanent(None)),
        }
    }
}

#[derive(Clone)]
/// Swaps one resolver on reload without rebuilding the chain. Queries already holding the slot
/// finish on the previous one.
pub struct ResolverSlot {
    inner: Arc<SnapshotCell<dyn Resolver>>,
}

impl ResolverSlot {
    pub fn new(resolver: Arc<dyn Resolver>) -> Self {
        Self {
            inner: Arc::new(SnapshotCell::new(resolver)),
        }
    }

    pub fn load(&self) -> onetdns_core::Snapshot<dyn Resolver> {
        self.inner.load()
    }

    /// The next query uses the new one.
    pub fn replace(&self, resolver: Arc<dyn Resolver>) {
        self.inner.store(resolver);
    }
}

impl Resolver for ResolverSlot {
    fn resolve(&self, request: &Message) -> Option<Message> {
        self.load().resolve(request)
    }

    fn resolve_outcome(&self, request: &Message) -> ResolveOutcome {
        self.load().resolve_outcome(request)
    }
}

#[derive(Clone)]
/// Where a client profile sends its clients' queries. Its own upstreams are wrapped in the same
/// safety and cache layers; otherwise matching a client alone would skip policy and this server's
/// zones.
pub struct ClientUpstream {
    pub nets: Vec<IpNet>,
    pub ids: Vec<String>,
    /// None uses the server's upstreams.
    pub resolver: Option<Arc<dyn Resolver>>,
    /// Separates this route's answers in the shared cache.
    upstreams: Vec<String>,
}

impl ClientUpstream {
    pub fn new(
        nets: Vec<IpNet>,
        ids: Vec<String>,
        upstreams: Vec<String>,
        resolver: Arc<dyn Resolver>,
    ) -> Self {
        ClientUpstream {
            nets,
            ids,
            resolver: Some(resolver),
            upstreams,
        }
    }

    /// A profile without upstreams of its own. It still takes the clients it matches, or a later
    /// profile's upstreams would reach them.
    pub fn server_upstreams(nets: Vec<IpNet>, ids: Vec<String>) -> Self {
        ClientUpstream {
            nets,
            ids,
            resolver: None,
            upstreams: Vec::new(),
        }
    }

    /// The name separating this route's answers in the shared cache. The upstreams decide the
    /// answers, not the clients: keyed by client, servers with different upstreams for the same
    /// range would mix answers.
    pub fn namespace_key(&self) -> String {
        let mut upstreams = self.upstreams.clone();
        upstreams.sort_unstable();
        upstreams.dedup();
        upstreams.join(",")
    }
}

/// Client upstream routes. Of the routes a client matches, the first in the list takes it, as the
/// first matching profile gives its policy.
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

    /// None when the client's profile, if any, uses the server's upstreams.
    pub fn find(&self, client: &ClientInfo) -> Option<&Arc<dyn Resolver>> {
        self.list.get(self.index.first(client)?)?.resolver.as_ref()
    }
}

/// Exported as a metric.
pub static DNSSEC_BOGUS_TOTAL: AtomicU64 = AtomicU64::new(0);

fn recurse_failure(error: onetdns_recurse::RecurseError, qname: &ApName) -> ResolveFailure {
    use onetdns_recurse::RecurseError as E;
    match error {
        E::NoResponse => ResolveFailure::TransportExhausted,
        E::NoRoots | E::NoReachableNs => {
            ResolveFailure::Permanent(Some(onetdns_proto::ede_code::NO_REACHABLE_AUTHORITY))
        }
        E::Bogus => {
            note_dnssec_bogus(qname);
            ResolveFailure::Permanent(Some(onetdns_proto::ede_code::DNSSEC_BOGUS))
        }

        E::TooManyReferrals | E::TooManyCnames | E::TooManyDnames | E::TooManyQueries => {
            ResolveFailure::Permanent(Some(onetdns_proto::ede_code::OTHER))
        }
        E::Busy => ResolveFailure::Busy,
    }
}

/// Reason code and text reported to the client.
pub(crate) fn failure_diagnosis(
    failure: &ResolveFailure,
) -> (&'static str, &'static str, Option<u16>) {
    match failure {
        ResolveFailure::TransportExhausted => (
            "RESOLVER_TRANSPORT_EXHAUSTED",
            "transport_exhausted",
            Some(onetdns_proto::ede_code::NETWORK_ERROR),
        ),
        ResolveFailure::Permanent(ede) => ("RESOLVER_PERMANENT_FAILURE", "permanent", *ede),
        // No extended DNS error code fits.
        ResolveFailure::Busy => ("UPSTREAM_SOCKET_LIMIT", "busy", None),
    }
}

pub(crate) fn note_dnssec_bogus(qname: &onetdns_proto::Name) {
    let count = DNSSEC_BOGUS_TOTAL
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1);
    if count.is_power_of_two() {
        onetdns_core::warn!(
            event = "dnssec.validation_bogus",
            qname = %qname,
            count = count,
            "Blocked a response that failed DNSSEC validation"
        );
    }
}

pub enum NativeBackend {
    /// Shared with the reactor lane, which asks the same upstreams in the same order.
    Forward(Arc<Forwarder>),

    Recurse {
        recursor: Arc<Recursor>,
        ns_rpz: Option<Arc<SharedFilter>>,
        block_ttl: Arc<AtomicU32>,
        local_ttl: Arc<AtomicU32>,
    },
}

impl NativeBackend {
    pub fn forward(forwarder: Forwarder) -> Self {
        NativeBackend::Forward(Arc::new(forwarder))
    }
}

impl Resolver for NativeBackend {
    fn resolve(&self, request: &Message) -> Option<Message> {
        crate::resolver::layers::outcome_to_option(self.resolve_outcome(request))
    }

    fn resolve_outcome(&self, request: &Message) -> ResolveOutcome {
        match self {
            NativeBackend::Forward(forwarder) => forward(forwarder, request),
            NativeBackend::Recurse {
                recursor,
                ns_rpz,
                block_ttl,
                local_ttl,
            } => {
                let Some(q) = request.questions.first() else {
                    return ResolveOutcome::Failure(ResolveFailure::Permanent(None));
                };
                let (mut message, ns) = match recursor.resolve_with_ns_cd(
                    &q.name,
                    q.qtype,
                    request.header.checking_disabled,
                ) {
                    Ok(result) => result,
                    Err(error) => {
                        return ResolveOutcome::Failure(recurse_failure(error, &q.name));
                    }
                };
                message.header.id = request.header.id;
                message.questions = request.questions.clone();
                strip_dnssec_unless_requested(request, &mut message);
                normalize_response_ttls(&mut message);
                let Some(rule) = ns_rpz.as_ref().and_then(|filter| {
                    ns_rpz_verdict(&filter.load(), &q.name, &ns, &message.answers)
                }) else {
                    return ResolveOutcome::Response(message);
                };
                // The rule holds for the filter of this moment, so the answer lives no longer
                // than the response the rule makes.
                let ttl = match rule {
                    FilterVerdict::Rewrite(_) => local_ttl,
                    _ => block_ttl,
                };
                crate::resolver::layers::cap_message_ttls(
                    &mut message,
                    ttl.load(Ordering::Acquire),
                );
                ResolveOutcome::NsRule(message, rule)
            }
        }
    }
}

fn forward(forwarder: &Forwarder, request: &Message) -> ResolveOutcome {
    match forwarder.resolve(request) {
        Ok(response) => ResolveOutcome::Response(forwarded_answer(response)),
        Err(error) => ResolveOutcome::Failure(forward_failure(&error)),
    }
}

/// A forwarder's answer as the chain passes it on, from the blocking path and the reactor lane
/// alike. Clears AD: this server must not pass on as validated what it did not validate. Clears AA
/// too, since the upstream is the authority, not this server; the authority layer above sets it
/// for this server's zones.
pub(crate) fn forwarded_answer(mut response: Message) -> Message {
    response.header.authentic_data = false;
    response.header.authoritative = false;
    normalize_response_ttls(&mut response);
    response
}

pub(crate) fn forward_failure(error: &onetdns_forward::ForwardError) -> ResolveFailure {
    use onetdns_forward::ForwardError as E;
    match error {
        E::Timeout | E::Io(_) | E::BadResponse => ResolveFailure::TransportExhausted,
        E::NoUpstream => ResolveFailure::Permanent(None),
        E::Busy => ResolveFailure::Busy,
    }
}

/// Normalizes TTLs per RFC 2181 before the response splits into the cache, the wire fast path, and
/// the client, so all of them use the same values. Doing it on output would miss the path that
/// sends prebuilt wire bytes.
fn normalize_response_ttls(response: &mut Message) {
    onetdns_proto::normalize_ttls(&mut response.answers);
    onetdns_proto::normalize_ttls(&mut response.authorities);
    onetdns_proto::normalize_ttls(&mut response.additionals);
}

const NSEC3PARAM: ApRt = ApRt(51);

/// DNSKEY and DS are not listed: clients ask for them directly, and stripping them would drop the
/// very answer asked for.
fn is_dnssec_only_type(rtype: ApRt) -> bool {
    matches!(rtype, ApRt::RRSIG | ApRt::NSEC | ApRt::NSEC3 | NSEC3PARAM)
}

/// The recursive resolver always asks upstream with DO set, so it holds signatures for clients that
/// want them; clients that did not ask get none, since they would only grow the response toward
/// truncation. Answers of the type a client asked for are what it asked for, so they stay
/// (RFC 4035).
pub(crate) fn strip_dnssec_unless_requested(request: &Message, response: &mut Message) {
    let carries_dnssec = |section: &[ApRecord]| {
        section
            .iter()
            .any(|record| is_dnssec_only_type(record.rtype))
    };
    if !carries_dnssec(&response.answers)
        && !carries_dnssec(&response.authorities)
        && !carries_dnssec(&response.additionals)
    {
        return;
    }
    if request.dnssec_ok() {
        return;
    }
    let keep = |record: &ApRecord| !is_dnssec_only_type(record.rtype);
    let asked = request.questions.first().map(|question| question.qtype);
    response
        .answers
        .retain(|record| keep(record) || Some(record.rtype) == asked);
    response.authorities.retain(keep);
    response.additionals.retain(keep);
}

/// The nameserver rule that changes the answer, unless a rule that outranks it for every client
/// matches: one on the query name or on an answer address. Below the response cache the client is
/// unknown, so the response policy decides whether the rule applies to it.
fn ns_rpz_verdict(
    engine: &BlockEngine,
    qname: &ApName,
    ns: &NsContext,
    answers: &[ApRecord],
) -> Option<FilterVerdict> {
    engine
        .rpz_ns_verdict(qname, &ns.names, &ns.ips, answer_ips(answers))
        .filter(|verdict| !matches!(verdict, FilterVerdict::Allow))
}

/// Whether the value does anything.
pub trait GatePresence {
    fn gate_present(&self) -> bool;
}

impl GatePresence for onetdns_policy::PolicyEngine {
    fn gate_present(&self) -> bool {
        !self.is_empty()
    }
}

/// Swappable, and answers whether it is empty without cloning: checking the contents per query
/// would cost a clone, so emptiness is a separate atomic.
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

    /// From a value already shared.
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

    /// None while empty, without a load.
    pub fn load_present(&self) -> Option<onetdns_core::Snapshot<T>> {
        self.present().then(|| self.swap.load())
    }

    pub fn present(&self) -> bool {
        self.present.load(Ordering::Acquire)
    }

    /// Updates the emptiness flag together.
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

#[cfg_attr(not(unix), allow(dead_code))]
/// For the lane that does not hold a thread while recursion waits.
struct ReactorLaneShared {
    /// Finishes what the lane could not.
    chain: Arc<dyn Resolver>,
}

/// Fast-path resources that must belong to the same chain generation.
pub(crate) struct LaneRuntime {
    /// Lifetime policy; None when wire entries cannot be made.
    factory: Option<crate::cache::wire::WireEntryFactory>,
    /// Shared by the wire path and the reactor lane.
    cache: crate::cache::CacheHandle,
    /// None when the reactor lane cannot resolve for this generation.
    resolver: Option<LaneResolver>,
}

/// What resolves the reactor lane's queries: the chain's own recursive resolver or forwarder, so
/// the lane asks the same servers the blocking path does.
#[derive(Clone)]
pub(crate) enum LaneResolver {
    Recurse(Arc<Recursor>),
    Forward(Arc<Forwarder>),
}

impl LaneResolver {
    /// The resolver of a `backend` chain, if the lane can drive it: split resolution picks per name,
    /// which the lane does not, and the lane forwards only where `Forwarder::reactor_can_ask` says.
    pub(crate) fn of(
        backend: onetdns_config::BackendKind,
        recursor: Option<Arc<Recursor>>,
        forwarder: Option<Arc<Forwarder>>,
    ) -> Option<Self> {
        use onetdns_config::BackendKind;
        match backend {
            BackendKind::Recurse => recursor.map(LaneResolver::Recurse),
            BackendKind::Forward => forwarder
                .filter(|forwarder| forwarder.reactor_can_ask())
                .map(LaneResolver::Forward),
            BackendKind::Split => None,
        }
    }
}

impl LaneRuntime {
    /// The same cache and wire entries, resolved by `resolver` from now on. Kept as is while the
    /// resolver stays, so the lanes on it keep their exchanges.
    pub(crate) fn resolved_by(self: &Arc<Self>, resolver: Option<LaneResolver>) -> Arc<Self> {
        let unchanged = match (&self.resolver, &resolver) {
            (Some(LaneResolver::Recurse(now)), Some(LaneResolver::Recurse(next))) => {
                Arc::ptr_eq(now, next)
            }
            (Some(LaneResolver::Forward(now)), Some(LaneResolver::Forward(next))) => {
                Arc::ptr_eq(now, next)
            }
            (None, None) => true,
            _ => false,
        };
        if unchanged {
            return self.clone();
        }
        Arc::new(LaneRuntime {
            factory: self.factory,
            cache: self.cache.clone(),
            resolver,
        })
    }

    pub(crate) fn recursor(&self) -> Option<&Arc<Recursor>> {
        match &self.resolver {
            Some(LaneResolver::Recurse(recursor)) => Some(recursor),
            _ => None,
        }
    }

    /// Stores a sent response for the fast path to reuse, when it can be stored.
    ///
    /// `epoch` is the cache generation taken before the resolution that built this response
    /// started.
    pub(crate) fn store_wire_response(
        &self,
        epoch: crate::cache::CacheEpoch,
        key: &[u8],
        response_wire: &[u8],
        filter_tag: u64,
        log_answers: &[u8],
        now: onetdns_core::Uptime,
    ) {
        let Some(factory) = self.factory.as_ref() else {
            return;
        };
        let Some(candidate) = self.cache.wire_candidate(key, now) else {
            return;
        };
        let entry = if candidate.has_fixed_local_ttl() {
            factory.prepare_fixed(response_wire, filter_tag, log_answers, now)
        } else {
            factory.prepare(
                response_wire,
                filter_tag,
                log_answers,
                now,
                candidate.lifetime_secs(),
            )
        };
        let Some(entry) = entry else {
            return;
        };
        self.cache.promote_wire(epoch, key, &candidate, entry);
    }
}

/// Handles one query from start to finish.
pub struct NativeServer {
    pub filter: Arc<SharedFilter>,
    pub acl: Arc<dyn AccessControl>,
    pub rate_limiters: Vec<Arc<dyn RateLimiter>>,

    pub backend: Arc<dyn Resolver>,

    pub client_upstreams: ClientRoutes,

    /// None disables it.
    reactor_lane: Option<ReactorLaneShared>,
    pub block_ttl: Arc<AtomicU32>,
    pub local_ttl: Arc<AtomicU32>,
    pub features: Arc<NativeFeatureSwap>,
    recorder: Option<Recorder>,
    mac_cache: Arc<crate::os::mac::MacCache>,
    safe_search: Arc<AtomicBool>,
    /// Round-robin position.
    inflight: AtomicUsize,
    rotor: AtomicUsize,

    pub policy: Arc<GatedSwap<onetdns_policy::PolicyEngine>>,

    /// None disables zone transfers.
    pub xfr_store: Option<Arc<SnapshotCell<onetdns_authority::ZoneStore>>>,

    /// Transfer, dynamic update, and signing settings, swapped together.
    pub authority: Arc<SnapshotCell<AuthoritySettings>>,

    seen_signatures: std::sync::Mutex<authority::SeenSignatures>,

    /// Called when a zone changes.
    pub update_notify: Option<Arc<dyn Fn(&ApName, u32) + Send + Sync>>,

    /// Zones the primary announced.
    pub notify_kick: Arc<NotifyKick>,

    /// Recent changes per zone.
    pub journal: crate::zones::ZoneJournals,

    /// Per-client answer views.
    pub views: Arc<GatedSwap<Views>>,

    /// Zones the authority fast path answers from; None disables it.
    authority_wire_path: Option<Arc<SnapshotCell<onetdns_authority::ZoneStore>>>,
}

#[derive(Clone, Default)]
/// Authority settings swapped as one set: when the zone list changes, transfer ranges, signing
/// keys, updatable zones, and save paths change together, and swapping them one by one would serve
/// requests from a mismatched mix.
pub struct AuthoritySettings {
    pub xfr_allow: onetdns_core::NetIndex,
    pub tsig_keys: crate::zones::tsig::TsigKeys,
    pub xfr_tsig_required: bool,
    pub update_allow: onetdns_core::NetIndex,
    pub update_policy: Vec<UpdateRule>,
    pub update_tsig_required: bool,
    /// Zones accepting dynamic updates, by canonical name, with the file each saves to. A zone
    /// taking updates with nowhere to save them would lose the changes on reload, so that state
    /// cannot be built. Zones from sources other than files need their own write path and do not
    /// go here.
    pub update_targets: std::collections::HashMap<Vec<u8>, std::path::PathBuf>,
    pub notify: NotifySources,
    pub zone_signers: Vec<(ApName, crate::zones::signing::ZoneSigningCtx)>,
}

impl NativeServer {
    pub fn new(
        filter: Arc<SharedFilter>,
        acl: Arc<dyn AccessControl>,
        rate_limiters: Vec<Arc<dyn RateLimiter>>,
        backend: Arc<dyn Resolver>,
        block_ttl: u32,
    ) -> Self {
        NativeServer {
            filter,
            acl,
            rate_limiters,
            backend,
            client_upstreams: ClientRoutes::default(),
            reactor_lane: None,
            block_ttl: Arc::new(AtomicU32::new(block_ttl)),
            local_ttl: Arc::new(AtomicU32::new(300)),
            features: Arc::new(NativeFeatureSwap::from_pointee(NativeFeatures::default())),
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
            seen_signatures: std::sync::Mutex::new(authority::SeenSignatures::new()),
            update_notify: None,
            notify_kick: Arc::new(NotifyKick::default()),
            journal: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            views: Arc::new(GatedSwap::from_pointee(Views::default())),
            authority_wire_path: None,
        }
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub fn with_reactor_lane(
        self,
        recursor: Arc<Recursor>,
        cache: crate::cache::CacheHandle,
    ) -> Self {
        self.with_reactor_lane_runtime(Some(LaneResolver::Recurse(recursor)), cache)
    }

    /// Attaches the slot even to a generation the lane cannot resolve for, so the lane can be
    /// enabled later.
    pub(crate) fn with_reactor_lane_runtime(
        mut self,
        resolver: Option<LaneResolver>,
        cache: crate::cache::CacheHandle,
    ) -> Self {
        let mut features = (*self.features.load()).clone();
        let factory = features
            .lane_runtime
            .as_ref()
            .and_then(|runtime| runtime.factory);
        features.lane_runtime = Some(Arc::new(LaneRuntime {
            factory,
            cache,
            resolver,
        }));
        self.features.store(Arc::new(features));
        self.reactor_lane = Some(ReactorLaneShared {
            chain: self.backend.clone(),
        });
        self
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

    pub fn with_wire_fast_path(
        self,
        fast_path: Option<(
            crate::cache::wire::WireEntryFactory,
            crate::cache::CacheHandle,
        )>,
    ) -> Self {
        let mut features = (*self.features.load()).clone();
        let previous = features.lane_runtime.clone();
        features.lane_runtime = match fast_path {
            Some((factory, cache)) => Some(Arc::new(LaneRuntime {
                factory: Some(factory),
                cache,
                resolver: previous.and_then(|runtime| runtime.resolver.clone()),
            })),
            None => previous.map(|runtime| {
                Arc::new(LaneRuntime {
                    factory: None,
                    cache: runtime.cache.clone(),
                    resolver: runtime.resolver.clone(),
                })
            }),
        };
        self.features.store(Arc::new(features));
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

    pub fn with_journal(mut self, journal: crate::zones::ZoneJournals) -> Self {
        self.journal = journal;
        self
    }

    pub fn with_notify_kick(mut self, kick: Arc<NotifyKick>) -> Self {
        self.notify_kick = kick;
        self
    }

    #[cfg(test)]
    pub fn with_notify_secondaries(
        mut self,
        secondaries: Vec<(ApName, std::net::IpAddr, Option<ApName>)>,
        kick: Arc<NotifyKick>,
    ) -> Self {
        self.edit_authority(|a| a.notify = NotifySources::new(secondaries, []));
        self.notify_kick = kick;
        self
    }

    pub fn with_features(mut self, features: NativeFeatures) -> Self {
        self.features = Arc::new(NativeFeatureSwap::from_pointee(features));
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

    /// Shared by the schedule task and config swaps.
    pub fn with_safe_search(mut self, safe_search: Arc<AtomicBool>) -> Self {
        self.safe_search = safe_search;
        self
    }

    /// None when nobody is watching, even with a recorder: building the name and reading the clock
    /// costs every query, so nothing is built to be thrown away.
    pub fn events(&self) -> Option<&Recorder> {
        self.recorder.as_ref().filter(|r| r.collecting())
    }

    pub fn with_client_upstreams(mut self, client_upstreams: Vec<ClientUpstream>) -> Self {
        self.client_upstreams = ClientRoutes::new(client_upstreams);
        self
    }

    /// The management API's simulation and explanation read the same slot; holding a copy would
    /// answer with the old policy after a config change.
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

    #[cfg(test)]
    /// When required, unsigned requests are rejected.
    pub fn with_tsig(self, keys: Vec<onetdns_dnssec::tsig::TsigKey>, required: bool) -> Self {
        self.edit_authority(|a| {
            a.tsig_keys = keys.into_iter().collect();
            a.xfr_tsig_required = required;
        });
        self
    }

    #[cfg(test)]
    pub fn with_ddns(
        self,
        allow: Vec<IpNet>,
        tsig_required: bool,
        targets: Vec<(ApName, std::path::PathBuf)>,
    ) -> Self {
        self.edit_authority(|a| {
            a.update_allow = onetdns_core::NetIndex::new(&allow);
            a.update_tsig_required = tsig_required;
            a.update_targets = targets
                .into_iter()
                .map(|(origin, file)| (origin.canonical_key(), file))
                .collect();
        });
        self
    }

    pub fn with_update_notify(mut self, notify: Arc<dyn Fn(&ApName, u32) + Send + Sync>) -> Self {
        self.update_notify = Some(notify);
        self
    }

    fn resolve_for(&self, request: &Message, client: &ClientInfo) -> ResolveOutcome {
        if let Some(resolver) = self.client_upstreams.find(client) {
            return resolver.resolve_outcome(request);
        }
        self.backend.resolve_outcome(request)
    }

    fn resolve_message_for(&self, request: &Message, client: &ClientInfo) -> Option<Message> {
        crate::resolver::layers::outcome_to_option(self.resolve_for(request, client))
    }

    /// Recorded in the query log.
    fn resolver_mode(&self, client: &ClientInfo) -> &'static str {
        if self.client_upstreams.find(client).is_some() {
            "client_route"
        } else {
            "backend"
        }
    }
}

#[cfg(test)]
mod tests;
