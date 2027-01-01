#[cfg(target_os = "linux")]
mod cgroup;
mod leftover;

use std::borrow::Borrow;
use std::collections::hash_map::{self, HashMap};
use std::hash::Hash;
use std::ops::Deref;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

pub use leftover::{caches, unsized_caches, Claim, Leftover};

/// Zero when the system does not say, so what is budgeted from it is refused.
pub fn limit() -> usize {
    static LIMIT: OnceLock<usize> = OnceLock::new();
    *LIMIT.get_or_init(|| {
        let bytes = physical();
        #[cfg(target_os = "linux")]
        let bytes = bytes.map(|bytes| cgroup::limit().map_or(bytes, |allowed| bytes.min(allowed)));
        match bytes {
            Some(bytes) => usize::try_from(bytes).unwrap_or(usize::MAX),
            None => {
                crate::error!(
                    event = "process.memory_unknown",
                    "Could not read how much memory this process may use; whatever is budgeted from it is refused"
                );
                0
            }
        }
    })
}

pub fn settings() -> &'static Arc<Budget> {
    static SETTINGS: OnceLock<Arc<Budget>> = OnceLock::new();
    SETTINGS.get_or_init(|| Arc::new(Budget::firm(limit() / 2)))
}

/// An attacker can fill all at once, so each gets an equal part.
#[derive(Clone, Copy, Debug)]
pub enum Holder {
    RecursionCaches,
    ForwardChains,
    DnscryptKeys,
    ExtraWorkers,
    SharedCacheWrites,
    OpenConnections,
    Exchanges,
    Connections,
    ControlRequests,
    ControlConnections,
    UpstreamResponses,
    AuthorityServers,
    HandshakeMessages,
    QueryLogWrites,
    RateLimitBuckets,
    DhcpLeases,
    TsigSignatures,
    ClusterState,
    ResponseCaches,
}

/// Those that count what they keep, so others may borrow the rest.
const LENDERS: [Holder; 8] = [
    Holder::SharedCacheWrites,
    Holder::Connections,
    Holder::ControlRequests,
    Holder::ControlConnections,
    Holder::UpstreamResponses,
    Holder::HandshakeMessages,
    Holder::QueryLogWrites,
    Holder::ClusterState,
];

impl Holder {
    const COUNT: usize = 19;

    pub fn bytes(self) -> usize {
        // Naming every holder makes a new one fail to compile until it is counted.
        match self {
            Self::RecursionCaches
            | Self::ForwardChains
            | Self::DnscryptKeys
            | Self::ExtraWorkers
            | Self::SharedCacheWrites
            | Self::OpenConnections
            | Self::Exchanges
            | Self::Connections
            | Self::ControlRequests
            | Self::ControlConnections
            | Self::UpstreamResponses
            | Self::AuthorityServers
            | Self::HandshakeMessages
            | Self::QueryLogWrites
            | Self::RateLimitBuckets
            | Self::DhcpLeases
            | Self::TsigSignatures
            | Self::ClusterState
            | Self::ResponseCaches => limit() / 2 / Self::COUNT,
        }
    }

    /// The owner gets it back at any time, so only for what soon ends or can be ended.
    pub(crate) fn with_lent(self, other: Self, held: usize) -> usize {
        let unused = LENDERS.iter().map(|lender| lender.budget().unused());
        let lent = other.bytes() + unused.sum::<usize>();
        self.bytes() + lent.saturating_sub(held)
    }

    pub fn budget(self) -> &'static Arc<Budget> {
        static BUDGETS: [OnceLock<Arc<Budget>>; Holder::COUNT] =
            [const { OnceLock::new() }; Holder::COUNT];
        BUDGETS[self as usize].get_or_init(|| Arc::new(Budget::new(self.bytes())))
    }
}

/// Tombstones: a table over 7/16 full doubles instead of clearing them.
pub const fn map_entry_bytes<T>() -> usize {
    (32 * (size_of::<T>() + 1)).div_ceil(7)
}

/// A tombstone keeps its slot but leaves `HashMap::capacity`.
pub struct CountedMap<K, V> {
    map: HashMap<K, V>,
    /// The table's capacity as of the last removal.
    capacity: usize,
}

impl<K, V> CountedMap<K, V> {
    /// A table has at least 8/7 slots for each entry it has room for.
    pub const LEAST_ENTRY_BYTES: usize = 8 * (size_of::<(K, V)>() + 1) / 7;

    /// std's table: a power of two slots, 7/8 usable, and a group of 16 control bytes.
    pub fn held(&self) -> usize {
        let capacity = self.capacity.max(self.map.capacity());
        if capacity == 0 {
            return 0;
        }
        let slots = (capacity * 8).div_ceil(7).next_power_of_two();
        let group = align_of::<(K, V)>().max(16);
        (slots * size_of::<(K, V)>()).next_multiple_of(group) + slots + 16
    }
}

impl<K: Eq + Hash, V> CountedMap<K, V> {
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        self.map.insert(key, value)
    }

    pub fn get_mut<Q: Eq + Hash + ?Sized>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
    {
        self.map.get_mut(key)
    }

    pub fn iter_mut(&mut self) -> hash_map::IterMut<'_, K, V> {
        self.map.iter_mut()
    }

    pub fn remove<Q: Eq + Hash + ?Sized>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
    {
        // The map would hash the key first.
        if self.map.is_empty() {
            return None;
        }
        self.note();
        self.map.remove(key)
    }

    /// An occupied entry may be removed.
    pub fn entry(&mut self, key: K) -> hash_map::Entry<'_, K, V> {
        self.note();
        self.map.entry(key)
    }

    /// Leaves no tombstones, so the capacity is the table's again.
    pub fn clear(&mut self) {
        self.map.clear();
    }

    fn note(&mut self) {
        self.capacity = self.capacity.max(self.map.capacity());
    }
}

impl<K, V> Default for CountedMap<K, V> {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            capacity: 0,
        }
    }
}

impl<K, V> Deref for CountedMap<K, V> {
    type Target = HashMap<K, V>;

    fn deref(&self) -> &HashMap<K, V> {
        &self.map
    }
}

/// n entries hold at most `first + n * each`: std fills nodes with 5 to 11 entries.
pub const fn tree_bytes<K, V>() -> (usize, usize) {
    let mut align = align_of::<usize>();
    if align_of::<K>() > align {
        align = align_of::<K>();
    }
    if align_of::<V>() > align {
        align = align_of::<V>();
    }
    let leaf =
        (size_of::<usize>() + 4 + 11 * (size_of::<K>() + size_of::<V>())).next_multiple_of(align);
    let inner = (leaf + 12 * size_of::<usize>()).next_multiple_of(align);
    let split = (5 * leaf + 19 * inner).div_ceil(30);
    let first = if split > leaf { split } else { leaf };
    (first, (5 * leaf + inner).div_ceil(30))
}

/// Leaves out the root leaf that an emptied tree keeps.
pub const fn tree_held_bytes<K, V>(len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let (first, each) = tree_bytes::<K, V>();
    first + len * each
}

/// Four slots; one with fewer than two entries may keep eight.
pub const fn queue_entry_bytes<T>() -> usize {
    4 * size_of::<T>()
}

/// Shrinks to twice the entries, so growing and shrinking never alternate.
pub fn queue_room(len: usize, capacity: usize) -> Option<usize> {
    let room = len.max(2).saturating_mul(2);
    (capacity > room.saturating_mul(2)).then_some(room)
}

pub fn shrink<T>(list: &mut Vec<T>) {
    shrink_after(list, 0);
}

pub fn shrink_after<T>(list: &mut Vec<T>, busiest: usize) {
    if let Some(room) = queue_room(list.len().max(busiest), list.capacity()) {
        list.shrink_to(room);
    }
}

/// Doubles as `Vec` does, but not past `end`, the most it is meant to hold.
pub fn extend_within(buf: &mut Vec<u8>, data: &[u8], end: usize) {
    let needed = buf.len() + data.len();
    if needed > buf.capacity() && needed <= end {
        let room = buf.capacity().saturating_mul(2).clamp(needed, end);
        buf.reserve_exact(room - buf.len());
    }
    buf.extend_from_slice(data);
}

#[derive(Debug)]
pub struct Budget {
    used: AtomicUsize,
    shares: AtomicUsize,
    limit: Limit,
}

#[derive(Debug)]
enum Limit {
    Firm(usize),
    Fixed(usize),
    Now(fn() -> usize),
}

impl Budget {
    /// A few large shares cannot get the others refused, so together they may pass the limit.
    pub fn new(limit: usize) -> Self {
        Self::limited(Limit::Fixed(limit))
    }

    pub fn firm(limit: usize) -> Self {
        Self::limited(Limit::Firm(limit))
    }

    pub fn following(limit: fn() -> usize) -> Self {
        Self::limited(Limit::Now(limit))
    }

    fn limited(limit: Limit) -> Self {
        Self {
            used: AtomicUsize::new(0),
            shares: AtomicUsize::new(0),
            limit,
        }
    }

    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    pub fn limit(&self) -> usize {
        match self.limit {
            Limit::Firm(limit) | Limit::Fixed(limit) => limit,
            Limit::Now(limit) => limit(),
        }
    }

    pub fn unused(&self) -> usize {
        self.limit().saturating_sub(self.used())
    }

    /// What each share may keep while together they hold too much.
    pub fn overspent(&self) -> Option<usize> {
        (self.used() > self.limit()).then(|| self.equal_part())
    }

    /// None while overspent, or new shares would add to what the others hold.
    fn part(&self, held: usize, used: usize) -> usize {
        let firm = matches!(self.limit, Limit::Firm(_));
        if firm || held == 0 && used > self.limit() {
            return 0;
        }
        self.equal_part()
    }

    fn equal_part(&self) -> usize {
        self.limit() / self.shares.load(Ordering::Relaxed).max(1)
    }
}

#[derive(Debug)]
pub struct Share {
    budget: Arc<Budget>,
    held: AtomicUsize,
}

impl Share {
    pub fn new(budget: Arc<Budget>) -> Self {
        budget.shares.fetch_add(1, Ordering::Relaxed);
        Self {
            budget,
            held: AtomicUsize::new(0),
        }
    }

    pub fn beside(budget: Arc<Budget>, replaced: usize) -> Self {
        let mut share = Self::new(budget);
        let limit = share.budget.limit();
        let half = |used| {
            let left = limit.saturating_sub(used);
            (left.saturating_add(replaced) / 2).min(left)
        };
        let before = share
            .budget
            .used
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                Some(used + half(used))
            });
        *share.held.get_mut() = before.map_or(0, half);
        share
    }

    pub fn held(&self) -> usize {
        self.held.load(Ordering::Relaxed)
    }

    /// A refusal changes nothing.
    pub fn resize(&self, current: usize, target: usize) -> bool {
        let budget = &self.budget;
        if target > current {
            let more = target - current;
            let limit = budget.limit();
            let room = budget
                .used
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                    used.checked_add(more).filter(|next| *next <= limit)
                });
            if let Err(used) = room {
                let held = self.held();
                let fits = held.saturating_add(more) <= budget.part(held, used);
                if fits {
                    self.overdraw(more);
                }
                return fits;
            }
            self.held.fetch_add(more, Ordering::Relaxed);
        } else if target < current {
            let less = current - target;
            debug_assert!(less <= self.held(), "a share gave back more than it kept");
            self.held.fetch_sub(less, Ordering::Relaxed);
            budget.used.fetch_sub(less, Ordering::Relaxed);
        }
        true
    }

    pub fn budget(&self) -> &Arc<Budget> {
        &self.budget
    }

    /// Never refused, so its owner has to look whether the budget is overspent.
    pub fn charge(&self, current: usize, target: usize) {
        if target > current {
            self.overdraw(target - current);
        } else {
            self.resize(current, target);
        }
    }

    pub(crate) fn overdraw(&self, more: usize) {
        self.budget.used.fetch_add(more, Ordering::Relaxed);
        self.held.fetch_add(more, Ordering::Relaxed);
    }

    /// `limit` counts items; what they hold themselves is not paid for.
    pub fn reserve<T>(&self, items: &mut Vec<T>, more: usize, limit: usize) -> bool {
        let needed = items.len().saturating_add(more);
        let capacity = items.capacity();
        if needed <= capacity {
            return true;
        }
        let target = (capacity * 2).min(limit).max(needed);
        let bytes = |items: usize| items.saturating_mul(size_of::<T>());
        if !self.resize(bytes(capacity), bytes(target)) {
            return false;
        }
        if items.try_reserve_exact(target - items.len()).is_err() {
            self.resize(bytes(target), bytes(capacity));
            return false;
        }
        debug_assert_eq!(items.capacity(), target, "the share paid for other room");
        true
    }

    pub fn room(&self) -> usize {
        self.room_with(0, 0)
    }

    pub fn room_with(&self, current: usize, target: usize) -> usize {
        let budget = &self.budget;
        let changed = |bytes: usize| bytes.saturating_sub(current).saturating_add(target);
        let (used, held) = (changed(budget.used()), changed(self.held()));
        let left = budget.limit().saturating_sub(used);
        left.max(budget.part(held, used).saturating_sub(held))
    }

    /// False while the budget is overspent and this share keeps more than its part.
    pub fn fits(&self) -> bool {
        let part = self.budget.overspent();
        part.is_none_or(|part| self.held() <= part)
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.budget
            .used
            .fetch_sub(*self.held.get_mut(), Ordering::Relaxed);
        self.budget.shares.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Debug)]
pub struct Buffer {
    bytes: Vec<u8>,
    share: Share,
}

impl Buffer {
    pub fn new(share: Share) -> Self {
        Self {
            bytes: Vec::new(),
            share,
        }
    }

    pub fn adopt(share: Share, bytes: Vec<u8>) -> Result<Self, Vec<u8>> {
        if share.resize(0, bytes.capacity()) {
            Ok(Self { bytes, share })
        } else {
            Err(bytes)
        }
    }

    pub fn share(&self) -> &Share {
        &self.share
    }

    pub fn reserve(&mut self, more: usize, limit: usize) -> bool {
        self.share.reserve(&mut self.bytes, more, limit)
    }

    pub fn extend(&mut self, more: &[u8], limit: usize) -> bool {
        if !self.reserve(more.len(), limit) {
            return false;
        }
        self.bytes.extend_from_slice(more);
        true
    }

    pub fn append(&mut self, more: &[u8]) -> bool {
        if more.len() <= self.bytes.capacity() - self.bytes.len() {
            self.bytes.extend_from_slice(more);
            return true;
        }
        let limit = self.bytes.capacity().saturating_add(self.share.room());
        self.extend(more, limit)
    }

    pub fn shrink(&mut self) {
        let capacity = self.bytes.capacity();
        self.bytes.shrink_to_fit();
        self.share.resize(capacity, self.bytes.capacity());
    }

    pub fn truncate(&mut self, len: usize) {
        self.bytes.truncate(len);
    }

    /// Their room stays, paid for, for the bytes that come next.
    pub fn consume(&mut self, count: usize) {
        self.bytes.drain(..count);
    }

    pub fn into_parts(self) -> (Vec<u8>, Share) {
        (self.bytes, self.share)
    }
}

impl std::ops::Deref for Buffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl std::ops::DerefMut for Buffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }
}

pub enum Body<'a> {
    Lent(&'a [u8]),
    Fixed(&'static [u8]),
    Owned(Vec<u8>),
    Paid(Buffer),
}

impl Body<'_> {
    pub fn unpaid(&self) -> usize {
        match self {
            Self::Owned(bytes) => bytes.capacity(),
            _ => 0,
        }
    }

    pub fn pay(&mut self, budget: &Arc<Budget>) -> Result<(), usize> {
        let Self::Owned(bytes) = self else {
            return Ok(());
        };
        let adopted = Buffer::adopt(Share::new(budget.clone()), std::mem::take(bytes));
        *self = match adopted {
            Ok(paid) => Self::Paid(paid),
            Err(bytes) => Self::Owned(bytes),
        };
        match self.unpaid() {
            0 => Ok(()),
            bytes => Err(bytes),
        }
    }

    pub fn keep(self, sent: usize) -> (Body<'static>, usize) {
        match self {
            Self::Lent(bytes) => (Body::Owned(bytes[sent..].to_vec()), 0),
            Self::Fixed(bytes) => (Body::Fixed(bytes), sent),
            Self::Owned(bytes) => (Body::Owned(bytes), sent),
            Self::Paid(bytes) => (Body::Paid(bytes), sent),
        }
    }
}

impl Deref for Body<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Lent(bytes) => bytes,
            Self::Fixed(bytes) => bytes,
            Self::Owned(bytes) => bytes,
            Self::Paid(bytes) => bytes,
        }
    }
}

#[derive(Debug)]
pub struct Paid<T> {
    value: T,
    share: Share,
}

impl<T> Paid<T> {
    pub fn new(value: T, share: Share) -> Self {
        Self { value, share }
    }

    pub fn into_parts(self) -> (T, Share) {
        (self.value, self.share)
    }
}

impl<T> Deref for Paid<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.value
    }
}

#[cfg(unix)]
fn physical() -> Option<u64> {
    // SAFETY: sysconf only reads a system value.
    let (pages, page) = unsafe {
        (
            libc::sysconf(libc::_SC_PHYS_PAGES),
            libc::sysconf(libc::_SC_PAGESIZE),
        )
    };
    u64::try_from(pages)
        .ok()?
        .checked_mul(u64::try_from(page).ok()?)
}

#[cfg(windows)]
fn physical() -> Option<u64> {
    /// MEMORYSTATUSEX.
    #[repr(C)]
    #[derive(Default)]
    struct MemoryStatus {
        length: u32,
        _load: u32,
        total_physical: u64,
        _available_physical: u64,
        _total_page_file: u64,
        _available_page_file: u64,
        total_virtual: u64,
        _available_virtual: u64,
        _available_extended_virtual: u64,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalMemoryStatusEx(status: *mut MemoryStatus) -> i32;
    }

    let mut status = MemoryStatus {
        length: std::mem::size_of::<MemoryStatus>() as u32,
        ..Default::default()
    };
    // SAFETY: `status` is sized as `length` says.
    let read = unsafe { GlobalMemoryStatusEx(&raw mut status) } != 0;
    // The virtual total is the process's user address space, small for a 32-bit process.
    read.then(|| status.total_physical.min(status.total_virtual))
}

#[cfg(test)]
#[path = "../tests/unit/memory.rs"]
mod tests;
