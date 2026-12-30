//! The memory this process may use. Budgets for what clients can make the process hold are shares
//! of it, so they follow the machine instead of a fixed figure.

#[cfg(target_os = "linux")]
mod cgroup;

use std::borrow::Borrow;
use std::collections::hash_map::{self, HashMap};
use std::hash::Hash;
use std::ops::Deref;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

/// Bytes the process may use: physical memory, or less where its cgroups allow less or its address
/// space cannot hold that much. Zero when the system does not say, so that what is budgeted from it
/// is refused rather than guessed. Read once.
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

/// What outsiders decide how much of the process holds. An attacker can fill every holder at once,
/// so each may keep an equal part of half of `limit()`; the other half is left for what the
/// operator sizes, such as the answer cache, filters and zones.
#[derive(Clone, Copy, Debug)]
pub enum Holder {
    /// What recursion learns about zones and their name servers.
    RecursionCaches,
    /// DNSSEC chains validated for forwarded answers.
    ForwardChains,
    /// Keys shared with DNSCrypt clients.
    DnscryptKeys,
    /// The stacks of the threads `workers::Extra` places count.
    ExtraWorkers,
    /// Answers waiting to be written to the shared cache.
    SharedCacheWrites,
    /// Client connections without a thread of their own, as they are when they ask nothing.
    OpenConnections,
    /// Queries that wait on upstream servers, relayed DNSCrypt queries and TFTP transfers, each
    /// with its socket.
    Exchanges,
    /// Input, queries and output held for those connections.
    Connections,
    /// Management API requests, from their first byte until they are answered.
    ControlRequests,
    /// DoH requests over TCP, from their first byte until their answers are sent.
    DohRequests,
    /// HTTP responses to this server's own requests, from their first byte until they are taken.
    UpstreamResponses,
    /// What is kept about authoritative servers between queries: which answer over encryption,
    /// tickets to resume with them, connections to them, and which leave reused ones unanswered.
    AuthorityServers,
    /// TLS handshake messages still arriving.
    HandshakeMessages,
    /// Query records the collector or the query log's disk has yet to take, and dnstap frames.
    QueryLogWrites,
    /// Token buckets the query rate limits keep, one per source or subnet.
    RateLimitBuckets,
    /// Leases, offers and declined addresses DHCPv4 and DHCPv6 clients make the server keep.
    DhcpLeases,
    /// Signatures of TSIG-signed updates, kept until they expire so none is accepted twice.
    TsigSignatures,
}

/// The holders that count what they keep, in whose parts others may keep something meanwhile.
const LENDERS: [Holder; 6] = [
    Holder::Connections,
    Holder::ControlRequests,
    Holder::DohRequests,
    Holder::UpstreamResponses,
    Holder::HandshakeMessages,
    Holder::QueryLogWrites,
];

impl Holder {
    const COUNT: usize = 17;

    /// Bytes this holder may keep.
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
            | Self::DohRequests
            | Self::UpstreamResponses
            | Self::AuthorityServers
            | Self::HandshakeMessages
            | Self::QueryLogWrites
            | Self::RateLimitBuckets
            | Self::DhcpLeases
            | Self::TsigSignatures => limit() / 2 / Self::COUNT,
        }
    }

    /// `bytes`, and what the lenders leave of theirs, and `other`, which borrows too and keeps
    /// `held`. A holder that comes to need its part gets it back, so this suits only what soon ends
    /// or can be ended at any time.
    pub(crate) fn with_lent(self, other: Self, held: usize) -> usize {
        let unused = LENDERS.iter().map(|lender| lender.budget().unused());
        let lent = other.bytes() + unused.sum::<usize>();
        self.bytes() + lent.saturating_sub(held)
    }

    /// What the whole process pays from for this holder.
    pub fn budget(self) -> &'static Arc<Budget> {
        static BUDGETS: [OnceLock<Arc<Budget>>; Holder::COUNT] =
            [const { OnceLock::new() }; Holder::COUNT];
        BUDGETS[self as usize].get_or_init(|| Arc::new(Budget::new(self.bytes())))
    }
}

/// The most a std `HashMap` or `HashSet` keeps per entry of type `T`, a key and value pair for a
/// map: each of its slots holds a `T` and a control byte. Removed entries leave tombstones, and a
/// table over 7/16 full of entries doubles rather than clear them, so it can reach nearly 32/7
/// slots per entry, as long as [`crate::shrink_if_sparse`] gives back what removals leave.
pub const fn map_entry_bytes<T>() -> usize {
    (32 * (size_of::<T>() + 1)).div_ceil(7)
}

/// A std `HashMap` that knows what it holds. A removed entry can leave a tombstone, whose slot
/// stays taken but which `HashMap::capacity` no longer counts. Only removals lower that capacity
/// and growth sets it to the table's, so the map notes it before anything that may remove.
pub struct CountedMap<K, V> {
    map: HashMap<K, V>,
    /// The table's capacity as of the last removal.
    capacity: usize,
}

impl<K, V> CountedMap<K, V> {
    /// The least each entry adds to [`Self::held`]: a table has at least 8/7 slots for each entry
    /// it has room for.
    pub const LEAST_ENTRY_BYTES: usize = 8 * (size_of::<(K, V)>() + 1) / 7;

    /// What the table holds: a power of two slots, 7/8 of them usable (all but one below eight),
    /// each a key and value pair and a control byte, then a group of at most 16 more control
    /// bytes, aligned to the group.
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

/// What a std `BTreeMap` from `K` to `V`, or a `BTreeSet` of `K` with `V` as `()`, holds: n
/// entries hold at most `first + n * each`. A node holds up to 11 entries beside a parent pointer
/// and two `u16`s, and an inner node adds 12 child pointers. The first 11 entries fit one leaf. A
/// split leaves at least 5 entries on each side, and a removal that leaves fewer merges or refills
/// the node, so every node but the root holds at least 5, and the inner nodes hold one entry fewer
/// than there are leaves: n entries fill at most (n + 1)/6 leaves and (n + 19)/30 inner nodes.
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

/// What a std `VecDeque`, `Vec` or `BinaryHeap` of `T` that [`queue_room`] shrinks keeps per
/// entry: four slots. One with fewer than two entries may keep eight.
pub const fn queue_entry_bytes<T>() -> usize {
    4 * size_of::<T>()
}

/// The capacity to shrink a queue of `len` entries to once a peak has passed, or None while it
/// keeps no more than four slots per entry, or eight. It shrinks to twice its entries, so it takes
/// as many pushes to grow again and half as many pops to shrink again, and one that empties after
/// every push keeps its room.
pub fn queue_room(len: usize, capacity: usize) -> Option<usize> {
    let room = len.max(2).saturating_mul(2);
    (capacity > room.saturating_mul(2)).then_some(room)
}

/// Appends `data` to `buf`, growing it by doubling as a `Vec` does but not past `end`, the most it
/// is meant to hold. Data that overruns `end` grows it by doubling again, so data cut into single
/// bytes still moves each byte only a few times.
pub fn extend_within(buf: &mut Vec<u8>, data: &[u8], end: usize) {
    let needed = buf.len() + data.len();
    if needed > buf.capacity() && needed <= end {
        let room = buf.capacity().saturating_mul(2).clamp(needed, end);
        buf.reserve_exact(room - buf.len());
    }
    buf.extend_from_slice(data);
}

/// Bytes that many shares draw on, such as the connections of every listener. A share may keep the
/// limit divided by the number of shares even when the budget is spent; past that it grows only
/// into room left, so a few large shares cannot get the others refused.
#[derive(Debug)]
pub struct Budget {
    used: AtomicUsize,
    shares: AtomicUsize,
    limit: usize,
}

impl Budget {
    pub fn new(limit: usize) -> Self {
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
        self.limit
    }

    pub fn unused(&self) -> usize {
        self.limit.saturating_sub(self.used())
    }

    /// What a share holding `held` may keep however full the budget is, with `used` spent. A share
    /// holding nothing has none while the budget is overspent, or each share that joins then would
    /// add its part to what the others still hold above theirs.
    fn part(&self, held: usize, used: usize) -> usize {
        if held == 0 && used > self.limit {
            return 0;
        }
        self.limit / self.shares.load(Ordering::Relaxed).max(1)
    }
}

/// One share of a [`Budget`]. What it keeps goes back when it is dropped.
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

    pub fn held(&self) -> usize {
        self.held.load(Ordering::Relaxed)
    }

    /// Changes `current` bytes of what this share keeps to `target`. Growth the room left does not
    /// cover is refused, changing nothing, when it would take the share past its part.
    pub fn resize(&self, current: usize, target: usize) -> bool {
        let budget = &self.budget;
        if target > current {
            let more = target - current;
            let room = budget
                .used
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                    used.checked_add(more).filter(|next| *next <= budget.limit)
                });
            if let Err(used) = room {
                let held = self.held();
                if held.saturating_add(more) > budget.part(held, used) {
                    return false;
                }
                budget.used.fetch_add(more, Ordering::Relaxed);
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

    /// Grows `bytes` to fit `more`, doubling up to `limit`, paid first. False if refused.
    pub fn reserve(&self, bytes: &mut Vec<u8>, more: usize, limit: usize) -> bool {
        let needed = bytes.len() + more;
        let capacity = bytes.capacity();
        if needed <= capacity {
            return true;
        }
        let target = (capacity * 2).min(limit).max(needed);
        if !self.resize(capacity, target) {
            return false;
        }
        if bytes.try_reserve_exact(target - bytes.len()).is_err() {
            self.resize(target, capacity);
            return false;
        }
        debug_assert_eq!(bytes.capacity(), target, "the share paid for other room");
        true
    }

    /// What [`Share::resize`] lets this share grow by now: the room left in the budget, or what is
    /// left of its part, whichever is more.
    pub fn room(&self) -> usize {
        self.room_with(0, 0)
    }

    /// What [`Share::room`] would be with `current` bytes of what this share keeps changed to
    /// `target`.
    pub fn room_with(&self, current: usize, target: usize) -> usize {
        let budget = &self.budget;
        let changed = |bytes: usize| bytes.saturating_sub(current).saturating_add(target);
        let (used, held) = (changed(budget.used()), changed(self.held()));
        let left = budget.limit.saturating_sub(used);
        left.max(budget.part(held, used).saturating_sub(held))
    }

    /// False while the budget is overspent and this share keeps more than its part; its owner then
    /// lets it go. Shares within their part fit the limit together, so they never have to.
    pub fn fits(&self) -> bool {
        let (used, held) = (self.budget.used(), self.held());
        used <= self.budget.limit || held <= self.budget.part(held, used)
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

/// Bytes whose memory a [`Share`] pays for, grown by [`Share::reserve`].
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

    /// `bytes` as they are, paid for by their capacity.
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

    /// Appends `more`, grown by [`Share::reserve`]. False, appending nothing, if refused.
    pub fn extend(&mut self, more: &[u8], limit: usize) -> bool {
        if !self.share.reserve(&mut self.bytes, more.len(), limit) {
            return false;
        }
        self.bytes.extend_from_slice(more);
        true
    }

    /// Drops the first `count` bytes. Their room stays, paid for, for the bytes that come next.
    pub fn consume(&mut self, count: usize) {
        self.bytes.drain(..count);
    }

    /// The bytes, and the share that pays for them until its owner lets it go.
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

/// Changes bytes in place; only `extend` can grow what the share pays for.
impl std::ops::DerefMut for Buffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }
}

/// A value and the share that pays for what it holds.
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

/// Bytes read ahead of a reader, handed to it first. They and the share that pays for them go once
/// they are read.
#[derive(Debug, Default)]
pub struct Replay {
    bytes: Vec<u8>,
    offset: usize,
    _share: Option<Share>,
}

impl Replay {
    pub fn new(bytes: Vec<u8>, share: Option<Share>) -> Self {
        Self {
            bytes,
            offset: 0,
            _share: share,
        }
    }

    /// Copies what is left into `output` and says how much; zero once all of it is read.
    pub fn read(&mut self, output: &mut [u8]) -> usize {
        let left = &self.bytes[self.offset..];
        let count = left.len().min(output.len());
        output[..count].copy_from_slice(&left[..count]);
        self.offset += count;
        if self.offset == self.bytes.len() {
            *self = Self::default();
        }
        count
    }

    pub fn unread(&self) -> &[u8] {
        &self.bytes[self.offset..]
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
