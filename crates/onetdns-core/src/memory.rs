//! The memory this process may use. Budgets for what clients can make the process hold are shares
//! of it, so they follow the machine instead of a fixed figure.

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
    /// DoQ and DoH3 connections.
    QuicConnections,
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
    /// First frames of encrypted TCP connections, read before a thread takes the connection.
    FirstFrames,
    /// Management API requests, from their first byte until they are answered.
    ControlRequests,
    /// DoH requests over TCP, from their first byte until their answers are sent.
    DohRequests,
    /// HTTP responses to this server's own requests, from their first byte until they are taken.
    UpstreamResponses,
    /// What is kept about authoritative servers between queries: which answer over encryption,
    /// tickets to resume with them, and which leave reused connections unanswered.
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

impl Holder {
    /// Bytes this holder may keep.
    pub fn bytes(self) -> usize {
        // Naming every holder makes a new one fail to compile until it is counted here.
        let holders = match self {
            Self::QuicConnections
            | Self::RecursionCaches
            | Self::ForwardChains
            | Self::DnscryptKeys
            | Self::ExtraWorkers
            | Self::SharedCacheWrites
            | Self::FirstFrames
            | Self::ControlRequests
            | Self::DohRequests
            | Self::UpstreamResponses
            | Self::AuthorityServers
            | Self::HandshakeMessages
            | Self::QueryLogWrites
            | Self::RateLimitBuckets
            | Self::DhcpLeases
            | Self::TsigSignatures => 16,
        };
        limit() / 2 / holders
    }
}

/// The budget of [`Holder::UpstreamResponses`], which the HTTP clients of several crates share.
pub fn upstream_responses() -> &'static Arc<Budget> {
    static BUDGET: OnceLock<Arc<Budget>> = OnceLock::new();
    BUDGET.get_or_init(|| Arc::new(Budget::new(Holder::UpstreamResponses.bytes())))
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

    pub fn into_unread(mut self) -> Vec<u8> {
        self.bytes.drain(..self.offset);
        self.bytes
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

/// Memory limits of the cgroups that hold this process.
#[cfg(target_os = "linux")]
mod cgroup {
    use std::path::Path;

    pub(super) fn limit() -> Option<u64> {
        let groups = std::fs::read_to_string("/proc/self/cgroup").ok()?;
        lowest(&groups, Path::new("/sys/fs/cgroup"))
    }

    /// The lowest limit on the process's cgroups and those above them, which hold it too. `groups`
    /// lists one `id:controllers:path` a line, as /proc/self/cgroup does; version 2 names no
    /// controllers. `mounts` is where the hierarchies are mounted.
    fn lowest(groups: &str, mounts: &Path) -> Option<u64> {
        groups
            .lines()
            .filter_map(|line| {
                let mut fields = line.splitn(3, ':');
                let (_, controllers, path) = (fields.next()?, fields.next()?, fields.next()?);
                let (root, file) = if controllers.is_empty() {
                    (mounts.to_path_buf(), "memory.max")
                } else if controllers.split(',').any(|name| name == "memory") {
                    (mounts.join("memory"), "memory.limit_in_bytes")
                } else {
                    return None;
                };
                let group = root.join(path.trim_start_matches('/'));
                // Version 2 writes `max` for no limit, which does not parse.
                group
                    .ancestors()
                    .take_while(|dir| dir.starts_with(&root))
                    .filter_map(|dir| std::fs::read_to_string(dir.join(file)).ok())
                    .filter_map(|text| text.trim().parse().ok())
                    .min()
            })
            .min()
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::test_scratch::ScratchDir;

        #[test]
        fn the_lowest_limit_on_the_way_up_holds() {
            let mounts = ScratchDir::new();
            let limit = |dir: &str, file: &str, text: &str| {
                let dir = mounts.join(dir);
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(dir.join(file), text).unwrap();
            };
            limit("a", "memory.max", "4096\n");
            limit("a/b", "memory.max", "max\n");
            limit("a/b/c", "memory.max", "8192\n");
            limit("memory/v1", "memory.limit_in_bytes", "2048\n");

            assert_eq!(
                lowest("0::/a/b/c\n", &mounts),
                Some(4096),
                "위 그룹의 한도도 이 프로세스를 묶는다"
            );
            assert_eq!(
                lowest("0::/a/b\n", &mounts),
                Some(4096),
                "max 는 한도가 아니다"
            );
            assert_eq!(
                lowest("9:memory,blkio:/v1\n0::/a\n", &mounts),
                Some(2048),
                "버전 1 메모리 그룹도 읽는다"
            );
            assert_eq!(
                lowest("3:cpu,cpuacct:/a\n0::/elsewhere\n", &mounts),
                None,
                "메모리 컨트롤러가 없거나 한도가 없는 그룹은 묶지 않는다"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Arc;

    use super::{extend_within, queue_room, Budget, Buffer, Replay, Share};

    #[test]
    /// Bytes appended one at a time grow a buffer by doubling, never past the end it is meant for
    /// while they fit there, and by doubling again past it.
    fn appended_buffers_stop_at_their_end() {
        for end in [1, 100, 65_537] {
            let mut buf = Vec::new();
            let mut grown = 0;
            for _ in 0..end + 1_000 {
                let room = buf.capacity();
                extend_within(&mut buf, &[0x5a], end);
                grown += usize::from(buf.capacity() != room);
                if buf.len() <= end {
                    assert!(
                        buf.capacity() <= end,
                        "끝 {end}을 넘어 {}칸을 잡았습니다",
                        buf.capacity()
                    );
                }
            }
            let bound = 2 * (end + 1_000).ilog2() as usize + 2;
            assert!(grown <= bound, "끝 {end}까지 {grown}번 늘었습니다");
        }
        let mut whole_but_one = vec![0; 65_536];
        extend_within(&mut whole_but_one, &[0], 65_537);
        assert_eq!(whole_but_one.capacity(), 65_537);
    }

    #[test]
    /// However high the peak a queue drains from, it keeps four slots per entry, or eight with
    /// fewer than two, and one that empties after every push never reallocates.
    fn drained_queues_keep_no_more_than_counted() {
        let shrink = |queue: &mut VecDeque<u64>| {
            if let Some(room) = queue_room(queue.len(), queue.capacity()) {
                queue.shrink_to(room);
            }
        };
        let mut queue = VecDeque::new();
        for peak in [3, 1_000, 4_097] {
            queue.extend(0..peak);
            while queue.pop_front().is_some() {
                shrink(&mut queue);
                let (len, slots) = (queue.len(), queue.capacity());
                assert!(
                    slots <= 4 * len.max(2),
                    "{peak}개에서 빠지던 큐가 항목 {len}개에 칸 {slots}개를 쥐었습니다"
                );
            }
        }
        let room = queue.capacity();
        for job in 0..1_000 {
            queue.push_back(job);
            let pushed = queue.capacity();
            queue.pop_front();
            shrink(&mut queue);
            assert_eq!(
                (pushed, queue.capacity()),
                (room, room),
                "일마다 비는 큐가 다시 할당했습니다"
            );
        }
    }

    #[test]
    /// Replayed bytes come out in order across reads, and their share goes once the last is read.
    fn a_replay_lets_its_share_go_once_read() {
        let budget = Arc::new(Budget::new(100));
        let share = Share::new(budget.clone());
        assert!(share.resize(0, 10));
        let mut replay = Replay::new(b"abcdef".to_vec(), Some(share));
        let mut output = [0; 4];
        assert_eq!(replay.read(&mut output), 4);
        assert_eq!(&output, b"abcd");
        assert_eq!(replay.unread(), b"ef");
        assert_eq!(budget.used(), 10, "다 읽기 전에 몫을 놓았습니다");
        assert_eq!(replay.read(&mut output), 2);
        assert_eq!(budget.used(), 0, "다 읽은 뒤에도 몫을 쥐고 있습니다");
        assert_eq!(replay.read(&mut output), 0);
    }

    #[test]
    /// Bytes arriving one at a time move the buffer a logarithmic number of times, not once each.
    /// The buffer stops doubling at its limit, the share pays for what it holds, and the payment
    /// goes back with the share.
    fn a_buffer_doubles_up_to_its_limit() {
        const LIMIT: usize = 100_000;
        let budget = Arc::new(Budget::new(LIMIT));
        let mut buffer = Buffer::new(Share::new(budget.clone()));
        let mut moves = 0;
        while buffer.len() < LIMIT {
            let capacity = buffer.bytes.capacity();
            assert!(buffer.extend(&[0], LIMIT));
            moves += usize::from(buffer.bytes.capacity() != capacity);
        }
        assert!(
            moves <= LIMIT.next_power_of_two().ilog2() as usize + 1,
            "버퍼를 {moves}번 옮겼습니다"
        );
        assert_eq!(
            buffer.bytes.capacity(),
            LIMIT,
            "한도를 넘어 두 배로 자랐습니다"
        );
        assert_eq!(budget.used(), LIMIT);
        let (bytes, share) = buffer.into_parts();
        assert_eq!(bytes.len(), LIMIT);
        drop(share);
        assert_eq!(budget.used(), 0, "몫이 치른 것을 돌려주지 않았습니다");
    }

    #[test]
    /// A buffer whose share may not grow keeps what it had.
    fn a_refused_buffer_appends_nothing() {
        let budget = Arc::new(Budget::new(100));
        let other = Share::new(budget.clone());
        assert!(other.resize(0, 100));
        let mut buffer = Buffer::new(Share::new(budget.clone()));
        assert!(buffer.extend(&[1; 40], 1000), "몫 안의 증가를 거절했습니다");
        assert!(
            !buffer.extend(&[2; 20], 1000),
            "찬 예산에서 몫을 넘는 증가를 내줬습니다"
        );
        assert_eq!(&*buffer, &[1; 40]);
        assert_eq!(buffer.share().held(), 40);
    }

    #[test]
    fn an_adopted_buffer_pays_for_its_capacity() {
        let budget = Arc::new(Budget::new(100));
        let mut bytes = Vec::with_capacity(60);
        bytes.extend_from_slice(&[1; 10]);
        let buffer = Buffer::adopt(Share::new(budget.clone()), bytes).unwrap();
        assert_eq!(&*buffer, &[1; 10]);
        assert_eq!(buffer.share().held(), buffer.into_parts().0.capacity());
        assert_eq!(budget.used(), 0, "버린 버퍼의 몫이 남았습니다");

        let other = Share::new(budget.clone());
        assert!(other.resize(0, 100));
        let refused = Buffer::adopt(Share::new(budget.clone()), vec![2; 60]).unwrap_err();
        assert_eq!(refused, [2; 60]);
        assert_eq!(budget.used(), 100);
    }

    #[test]
    /// Room the share pays for but the allocator refuses is given back to the budget.
    fn room_the_allocator_refuses_is_not_paid_for() {
        let budget = Arc::new(Budget::new(usize::MAX));
        let share = Share::new(budget.clone());
        let mut bytes = vec![0u8; 8];
        assert!(!share.reserve(&mut bytes, isize::MAX as usize, usize::MAX));
        assert_eq!(bytes.capacity(), 8);
        assert_eq!(share.held(), 0, "할당기가 거절한 자리의 몫을 쥐고 있습니다");
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn a_share_past_the_room_left_grows_only_within_its_part() {
        let budget = Arc::new(Budget::new(100));
        let large = Share::new(budget.clone());
        assert!(large.resize(0, 80));
        let small = Share::new(budget.clone());
        assert!(small.resize(0, 20), "남은 자리에서 자라지 못했다");
        assert!(
            small.resize(20, 50),
            "찬 예산에서 몫(한도를 몫 수로 나눈 값)까지 자라지 못했다"
        );
        assert!(
            !small.resize(50, 51),
            "몫을 넘는 만큼을 남은 자리 없이 내줬다"
        );
        assert_eq!(small.held(), 50, "거절한 증가가 쥔 양을 바꿨다");
        assert!(budget.used() > budget.limit());
        assert!(
            !large.fits(),
            "넘친 예산에서 몫보다 많이 쥔 몫을 놓게 하지 않았다"
        );
        assert!(small.fits());
        drop(large);
        assert_eq!(budget.used(), 50);
        drop(small);
        assert_eq!(
            budget.used(),
            0,
            "drop 한 몫이 쥔 것을 모두 돌려주지 않았다"
        );
    }

    #[test]
    /// The room is the budget's while it has some, then what is left of the share's part, and none
    /// for a share above its part of a spent budget.
    fn a_share_grows_by_its_room_and_no_more() {
        let budget = Arc::new(Budget::new(1000));
        let first = Share::new(budget.clone());
        let second = Share::new(budget.clone());
        for (share, room) in [(&first, 1000), (&second, 500), (&first, 0)] {
            let held = share.held();
            assert_eq!(share.room(), room);
            assert!(
                !share.resize(held, held + room + 1),
                "남은 자리보다 더 자랐습니다"
            );
            assert!(
                share.resize(held, held + room),
                "남은 자리만큼 자라지 못했습니다"
            );
        }
    }

    #[test]
    /// The room a share would have once part of what it keeps changed is the room it has after,
    /// also when it shrinks while the budget is overspent and it keeps more than its part.
    fn a_share_knows_its_room_before_it_resizes() {
        let budget = Arc::new(Budget::new(1000));
        let first = Share::new(budget.clone());
        let second = Share::new(budget.clone());
        assert!(first.resize(0, 100));
        for (share, current, target) in [
            (&first, 0, 800),
            (&second, 0, 400),
            (&first, 800, 450),
            (&second, 400, 450),
            (&first, 450, 300),
        ] {
            let room = share.room_with(current, target);
            assert!(share.resize(current, target));
            assert_eq!(
                share.room(),
                room,
                "{current} 바이트를 {target} 바이트로 바꾼 뒤의 자리를 미리 틀리게 셌습니다"
            );
        }
    }

    #[test]
    /// A sweep over every share is what the QUIC listener timer and the encrypted TCP accept loop
    /// do.
    fn a_share_within_its_part_stays_and_one_sweep_ends_an_overspend() {
        const LIMIT: usize = 1 << 16;
        let budget = Arc::new(Budget::new(LIMIT));
        let mut shares: Vec<(Share, usize)> = Vec::new();
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        for round in 0..20_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let pick = (state >> 32) as usize;
            match state % 4 {
                0 => shares.push((Share::new(budget.clone()), 0)),
                1 if !shares.is_empty() => {
                    shares.swap_remove(pick % shares.len());
                }
                _ if !shares.is_empty() => {
                    let i = pick % shares.len();
                    let target = (state >> 16) as usize % (LIMIT / 2);
                    let within = target <= LIMIT / shares.len()
                        && (shares[i].1 > 0 || budget.used() <= LIMIT);
                    let (share, held) = &mut shares[i];
                    let kept = share.resize(*held, target) && share.fits();
                    if kept {
                        *held = target;
                    } else {
                        assert!(!within, "몫 안에서 자라는 몫을 거절했다");
                        shares.swap_remove(i);
                    }
                }
                _ => {}
            }
            let held: usize = shares.iter().map(|(_, held)| held).sum();
            assert_eq!(budget.used(), held);
            assert!(budget.used() <= 2 * LIMIT, "넘친 양이 한도를 넘었다");
            if round % 64 == 0 {
                shares.retain(|(share, _)| share.fits());
                assert!(budget.used() <= LIMIT, "한 번 훑었는데도 예산이 넘쳤다");
            }
        }
    }

    #[test]
    /// Shares joining one after another while the budget is overspent would each add their part to
    /// what the others still hold above theirs, by the harmonic series.
    fn a_share_holding_nothing_waits_out_an_overspend() {
        const LIMIT: usize = 1000;
        let budget = Arc::new(Budget::new(LIMIT));
        let large = Share::new(budget.clone());
        assert!(large.resize(0, 990));
        let small = Share::new(budget.clone());
        assert!(small.resize(0, 10));
        let first = Share::new(budget.clone());
        assert!(
            first.resize(0, LIMIT / 3),
            "찬 예산에서 새 몫이 제 몫을 받지 못했다"
        );
        assert!(budget.used() > LIMIT);
        let late = Share::new(budget.clone());
        assert_eq!(late.room(), 0, "넘친 예산에서 빈 몫의 자리를 셌다");
        assert!(!late.resize(0, 1), "넘친 예산에서 빈 몫이 자랐다");
        drop(late);
        assert!(
            small.resize(10, LIMIT / 3),
            "넘치기 전부터 쥐던 몫이 제 몫까지 자라지 못했다"
        );
        assert!(!large.fits());
        drop(large);
        let after = Share::new(budget.clone());
        assert!(
            after.resize(0, LIMIT / 4),
            "넘친 상태가 끝났는데 새 몫이 자라지 못했다"
        );
        drop(first);
    }

    #[test]
    fn the_limit_is_known_and_no_more_than_physical_memory() {
        let physical = super::physical().expect("이 시스템의 물리 메모리를 읽지 못했다");
        let limit = super::limit();
        assert!(limit > 0 && limit as u64 <= physical);
    }

    #[test]
    fn the_holders_together_keep_at_most_half() {
        use super::Holder::*;
        let holders = [
            QuicConnections,
            RecursionCaches,
            ForwardChains,
            DnscryptKeys,
            ExtraWorkers,
            SharedCacheWrites,
            FirstFrames,
            ControlRequests,
            DohRequests,
            UpstreamResponses,
            AuthorityServers,
            HandshakeMessages,
            QueryLogWrites,
            RateLimitBuckets,
            DhcpLeases,
            TsigSignatures,
        ];
        assert!(holders.iter().all(|holder| holder.bytes() > 0));
        assert!(
            holders.iter().map(|holder| holder.bytes()).sum::<usize>() <= super::limit() / 2,
            "외부 입력이 채우는 몫의 합이 운영자 몫을 침범했다"
        );
    }
}
