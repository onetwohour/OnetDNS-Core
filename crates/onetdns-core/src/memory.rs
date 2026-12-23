//! The memory this process may use. Budgets for what clients can make the process hold are shares
//! of it, so they follow the machine instead of a fixed figure.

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
            | Self::FirstFrames => 7,
        };
        limit() / 2 / holders
    }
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

    /// What each share may keep however full the budget is.
    fn part(&self) -> usize {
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
                })
                .is_ok();
            if !room {
                if self.held().saturating_add(more) > budget.part() {
                    return false;
                }
                budget.used.fetch_add(more, Ordering::Relaxed);
            }
            self.held.fetch_add(more, Ordering::Relaxed);
        } else {
            let less = current - target;
            debug_assert!(less <= self.held(), "a share gave back more than it kept");
            self.held.fetch_sub(less, Ordering::Relaxed);
            budget.used.fetch_sub(less, Ordering::Relaxed);
        }
        true
    }

    /// False while the budget is overspent and this share keeps more than its part; its owner then
    /// lets it go. Shares within their part fit the limit together, so they never have to.
    pub fn fits(&self) -> bool {
        self.budget.used() <= self.budget.limit || self.held() <= self.budget.part()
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
    use std::sync::Arc;

    use super::{Budget, Share};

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
                    let within = target <= LIMIT / shares.len();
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
            if round % 64 == 0 {
                shares.retain(|(share, _)| share.fits());
                assert!(budget.used() <= LIMIT, "한 번 훑었는데도 예산이 넘쳤다");
            }
        }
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
        ];
        assert!(holders.iter().all(|holder| holder.bytes() > 0));
        assert!(
            holders.iter().map(|holder| holder.bytes()).sum::<usize>() <= super::limit() / 2,
            "외부 입력이 채우는 몫의 합이 운영자 몫을 침범했다"
        );
    }
}
