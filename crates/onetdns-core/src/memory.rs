//! The memory this process may use. Budgets for what clients can make the process hold are shares
//! of it, so they follow the machine instead of a fixed figure.

use std::sync::OnceLock;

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
            | Self::SharedCacheWrites => 6,
        };
        limit() / 2 / holders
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
        ];
        assert!(holders.iter().all(|holder| holder.bytes() > 0));
        assert!(
            holders.iter().map(|holder| holder.bytes()).sum::<usize>() <= super::limit() / 2,
            "외부 입력이 채우는 몫의 합이 운영자 몫을 침범했다"
        );
    }
}
