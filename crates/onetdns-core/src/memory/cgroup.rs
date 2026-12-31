use std::path::Path;

pub(super) fn limit() -> Option<u64> {
    let groups = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    lowest(&groups, Path::new("/sys/fs/cgroup"))
}

/// `groups` is /proc/self/cgroup: `id:controllers:path`, no controllers in version 2.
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
#[path = "../../tests/unit/memory/cgroup.rs"]
mod tests;
