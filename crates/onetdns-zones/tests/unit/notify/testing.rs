use super::*;

impl NotifySender {
    pub fn queue_only() -> Self {
        Self {
            queue: Arc::default(),
            targets: Arc::new(onetdns_core::SnapshotCell::new(Arc::new(vec![
                NotifyRuntimeTarget {
                    address: std::net::SocketAddr::from(([192, 0, 2, 1], 53)),
                    tsig_key: None,
                },
            ]))),
        }
    }

    pub fn queued(&self) -> Vec<(String, u32)> {
        let mut queued: Vec<(String, u32)> = self
            .queue
            .lock_recover()
            .jobs
            .values()
            .map(|job| (job.origin.to_ascii_lower(), job.serial))
            .collect();
        queued.sort();
        queued
    }
}
