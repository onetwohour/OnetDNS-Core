use super::*;

use std::time::Duration;

impl Entry {
    /// A copy that came `age` ago.
    pub fn backdated(&self, key: KeyRef<'_>, age: Duration) -> Option<Box<Self>> {
        let mut copy = Self::new(Content {
            kind: self.kind(),
            key,
            wire: self.wire(),
            ede: self.ede(),
            inserted: onetdns_core::test_time::ago(age),
            lifetime_secs: self.lifetime_secs(),
            marks: self.marks().copy(),
        })?;
        copy.head.vouched = AtomicU64::new(self.head.vouched.load(Ordering::Relaxed));
        Some(copy)
    }
}
