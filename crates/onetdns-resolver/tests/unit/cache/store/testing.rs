use super::*;

use std::time::Duration;

use crate::cache::key::{FlightKey, NormalizedRequestKey};

impl NativeCache {
    pub(crate) fn due(&self, request: &Message) -> u32 {
        let key = NormalizedRequestKey::from_request(request).unwrap();
        let entry = self.find(self.hashed(key.as_slice())).unwrap();
        entry.marks().due()
    }

    pub(crate) fn outcome(&self, request: &Message) -> Option<ResolveOutcome> {
        let key = NormalizedRequestKey::from_request(request)?;
        match self.look(Asked::now(self.hashed(key.as_slice()), request))? {
            Stored::Hit(outcome) | Stored::Due(outcome) => Some(outcome),
            Stored::Overdue => None,
        }
    }

    /// How long it is remembered in all, and whether it still is.
    pub fn failure(&self, request: &Message) -> Option<(Duration, bool)> {
        let key = FlightKey::from_request(request).unwrap();
        let entry = self.find(self.hashed(key.as_slice()))?;
        let lasts = !entry.is_expired_at(entry.age(Uptime::now()));
        let ttl = Duration::from_secs(entry.lifetime_secs().into());
        entry.is_failure().then_some((ttl, lasts))
    }

    pub fn backdate(&self, request: &Message, age: Duration) {
        let key = FlightKey::from_request(request).unwrap();
        let key = self.hashed(key.as_slice());
        let old = |old: Option<&Entry>| old.expect("넣어 둔 답").backdated(key, age);
        let kept = self.table.put(key, Uptime::now(), old, |_| u64::MAX);
        kept.expect("같은 크기의 항목");
    }
}
