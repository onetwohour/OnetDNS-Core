use super::*;

use std::time::Duration;

impl CacheLayer {
    pub fn resolving(&self) -> usize {
        self.flights.in_flight()
    }

    pub fn followed(&self) -> bool {
        self.flights.is_followed(|_| true)
    }

    pub fn lead(&self, request: &Message) -> Lead<'static> {
        let key = RequestKey::from_request(request).unwrap();
        let (_, leader) = self.flights.follow(self.cache.hashed(key), Instant::now());
        Lead {
            epoch: self.cache.epoch(),
            leader: leader.expect("아직 아무도 묻지 않은 이름"),
        }
    }

    pub fn backdate(&self, request: &Message, age: Duration) {
        self.cache.cache.backdate(request, age);
    }
}
