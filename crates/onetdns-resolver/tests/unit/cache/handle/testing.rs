use super::*;

impl CacheHandle {
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.cache, &other.cache)
    }

    pub fn remembers_failure(&self, request: &Message) -> bool {
        self.cache.failure(request).is_some_and(|(_, lasts)| lasts)
    }

    pub fn vouch(&self, kept: &ResolveOutcome, tag: u64) {
        let ticket = kept.ticket().expect("캐시에 담긴 답");
        self.cache.find_again(ticket).unwrap().vouch(tag);
    }
}
