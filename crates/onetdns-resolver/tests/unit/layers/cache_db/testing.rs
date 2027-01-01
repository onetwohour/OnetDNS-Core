use super::*;

impl CacheDbLayer {
    pub fn wait_for_writes(&self) {
        self.redis.wait_for_writes();
    }

    pub fn anchors(&self) -> Option<&TrustAnchors> {
        self.anchors.as_ref()
    }
}
