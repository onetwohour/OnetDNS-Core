//! Places handed out up to a limit, one for each thing of a kind the process holds, such as an
//! open socket or a running thread. A holder gives its place back by dropping it.

use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug, Default)]
pub struct Places(AtomicUsize);

impl Places {
    pub const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    /// None while `limit` places are held.
    pub fn take(&self, limit: usize) -> Option<Place<'_>> {
        self.0
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                (held < limit).then_some(held + 1)
            })
            .ok()
            .map(|_| Place(self))
    }
}

#[must_use]
#[derive(Debug)]
pub struct Place<'a>(&'a Places);

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let Places(held) = self.0;
        held.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_run_out_at_the_limit_and_come_back_when_dropped() {
        let places = Places::new();
        let first = places.take(2).expect("빈 자리를 받지 못했습니다");
        let _second = places.take(2).expect("두 번째 자리를 받지 못했습니다");
        assert!(places.take(2).is_none(), "한도를 넘겨 자리를 내줬습니다");

        drop(first);
        assert!(
            places.take(2).is_some(),
            "돌려준 자리를 다시 쓰지 못했습니다"
        );
    }
}
