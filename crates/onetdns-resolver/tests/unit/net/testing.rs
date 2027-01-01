use super::*;

use onetdns_core::places::Pool as Rooms;

impl LaneNet<'_> {
    pub fn limit_to(&self, pool: &'static Rooms) {
        self.state.borrow_mut().room = Room::of(pool);
    }

    pub fn held(&self) -> usize {
        self.state.borrow().held
    }

    pub fn recursions(&self) -> Vec<usize> {
        let state = self.state.borrow();
        state
            .recursing
            .iter()
            .map(|running| running.asked)
            .collect()
    }

    pub fn lose_reactors(&self) {
        self.state.borrow_mut().waits.lose_all();
    }

    pub fn is_empty(&self) -> bool {
        let state = self.state.borrow();
        let waits = &state.waits.list;
        waits.is_empty()
            && waits.capacity() <= 8
            && (state.held, state.timers.next_due()) == (0, None)
    }
}
