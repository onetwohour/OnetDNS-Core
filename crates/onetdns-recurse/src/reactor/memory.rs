use onetdns_core::places::Room;
use onetdns_core::quota::{EXCHANGES, EXCHANGE_BYTES, EXCHANGE_HEAP};

pub(super) struct Memory {
    pub(super) room: Room,
    pub(super) bytes: usize,
}

impl Memory {
    pub(super) fn new() -> Self {
        Self {
            room: Room::of(&EXCHANGES),
            bytes: 0,
        }
    }

    pub(super) fn recount(&mut self, counted: &mut usize, held: usize) {
        self.bytes = self.bytes - *counted + held;
        *counted = held;
    }

    pub(super) fn fits(&self, queries: usize) -> bool {
        self.room.fits(self.unpaid(queries))
    }

    pub(super) fn shrink(&self, queries: usize) {
        self.room.shrink(self.unpaid(queries));
    }

    fn unpaid(&self, queries: usize) -> usize {
        let unpaid = self.bytes.saturating_sub(queries * EXCHANGE_HEAP);
        unpaid.div_ceil(EXCHANGE_BYTES)
    }
}
