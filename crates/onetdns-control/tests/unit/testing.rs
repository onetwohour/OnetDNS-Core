use std::alloc::System;
use std::sync::Mutex;

use onetdns_core::test_alloc::Counting;
use onetdns_core::MutexExt;

#[global_allocator]
static ALLOCATOR: Counting<System> = Counting(System);

/// KDF slots are process-wide, so tests that need one take turns.
pub(crate) fn alone_with_kdf<T>(work: impl FnOnce() -> T) -> T {
    static TURN: Mutex<()> = Mutex::new(());
    let _turn = TURN.lock_recover();
    work()
}
