use std::cell::Cell;

use crate::server::MAX_DNS_MESSAGE;

pub fn lend<T>(with: impl FnOnce(&mut Vec<u8>) -> T) -> T {
    thread_local! {
        static BYTES: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
    }
    let mut bytes = BYTES.take();
    let result = with(&mut bytes);
    if bytes.capacity() <= MAX_DNS_MESSAGE {
        BYTES.set(bytes);
    }
    result
}

#[cfg(test)]
#[path = "../tests/unit/scratch.rs"]
mod tests;
