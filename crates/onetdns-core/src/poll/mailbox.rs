use std::io;
use std::sync::Mutex;

use super::Waker;
use crate::memory::shrink;
use crate::MutexExt;

pub struct Mailbox<T> {
    waker: Waker,
    posted: Mutex<Vec<T>>,
}

impl<T> Mailbox<T> {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            waker: Waker::new()?,
            posted: Mutex::default(),
        })
    }

    pub fn waker(&self) -> &Waker {
        &self.waker
    }

    pub fn post(&self, item: T) {
        let mut posted = self.posted.lock_recover();
        posted.push(item);
        let first = posted.len() == 1;
        drop(posted);
        if first {
            self.waker.wake();
        }
    }

    pub fn collect(&self, into: &mut Vec<T>) {
        self.waker.clear();
        let mut posted = self.posted.lock_recover();
        into.append(&mut posted);
        shrink(&mut posted);
    }
}

#[cfg(test)]
#[path = "../../tests/unit/poll/mailbox.rs"]
mod tests;
