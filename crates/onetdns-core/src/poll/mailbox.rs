use std::io;
use std::sync::Mutex;

use super::{AsSocket, Waker};
use crate::memory::shrink;
use crate::MutexExt;

pub struct Mailbox {
    waker: Waker,
    tickets: Mutex<Vec<u64>>,
}

impl Mailbox {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            waker: Waker::new()?,
            tickets: Mutex::default(),
        })
    }

    pub fn socket(&self) -> &impl AsSocket {
        self.waker.socket()
    }

    pub fn post(&self, ticket: u64) {
        let mut tickets = self.tickets.lock_recover();
        tickets.push(ticket);
        let first = tickets.len() == 1;
        drop(tickets);
        if first {
            self.waker.wake();
        }
    }

    pub fn collect(&self, into: &mut Vec<u64>) {
        self.waker.clear();
        let mut tickets = self.tickets.lock_recover();
        into.append(&mut tickets);
        shrink(&mut tickets);
    }
}

#[cfg(test)]
#[path = "../../tests/unit/poll/mailbox.rs"]
mod tests;
