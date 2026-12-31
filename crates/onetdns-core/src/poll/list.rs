use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::{poll, watch, AsSocket, Entry, Handle, Interest, Ready, FAILED};
use crate::MutexExt;

/// WSAPoll remembers no sockets.
#[derive(Default)]
pub struct Poller(Arc<Mutex<List>>);

/// WSAPoll looks at every entry, so the last takes the place of one that goes.
#[derive(Default)]
struct List {
    entries: Vec<Entry>,
    slots: Vec<Slot>,
}

struct Slot {
    /// Of the entry at the slot's index; those past the entries wait to be used again.
    owner: Owner,
    /// Where the owner numbered by the slot's index is.
    place: usize,
}

#[derive(Clone, Copy)]
struct Owner {
    number: usize,
    tag: u32,
}

impl List {
    fn enter(&mut self, entry: Entry, tag: u32) -> usize {
        let place = self.entries.len();
        self.entries.push(entry);
        if place == self.slots.len() {
            let owner = Owner { number: place, tag };
            self.slots.push(Slot { owner, place });
        }
        let owner = &mut self.slots[place].owner;
        owner.tag = tag;
        owner.number
    }

    fn leave(&mut self, number: usize) {
        let place = self.slots[number].place;
        self.entries.swap_remove(place);
        let last = self.entries.len();
        let moved = self.slots[last].owner;
        self.slots[place].owner = moved;
        self.slots[moved.number].place = place;
        self.slots[last].owner.number = number;
        self.slots[number].place = last;
    }
}

impl Poller {
    pub fn new() -> io::Result<Self> {
        Ok(Self::default())
    }

    pub fn wait(&self, ready: &mut Vec<Ready>, timeout: Option<Duration>) -> io::Result<()> {
        ready.clear();
        let List { entries, slots } = &mut *self.0.lock_recover();
        poll(entries, timeout.unwrap_or(Duration::MAX))?;
        let watched = entries.iter().zip(slots.iter());
        ready.extend(
            watched
                .filter(|(entry, _)| entry.revents & (entry.events | FAILED) != 0)
                .map(|(entry, slot)| Ready {
                    socket: entry.fd as Handle,
                    tag: slot.owner.tag,
                }),
        );
        Ok(())
    }
}

#[derive(Default)]
pub struct Watch(Option<Watched>);

/// Not by its handle, which the OS may give to another before the entry goes.
struct Watched {
    list: Arc<Mutex<List>>,
    owner: usize,
}

impl Watch {
    pub fn follow(
        &mut self,
        poller: &Poller,
        socket: &(impl AsSocket + ?Sized),
        interest: Interest,
        tag: u32,
    ) -> io::Result<()> {
        let entry = watch(socket, interest);
        if let Some(Watched { list, owner }) = &self.0 {
            let list = &mut *list.lock_recover();
            let place = list.slots[*owner].place;
            list.entries[place] = entry;
            list.slots[place].owner.tag = tag;
        } else {
            let owner = poller.0.lock_recover().enter(entry, tag);
            let list = poller.0.clone();
            self.0 = Some(Watched { list, owner });
        }
        Ok(())
    }

    /// The caller passes the socket to show that it is still open.
    pub fn end(&mut self, _: &Poller, _: &(impl AsSocket + ?Sized)) -> io::Result<()> {
        self.0 = None;
        Ok(())
    }
}

impl Drop for Watched {
    fn drop(&mut self) {
        self.list.lock_recover().leave(self.owner);
    }
}
