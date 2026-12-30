use std::cell::RefCell;
use std::io;
use std::rc::Rc;
use std::time::Duration;

use super::{poll, watch, AsSocket, Entry, Handle, Interest, Ready, FAILED};

/// Waits on sockets it lists to the OS at each wait, as WSAPoll remembers none. Each wait reports a
/// socket until it is read or written.
#[derive(Default)]
pub struct Poller(Rc<RefCell<List>>);

/// WSAPoll looks at every entry, so one that goes leaves no hole: the last takes its place.
#[derive(Default)]
struct List {
    entries: Vec<Entry>,
    slots: Vec<Slot>,
}

struct Slot {
    /// Of the entry at the slot's index. Those past the entries wait to be used again.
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
    /// Returns the number of the entry's owner.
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

    /// Replaces `ready` with the sockets that are ready.
    pub fn wait(&self, ready: &mut Vec<Ready>, timeout: Option<Duration>) -> io::Result<()> {
        ready.clear();
        let List { entries, slots } = &mut *self.0.borrow_mut();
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

/// What a poller watches one owner's socket for, until it drops.
#[derive(Default)]
pub struct Watch(Option<Watched>);

/// Not known by its socket's number, which the OS may give to another before the entry goes.
struct Watched {
    list: Rc<RefCell<List>>,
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
            let list = &mut *list.borrow_mut();
            let place = list.slots[*owner].place;
            list.entries[place] = entry;
            list.slots[place].owner.tag = tag;
        } else {
            let owner = poller.0.borrow_mut().enter(entry, tag);
            let list = poller.0.clone();
            self.0 = Some(Watched { list, owner });
        }
        Ok(())
    }

    /// Takes out a socket that stays open. The caller passes it to show that it still is.
    pub fn end(&mut self, _: &Poller, _: &(impl AsSocket + ?Sized)) -> io::Result<()> {
        self.0 = None;
        Ok(())
    }
}

impl Drop for Watched {
    fn drop(&mut self) {
        self.list.borrow_mut().leave(self.owner);
    }
}
