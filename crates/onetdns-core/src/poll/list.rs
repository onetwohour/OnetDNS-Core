use std::cell::{Cell, RefCell};
use std::io;
use std::rc::Rc;
use std::time::Duration;

use super::{poll, watch, AsSocket, Entry, Handle, Interest, Ready, FAILED};

/// Waits on sockets it lists to the OS at each wait, as WSAPoll remembers none. Each wait reports a
/// socket until it is read or written.
#[derive(Default)]
pub struct Poller(Rc<RefCell<List>>);

#[derive(Default)]
struct List {
    entries: Vec<Entry>,
    /// Of the entry at the same place.
    owners: Vec<Rc<Owner>>,
}

/// Knows its entry by place: the OS may give the number of a closed socket to another before the
/// entry goes.
struct Owner {
    place: Cell<usize>,
    tag: Cell<u32>,
}

impl Poller {
    pub fn new() -> io::Result<Self> {
        Ok(Self::default())
    }

    /// Replaces `ready` with the sockets that are ready.
    pub fn wait(&self, ready: &mut Vec<Ready>, timeout: Option<Duration>) -> io::Result<()> {
        ready.clear();
        let List { entries, owners } = &mut *self.0.borrow_mut();
        poll(entries, timeout.unwrap_or(Duration::MAX))?;
        let watched = entries.iter().zip(owners.iter());
        ready.extend(
            watched
                .filter(|(entry, _)| entry.revents & (entry.events | FAILED) != 0)
                .map(|(entry, owner)| Ready {
                    socket: entry.fd as Handle,
                    tag: owner.tag.get(),
                }),
        );
        Ok(())
    }
}

/// What a poller watches one owner's socket for, until it drops.
#[derive(Default)]
pub struct Watch(Option<Watched>);

struct Watched {
    list: Rc<RefCell<List>>,
    owner: Rc<Owner>,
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
            owner.tag.set(tag);
            list.borrow_mut().entries[owner.place.get()] = entry;
            return Ok(());
        }
        let List { entries, owners } = &mut *poller.0.borrow_mut();
        let owner = Rc::new(Owner {
            place: Cell::new(entries.len()),
            tag: Cell::new(tag),
        });
        entries.push(entry);
        owners.push(owner.clone());
        self.0 = Some(Watched {
            list: poller.0.clone(),
            owner,
        });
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
        let List { entries, owners } = &mut *self.list.borrow_mut();
        let place = self.owner.place.get();
        entries.swap_remove(place);
        owners.swap_remove(place);
        if let Some(moved) = owners.get(place) {
            moved.place.set(place);
        }
    }
}
