use std::cell::RefCell;
use std::io;
use std::rc::Rc;
use std::time::Duration;

use super::{entry, handle, poll, AsSocket, Entry, Handle, Interest, Ready, FAILED};

/// Waits on sockets it lists to the OS at each wait, as WSAPoll remembers none. Each wait reports a
/// socket until it is read or written.
#[derive(Default)]
pub struct Poller(Rc<RefCell<List>>);

#[derive(Default)]
struct List {
    entries: Vec<Entry>,
    /// Of the entry at the same place.
    tags: Vec<u32>,
}

impl List {
    fn find(&self, socket: Handle) -> Option<usize> {
        self.entries
            .iter()
            .position(|entry| entry.fd == socket as usize)
    }
}

impl Poller {
    pub fn new() -> io::Result<Self> {
        Ok(Self::default())
    }

    /// Replaces `ready` with the sockets that are ready.
    pub fn wait(&self, ready: &mut Vec<Ready>, timeout: Option<Duration>) -> io::Result<()> {
        ready.clear();
        let List { entries, tags } = &mut *self.0.borrow_mut();
        poll(entries, timeout.unwrap_or(Duration::MAX))?;
        let watched = entries.iter().zip(tags.iter());
        ready.extend(
            watched
                .filter(|(entry, _)| entry.revents & (entry.events | FAILED) != 0)
                .map(|(entry, &tag)| Ready {
                    socket: entry.fd as Handle,
                    tag,
                }),
        );
        Ok(())
    }
}

/// What a poller watches one owner's socket for, until it drops: once the socket closes, the OS may
/// give its number to another.
#[derive(Default)]
pub struct Watch(Option<Watched>);

struct Watched {
    list: Rc<RefCell<List>>,
    socket: Handle,
}

impl Watch {
    /// A socket that replaces another must open before that one closes, or it can get the same
    /// number and pass for it.
    pub fn follow(
        &mut self,
        poller: &Poller,
        socket: &(impl AsSocket + ?Sized),
        interest: Interest,
        tag: u32,
    ) -> io::Result<()> {
        let socket = handle(socket);
        if self.0.as_ref().is_none_or(|now| now.socket != socket) {
            self.0 = Some(Watched {
                list: poller.0.clone(),
                socket,
            });
        }
        let mut list = poller.0.borrow_mut();
        let entry = entry(socket, interest);
        match list.find(socket) {
            Some(at) => {
                list.entries[at] = entry;
                list.tags[at] = tag;
            }
            None => {
                list.entries.push(entry);
                list.tags.push(tag);
            }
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
        let mut list = self.list.borrow_mut();
        if let Some(at) = list.find(self.socket) {
            list.entries.swap_remove(at);
            list.tags.swap_remove(at);
        }
    }
}
