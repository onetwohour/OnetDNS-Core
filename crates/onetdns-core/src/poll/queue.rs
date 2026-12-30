use std::io::{self, ErrorKind};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

use super::Interest;
use crate::posix::check;

/// Events one wait takes. Each costs its owner a system call of its own, so the wait adds a
/// sixty-fourth to those at most. The rest stay queued, ahead of the ones already reported.
const EVENTS: usize = 64;

/// A socket that is ready, or failed, and the tag it was added with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ready {
    pub fd: RawFd,
    pub tag: u32,
}

/// Waits on sockets the OS remembers, through epoll or kqueue, so quiet ones cost a wait nothing.
/// Each wait reports a socket until it is read or written. Closing a socket takes it out, except on
/// Linux while a duplicate of it stays open.
pub struct Poller {
    queue: OwnedFd,
}

impl Poller {
    /// Fails with `QuotaExceeded` when the host has no room to watch another socket.
    pub fn add(&self, socket: &impl AsRawFd, interest: Interest, tag: u32) -> io::Result<()> {
        self.enter(socket.as_raw_fd(), interest, tag)
            .map_err(|error| match error.kind() {
                ErrorKind::StorageFull | ErrorKind::OutOfMemory => {
                    io::Error::new(ErrorKind::QuotaExceeded, error)
                }
                _ => error,
            })
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl Poller {
    pub fn new() -> io::Result<Self> {
        // SAFETY: the call takes no pointers.
        let queue = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        check(queue)?;
        // SAFETY: the call just opened it, so nothing else owns it.
        let queue = unsafe { OwnedFd::from_raw_fd(queue) };
        Ok(Self { queue })
    }

    fn enter(&self, fd: RawFd, interest: Interest, tag: u32) -> io::Result<()> {
        self.control(libc::EPOLL_CTL_ADD, fd, interest, tag)
    }

    fn change(&self, fd: RawFd, _: Interest, to: Interest, tag: u32) -> io::Result<()> {
        self.control(libc::EPOLL_CTL_MOD, fd, to, tag)
    }

    fn remove(&self, fd: RawFd, interest: Interest) -> io::Result<()> {
        self.control(libc::EPOLL_CTL_DEL, fd, interest, 0)
    }

    fn control(
        &self,
        operation: libc::c_int,
        fd: RawFd,
        interest: Interest,
        tag: u32,
    ) -> io::Result<()> {
        let mut event = libc::epoll_event {
            events: match interest {
                Interest::Read => libc::EPOLLIN,
                Interest::Write => libc::EPOLLOUT,
            } as u32,
            u64: u64::from(tag) << 32 | u64::from(fd as u32),
        };
        // SAFETY: `event` outlives the call, which copies it.
        check(unsafe { libc::epoll_ctl(self.queue.as_raw_fd(), operation, fd, &mut event) })
    }

    /// Replaces `ready` with the sockets that are ready. A signal may end the wait before any is.
    pub fn wait(&self, ready: &mut Vec<Ready>, timeout: Option<Duration>) -> io::Result<()> {
        ready.clear();
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; EVENTS];
        let millis = timeout.map_or(-1, super::poll_millis);
        // SAFETY: the call writes at most `EVENTS` entries to `events`, which outlives it.
        let count = taken(unsafe {
            libc::epoll_wait(
                self.queue.as_raw_fd(),
                events.as_mut_ptr(),
                EVENTS as libc::c_int,
                millis,
            )
        })?;
        ready.extend(events[..count].iter().map(|event| Ready {
            fd: event.u64 as u32 as RawFd,
            tag: (event.u64 >> 32) as u32,
        }));
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
impl Poller {
    pub fn new() -> io::Result<Self> {
        // SAFETY: the call takes no pointers.
        let queue = unsafe { libc::kqueue() };
        check(queue)?;
        // SAFETY: the call just opened it, so nothing else owns it.
        let queue = unsafe { OwnedFd::from_raw_fd(queue) };
        // SAFETY: a live descriptor and no pointers.
        check(unsafe { libc::fcntl(queue.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })?;
        Ok(Self { queue })
    }

    fn enter(&self, fd: RawFd, interest: Interest, tag: u32) -> io::Result<()> {
        self.control(&[filter(fd, interest, libc::EV_ADD as u32, tag)])
    }

    fn change(&self, fd: RawFd, from: Interest, to: Interest, tag: u32) -> io::Result<()> {
        self.control(&[
            filter(fd, from, libc::EV_DELETE as u32, 0),
            filter(fd, to, libc::EV_ADD as u32, tag),
        ])
    }

    fn remove(&self, fd: RawFd, interest: Interest) -> io::Result<()> {
        self.control(&[filter(fd, interest, libc::EV_DELETE as u32, 0)])
    }

    fn control(&self, changes: &[libc::kevent]) -> io::Result<()> {
        // SAFETY: `changes` outlives the call, which has no room for events and so waits for none.
        check(unsafe {
            libc::kevent(
                self.queue.as_raw_fd(),
                changes.as_ptr(),
                changes.len() as _,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        })
    }

    /// Replaces `ready` with the sockets that are ready. A signal may end the wait before any is.
    pub fn wait(&self, ready: &mut Vec<Ready>, timeout: Option<Duration>) -> io::Result<()> {
        ready.clear();
        // SAFETY: all-zero bytes are a valid kevent.
        let mut events: [libc::kevent; EVENTS] = unsafe { std::mem::zeroed() };
        let limit = timeout.map(|timeout| libc::timespec {
            tv_sec: timeout.as_secs() as _,
            tv_nsec: timeout.subsec_nanos() as _,
        });
        // SAFETY: the call writes at most `EVENTS` entries to `events`, which outlives it, as does
        // `limit`.
        let count = taken(unsafe {
            libc::kevent(
                self.queue.as_raw_fd(),
                std::ptr::null(),
                0,
                events.as_mut_ptr(),
                EVENTS as _,
                limit.as_ref().map_or(std::ptr::null(), std::ptr::from_ref),
            )
        })?;
        ready.extend(events[..count].iter().map(|event| Ready {
            fd: event.ident as RawFd,
            tag: event.udata as usize as u32,
        }));
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn filter(fd: RawFd, interest: Interest, flags: u32, tag: u32) -> libc::kevent {
    // SAFETY: all-zero bytes are a valid kevent.
    let mut change: libc::kevent = unsafe { std::mem::zeroed() };
    change.ident = fd as _;
    change.filter = match interest {
        Interest::Read => libc::EVFILT_READ,
        Interest::Write => libc::EVFILT_WRITE,
    } as _;
    change.flags = flags as _;
    change.udata = tag as usize as _;
    change
}

fn taken(count: libc::c_int) -> io::Result<usize> {
    usize::try_from(count).or_else(|_| {
        let error = io::Error::last_os_error();
        match error.kind() {
            ErrorKind::Interrupted => Ok(0),
            _ => Err(error),
        }
    })
}

/// What a poller watches one owner's socket for, kept so the OS is called only when that changes.
#[derive(Debug, Default)]
pub struct Watch(Option<(RawFd, Interest)>);

impl Watch {
    /// A socket that replaces another must open before that one closes, or it can get the same
    /// number and pass for it.
    pub fn follow(
        &mut self,
        poller: &Poller,
        socket: &impl AsRawFd,
        interest: Interest,
        tag: u32,
    ) -> io::Result<()> {
        let fd = socket.as_raw_fd();
        match self.0 {
            Some(watched) if watched == (fd, interest) => return Ok(()),
            Some((watched, from)) if watched == fd => poller.change(fd, from, interest, tag)?,
            _ => poller.add(socket, interest, tag)?,
        }
        self.0 = Some((fd, interest));
        Ok(())
    }

    /// Takes out a socket that stays open. The caller passes it to show that it still is.
    pub fn end(&mut self, poller: &Poller, socket: &impl AsRawFd) -> io::Result<()> {
        match self.0.take() {
            Some((_, interest)) => poller.remove(socket.as_raw_fd(), interest),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/poll/queue.rs"]
mod tests;
