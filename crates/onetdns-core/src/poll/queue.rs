use std::io::{self, ErrorKind};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use super::{handle, poll_millis, Interest, Pollable, Ready, EVENTS, MAX_WATCHED};
use crate::posix::check;

/// On Linux a socket stays watched while a duplicate of it is open.
pub struct Poller {
    queue: OwnedFd,
}

impl Poller {
    /// `QuotaExceeded` when the host has no room to watch another socket.
    pub fn add(
        &self,
        source: &(impl Pollable + ?Sized),
        interest: Interest,
        tag: u32,
    ) -> io::Result<()> {
        self.enter(handle(source), interest, tag)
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

    /// A signal may end the wait before any is ready.
    pub fn wait(&self, ready: &mut Vec<Ready>, timeout: Option<Duration>) -> io::Result<()> {
        ready.clear();
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; EVENTS];
        let millis = timeout.map_or(-1, poll_millis);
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
            socket: event.u64 as u32 as RawFd,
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

    /// A signal may end the wait before any is ready.
    pub fn wait(&self, ready: &mut Vec<Ready>, timeout: Option<Duration>) -> io::Result<()> {
        ready.clear();
        // SAFETY: all-zero bytes are a valid kevent.
        let mut events: [libc::kevent; EVENTS] = unsafe { std::mem::zeroed() };
        let limit = timeout.map(|timeout| libc::timespec {
            tv_sec: timeout.as_secs() as _,
            tv_nsec: timeout.subsec_nanos() as _,
        });
        // SAFETY: writes at most `EVENTS` entries to `events`, which outlives it, as does `limit`.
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
            socket: event.ident as RawFd,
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

pub fn any_ready<'a>(
    sources: impl IntoIterator<Item = (&'a dyn Pollable, Interest)>,
    timeout: Duration,
) -> io::Result<bool> {
    let mut entries = [libc::pollfd {
        fd: 0,
        events: 0,
        revents: 0,
    }; MAX_WATCHED];
    let mut count = 0;
    for (source, interest) in sources {
        let entry = entries.get_mut(count).ok_or(ErrorKind::InvalidInput)?;
        entry.fd = handle(source);
        entry.events = match interest {
            Interest::Read => libc::POLLIN,
            Interest::Write => libc::POLLOUT,
        };
        count += 1;
    }
    let started = Instant::now();
    let mut millis = poll_millis(timeout);
    loop {
        // SAFETY: the first `count` entries are borrowed for the whole call.
        let ready = unsafe { libc::poll(entries.as_mut_ptr(), count as libc::nfds_t, millis) };
        if ready >= 0 {
            return Ok(ready > 0);
        }
        let error = io::Error::last_os_error();
        if error.kind() != ErrorKind::Interrupted {
            return Err(error);
        }
        millis = poll_millis(timeout.saturating_sub(started.elapsed()));
    }
}

#[derive(Debug, Default)]
pub struct Watch(Option<(RawFd, Interest, u32)>);

impl Watch {
    /// Open the new socket before closing the old, or it can get the same number.
    pub fn follow(
        &mut self,
        poller: &Poller,
        source: &(impl Pollable + ?Sized),
        interest: Interest,
        tag: u32,
    ) -> io::Result<()> {
        let fd = handle(source);
        match self.0 {
            Some(watched) if watched == (fd, interest, tag) => return Ok(()),
            Some((watched, from, _)) if watched == fd => poller.change(fd, from, interest, tag)?,
            _ => poller.add(source, interest, tag)?,
        }
        self.0 = Some((fd, interest, tag));
        Ok(())
    }

    /// The caller passes the socket to show that it is still open.
    pub fn end(&mut self, poller: &Poller, source: &(impl Pollable + ?Sized)) -> io::Result<()> {
        match self.0.take() {
            Some((_, interest, _)) => poller.remove(handle(source), interest),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/poll/queue.rs"]
mod tests;
