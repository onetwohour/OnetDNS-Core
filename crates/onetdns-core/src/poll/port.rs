use std::cell::UnsafeCell;
use std::collections::VecDeque;
use std::ffi::c_void;
use std::fs::File;
use std::io::{self, ErrorKind};
use std::os::windows::io::{
    AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle, RawHandle,
};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::afd::{self, Request};
use super::{poll_millis, Handle, Interest, Pollable, Ready, Target, EVENTS, INFINITE};
use crate::{winsock, MutexExt};

const INVALID_HANDLE_VALUE: RawHandle = -1isize as RawHandle;
const ERROR_INVALID_HANDLE: i32 = 6;
const SKIP_PORT_ON_SUCCESS: u8 = 1;
const SKIP_SET_EVENT: u8 = 2;
const WAIT_PACKET_MODIFY: u32 = 1;

/// A cancel looks through every request of its device.
const GROUP: usize = 32;

pub struct Poller(Arc<Mutex<Port>>);

struct Port {
    queue: OwnedHandle,
    groups: Vec<Group>,
    slots: Vec<Slot>,
    free: Vec<usize>,
    due: VecDeque<usize>,
    packets: [Packet; EVENTS],
}

struct Group {
    device: File,
    requests: Box<[UnsafeCell<Request<1>>; GROUP]>,
}

struct Slot {
    watched: Option<Watched>,
    turn: Turn,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Turn {
    Idle,
    Due,
    Pending,
}

struct Watched {
    source: Source,
    interest: Interest,
    tag: u32,
}

enum Source {
    Socket {
        number: Handle,
        base: usize,
    },
    /// Closing `packet` also takes it back out of the queue.
    Waker {
        event: usize,
        packet: OwnedHandle,
    },
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Packet {
    group: usize,
    request: usize,
    status: usize,
    written: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    safe fn CreateIoCompletionPort(
        file: RawHandle,
        port: RawHandle,
        key: usize,
        threads: u32,
    ) -> RawHandle;
    fn GetQueuedCompletionStatusEx(
        port: BorrowedHandle<'_>,
        packets: *mut Packet,
        room: u32,
        taken: &mut u32,
        timeout_ms: u32,
        alertable: i32,
    ) -> i32;
    safe fn SetFileCompletionNotificationModes(file: BorrowedHandle<'_>, flags: u8) -> i32;
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtCreateWaitCompletionPacket(
        packet: &mut RawHandle,
        access: u32,
        attributes: *const c_void,
    ) -> i32;
    safe fn NtAssociateWaitCompletionPacket(
        packet: BorrowedHandle<'_>,
        port: BorrowedHandle<'_>,
        object: RawHandle,
        key: usize,
        context: usize,
        status: i32,
        information: usize,
        already_signaled: Option<&mut u8>,
    ) -> i32;
    safe fn RtlNtStatusToDosError(status: i32) -> u32;
}

impl Poller {
    pub fn new() -> io::Result<Self> {
        let queue = CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 1);
        if queue.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the call just made it, so nothing else owns it.
        let queue = unsafe { OwnedHandle::from_raw_handle(queue) };
        let packet = Packet {
            group: 0,
            request: 0,
            status: 0,
            written: 0,
        };
        Ok(Self(Arc::new(Mutex::new(Port {
            queue,
            groups: Vec::new(),
            slots: Vec::new(),
            free: Vec::new(),
            due: VecDeque::new(),
            packets: [packet; EVENTS],
        }))))
    }

    /// A socket that closed or is no longer watched may end the wait before any is ready.
    pub fn wait(&self, ready: &mut Vec<Ready>, timeout: Option<Duration>) -> io::Result<()> {
        ready.clear();
        self.0.lock_recover().wait(ready, timeout)
    }
}

impl Port {
    fn wait(&mut self, ready: &mut Vec<Ready>, timeout: Option<Duration>) -> io::Result<()> {
        let asked = self.ask(ready);
        let millis = match timeout {
            _ if asked.is_err() || !ready.is_empty() => 0,
            Some(timeout) => poll_millis(timeout) as u32,
            None => INFINITE,
        };
        for at in 0..self.take(millis)? {
            self.land(self.packets[at], ready);
        }
        if ready.is_empty() {
            asked
        } else {
            Ok(())
        }
    }

    fn ask(&mut self, ready: &mut Vec<Ready>) -> io::Result<()> {
        let mut asked = Ok(());
        for _ in 0..self.due.len() {
            if ready.len() == EVENTS {
                break;
            }
            let Some(slot) = self.due.pop_front() else {
                break;
            };
            let Some(watched) = &self.slots[slot].watched else {
                self.release(slot);
                continue;
            };
            let turn = match self.start(slot, watched) {
                Ok(true) => {
                    ready.push(watched.ready());
                    Turn::Due
                }
                Ok(false) => Turn::Pending,
                Err(error) if error.raw_os_error() == Some(ERROR_INVALID_HANDLE) => Turn::Idle,
                Err(error) => {
                    asked = Err(error);
                    Turn::Due
                }
            };
            self.give_turn(slot, turn);
        }
        asked
    }

    fn start(&self, slot: usize, watched: &Watched) -> io::Result<bool> {
        let (key, request) = (slot / GROUP, self.request(slot));
        match &watched.source {
            Source::Socket { base, .. } => {
                // SAFETY: nothing else uses the request of a due slot, and `drop` waits for it.
                unsafe {
                    request.write(Request::one(*base, watched.interest));
                    Request::start(request, &self.groups[key].device)
                }
            }
            Source::Waker { event, packet } => {
                check(NtAssociateWaitCompletionPacket(
                    packet.as_handle(),
                    self.queue.as_handle(),
                    *event as RawHandle,
                    key,
                    request as usize,
                    0,
                    0,
                    None,
                ))?;
                Ok(false)
            }
        }
    }

    fn take(&mut self, millis: u32) -> io::Result<usize> {
        let mut taken = 0;
        // SAFETY: the call writes at most `EVENTS` packets and their number.
        let waited = unsafe {
            GetQueuedCompletionStatusEx(
                self.queue.as_handle(),
                self.packets.as_mut_ptr(),
                EVENTS as u32,
                &mut taken,
                millis,
                0,
            )
        };
        if waited != 0 {
            return Ok(taken as usize);
        }
        let error = io::Error::last_os_error();
        match error.kind() {
            ErrorKind::TimedOut => Ok(0),
            _ => Err(error),
        }
    }

    fn land(&mut self, packet: Packet, ready: &mut Vec<Ready>) {
        let first = self.groups[packet.group].requests.as_ptr() as usize;
        let within = (packet.request - first) / std::mem::size_of::<Request<1>>();
        let slot = packet.group * GROUP + within;
        let Some(watched) = &self.slots[slot].watched else {
            return self.release(slot);
        };
        // SAFETY: its packet came, so the driver is done with the request.
        let found = || unsafe { (*self.request(slot)).found_ready() };
        if matches!(watched.source, Source::Waker { .. }) || found() {
            ready.push(watched.ready());
        }
        self.give_turn(slot, Turn::Due);
    }

    fn request(&self, slot: usize) -> *mut Request<1> {
        self.groups[slot / GROUP].requests[slot % GROUP].get()
    }

    fn give_turn(&mut self, slot: usize, turn: Turn) {
        self.slots[slot].turn = turn;
        if turn == Turn::Due {
            self.due.push_back(slot);
        }
    }

    fn release(&mut self, slot: usize) {
        self.slots[slot].turn = Turn::Idle;
        self.free.push(slot);
    }

    fn enter(&mut self, target: Target, interest: Interest, tag: u32) -> io::Result<usize> {
        let source = Source::open(target)?;
        let slot = match self.free.pop() {
            Some(slot) => slot,
            None => self.grow()?,
        };
        self.slots[slot].watched = Some(Watched {
            source,
            interest,
            tag,
        });
        self.give_turn(slot, Turn::Due);
        Ok(slot)
    }

    fn grow(&mut self) -> io::Result<usize> {
        let slot = self.slots.len();
        if slot == self.groups.len() * GROUP {
            let group = Group::open(&self.queue, self.groups.len()).map_err(no_room)?;
            self.groups.push(group);
        }
        self.slots.push(Slot {
            watched: None,
            turn: Turn::Idle,
        });
        Ok(slot)
    }

    fn keep(&mut self, slot: usize, target: Target, interest: Interest, tag: u32) -> bool {
        let Slot { watched, turn } = &mut self.slots[slot];
        let Some(watched) = watched else {
            return false;
        };
        let is_pending = *turn == Turn::Pending;
        if watched.source.target() != target || is_pending && watched.interest != interest {
            return false;
        }
        (watched.interest, watched.tag) = (interest, tag);
        if *turn == Turn::Idle {
            self.give_turn(slot, Turn::Due);
        }
        true
    }

    fn cancel(&self, slot: usize) {
        if self.slots[slot].turn == Turn::Pending {
            Request::cancel(self.request(slot), &self.groups[slot / GROUP].device);
        }
    }

    fn leave(&mut self, slot: usize) {
        let Slot { watched, turn } = &mut self.slots[slot];
        let left = watched.take().map(|watched| watched.source);
        let is_over = match turn {
            Turn::Idle => true,
            Turn::Due => false,
            Turn::Pending => matches!(left, Some(Source::Waker { .. })),
        };
        if is_over {
            self.release(slot);
        }
    }
}

impl Drop for Port {
    fn drop(&mut self) {
        let is_pending = |slot: &&Slot| slot.turn == Turn::Pending;
        let mut pending = self.slots.iter().filter(is_pending).count();
        if pending > 0 {
            let devices = self.groups.iter().map(|group| &group.device);
            devices.for_each(afd::cancel_all);
        }
        while pending > 0 {
            match self.take(INFINITE) {
                Ok(taken) => pending -= taken,
                // The driver may still write to them.
                Err(_) => return std::mem::forget(std::mem::take(&mut self.groups)),
            }
        }
    }
}

impl Group {
    fn open(queue: &OwnedHandle, key: usize) -> io::Result<Self> {
        let device = afd::open()?;
        let bound = CreateIoCompletionPort(device.as_raw_handle(), queue.as_raw_handle(), key, 0);
        let skips = SKIP_PORT_ON_SUCCESS | SKIP_SET_EVENT;
        if bound.is_null() || SetFileCompletionNotificationModes(device.as_handle(), skips) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            device,
            requests: Box::new([const { UnsafeCell::new(Request::new()) }; GROUP]),
        })
    }
}

impl Source {
    fn open(target: Target) -> io::Result<Self> {
        match target {
            Target::Socket(number) => Ok(Self::Socket {
                number,
                base: winsock::base(number as usize)?,
            }),
            Target::Event(event) => {
                let mut packet = null_mut();
                // SAFETY: null stands for no attributes, and nothing else owns what the call made.
                let packet = unsafe {
                    let made =
                        NtCreateWaitCompletionPacket(&mut packet, WAIT_PACKET_MODIFY, null());
                    check(made).map_err(no_room)?;
                    OwnedHandle::from_raw_handle(packet)
                };
                Ok(Self::Waker { event, packet })
            }
        }
    }

    fn target(&self) -> Target {
        match self {
            Self::Socket { number, .. } => Target::Socket(*number),
            Self::Waker { event, .. } => Target::Event(*event),
        }
    }
}

impl Watched {
    fn ready(&self) -> Ready {
        let socket = match self.source {
            Source::Socket { number, .. } => number,
            Source::Waker { event, .. } => event as Handle,
        };
        let tag = self.tag;
        Ready { socket, tag }
    }
}

fn check(status: i32) -> io::Result<()> {
    if status >= 0 {
        return Ok(());
    }
    let code = RtlNtStatusToDosError(status);
    Err(io::Error::from_raw_os_error(code as i32))
}

fn no_room(error: io::Error) -> io::Error {
    io::Error::new(ErrorKind::QuotaExceeded, error)
}

#[derive(Default)]
pub struct Watch(Option<Place>);

struct Place {
    port: Arc<Mutex<Port>>,
    slot: usize,
}

impl Watch {
    /// `QuotaExceeded` when the host has no room to watch another socket.
    pub fn follow(
        &mut self,
        poller: &Poller,
        source: &(impl Pollable + ?Sized),
        interest: Interest,
        tag: u32,
    ) -> io::Result<()> {
        let target = source.target();
        if let Some(Place { port, slot }) = &self.0 {
            if port.lock_recover().keep(*slot, target, interest, tag) {
                return Ok(());
            }
        }
        let slot = poller.0.lock_recover().enter(target, interest, tag)?;
        let port = poller.0.clone();
        if let Some(last) = self.0.replace(Place { port, slot }) {
            last.cancel();
        }
        Ok(())
    }

    /// The caller passes the socket to show that it is still open.
    pub fn end(&mut self, _: &Poller, _: &(impl Pollable + ?Sized)) -> io::Result<()> {
        if let Some(place) = self.0.take() {
            place.cancel();
        }
        Ok(())
    }
}

impl Place {
    fn cancel(&self) {
        self.port.lock_recover().cancel(self.slot);
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.port.lock_recover().leave(self.slot);
    }
}

#[cfg(test)]
#[path = "../../tests/unit/poll/port.rs"]
mod tests;
