use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, RawHandle};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use std::time::Duration;

use super::{poll_millis, Interest, Pollable, Target, Waker, INFINITE, MAX_WATCHED};
use crate::winsock;

const SYNCHRONIZE: u32 = 0x0010_0000;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const ERROR_IO_PENDING: i32 = 997;
const WAIT_TIMEOUT: u32 = 258;
const WAIT_FAILED: u32 = u32::MAX;

/// AFD is the driver below Winsock, which select and WSAPoll ask by this.
const IOCTL_AFD_POLL: u32 = 0x0001_2024;

const RECEIVE: u32 = 0x0001;
const SEND: u32 = 0x0004;
const DISCONNECT: u32 = 0x0008;
const ABORT: u32 = 0x0010;
const LOCAL_CLOSE: u32 = 0x0020;
const ACCEPT: u32 = 0x0080;
const CONNECT_FAIL: u32 = 0x0100;

#[repr(C)]
pub(super) struct Overlapped {
    status: usize,
    written: usize,
    offset: [u32; 2],
    event: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PolledSocket {
    socket: usize,
    events: u32,
    status: i32,
}

#[repr(C)]
struct Poll<const SOCKETS: usize> {
    timeout: i64,
    count: u32,
    exclusive: u32,
    sockets: [PolledSocket; SOCKETS],
}

#[repr(C)]
pub(super) struct Request<const SOCKETS: usize> {
    overlapped: Overlapped,
    poll: Poll<SOCKETS>,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn DeviceIoControl(
        device: BorrowedHandle<'_>,
        code: u32,
        input: *const c_void,
        input_len: u32,
        output: *mut c_void,
        output_len: u32,
        returned: *mut u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    safe fn CancelIoEx(device: BorrowedHandle<'_>, overlapped: *const Overlapped) -> i32;
    fn WaitForMultipleObjects(
        count: u32,
        handles: *const RawHandle,
        all: i32,
        timeout_ms: u32,
    ) -> u32;
}

impl PolledSocket {
    fn new(socket: usize, interest: Interest) -> Self {
        let wanted = match interest {
            Interest::Read => RECEIVE | DISCONNECT | ACCEPT,
            Interest::Write => SEND,
        };
        Self {
            socket,
            events: wanted | ABORT | LOCAL_CLOSE | CONNECT_FAIL,
            status: 0,
        }
    }
}

impl<const SOCKETS: usize> Request<SOCKETS> {
    pub(super) const fn new() -> Self {
        let polled = PolledSocket {
            socket: 0,
            events: 0,
            status: 0,
        };
        Self {
            overlapped: Overlapped {
                status: 0,
                written: 0,
                offset: [0; 2],
                event: 0,
            },
            poll: Poll {
                timeout: i64::MAX,
                count: 0,
                exclusive: 0,
                sockets: [polled; SOCKETS],
            },
        }
    }

    /// The driver writes to the request until it ends; `Ok(true)` when it already has.
    pub(super) unsafe fn start(request: *mut Self, device: &File) -> io::Result<bool> {
        // SAFETY: the caller leaves the request alone until it has ended.
        let ended = unsafe {
            let poll = &raw mut (*request).poll;
            let size = std::mem::size_of::<Poll<SOCKETS>>() as u32;
            DeviceIoControl(
                device.as_handle(),
                IOCTL_AFD_POLL,
                poll.cast(),
                size,
                poll.cast(),
                size,
                null_mut(),
                &raw mut (*request).overlapped,
            )
        };
        if ended != 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(ERROR_IO_PENDING) => Ok(false),
            _ => Err(error),
        }
    }

    pub(super) fn cancel(request: *const Self, device: &File) {
        CancelIoEx(device.as_handle(), request.cast());
    }
}

impl Request<1> {
    pub(super) fn one(socket: usize, interest: Interest) -> Self {
        let mut request = Self::new();
        request.poll.count = 1;
        request.poll.sockets = [PolledSocket::new(socket, interest)];
        request
    }

    /// One that was cancelled still holds the events it asked for.
    pub(super) fn found_ready(&self) -> bool {
        self.overlapped.status == 0 && self.poll.sockets[0].events & !LOCAL_CLOSE != 0
    }
}

pub(super) fn cancel_all(device: &File) {
    CancelIoEx(device.as_handle(), null());
}

pub(super) fn open() -> io::Result<File> {
    OpenOptions::new()
        .access_mode(SYNCHRONIZE)
        .custom_flags(FILE_FLAG_OVERLAPPED)
        .open(r"\\?\GLOBALROOT\Device\Afd\OnetDNS")
}

fn shared_device() -> io::Result<&'static File> {
    static DEVICE: OnceLock<File> = OnceLock::new();
    if let Some(device) = DEVICE.get() {
        return Ok(device);
    }
    let opened = open()?;
    Ok(DEVICE.get_or_init(|| opened))
}

pub fn any_ready<'a>(
    sources: impl IntoIterator<Item = (&'a dyn Pollable, Interest)>,
    timeout: Duration,
) -> io::Result<bool> {
    let ended = Waker::new()?;
    let mut events = [ended.as_handle().as_raw_handle(); MAX_WATCHED + 1];
    let mut request = Request::<MAX_WATCHED>::new();
    request.overlapped.event = events[0] as usize;
    let (mut wakers, mut sockets) = (0, 0);
    for (source, interest) in sources {
        if wakers + sockets == MAX_WATCHED {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        match source.target() {
            Target::Socket(socket) => {
                let base = winsock::base(socket as usize)?;
                request.poll.sockets[sockets] = PolledSocket::new(base, interest);
                sockets += 1;
            }
            Target::Event(event) => {
                wakers += 1;
                events[wakers] = event as RawHandle;
            }
        }
    }
    request.poll.count = sockets as u32;
    let millis = poll_millis(timeout) as u32;
    if sockets == 0 {
        return Ok(first_set(&events[..=wakers], millis)?.is_some());
    }
    let device = shared_device()?;
    // SAFETY: this frame keeps the request until `ended` is set.
    if unsafe { Request::start(&raw mut request, device) }? {
        return Ok(true);
    }
    let first = first_set(&events[..=wakers], millis);
    if !matches!(first, Ok(Some(0))) {
        Request::cancel(&raw const request, device);
        let _ = first_set(&events[..1], INFINITE);
    }
    Ok(first?.is_some())
}

fn first_set(events: &[RawHandle], millis: u32) -> io::Result<Option<u32>> {
    // SAFETY: the slice holds as many handles, which outlive the call.
    match unsafe { WaitForMultipleObjects(events.len() as u32, events.as_ptr(), 0, millis) } {
        WAIT_TIMEOUT => Ok(None),
        WAIT_FAILED => Err(io::Error::last_os_error()),
        first => Ok(Some(first)),
    }
}
