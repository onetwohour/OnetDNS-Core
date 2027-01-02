use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, HandleOrNull, OwnedHandle};
use std::ptr::null;

use super::{Pollable, Target};

pub struct Waker(OwnedHandle);

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateEventW(
        attributes: *const c_void,
        manual_reset: i32,
        set: i32,
        name: *const u16,
    ) -> HandleOrNull;
    safe fn SetEvent(event: BorrowedHandle<'_>) -> i32;
    safe fn ResetEvent(event: BorrowedHandle<'_>) -> i32;
}

impl Waker {
    pub fn new() -> io::Result<Self> {
        // SAFETY: null stands for the default attributes and for no name.
        let event = unsafe { CreateEventW(null(), 1, 0, null()) };
        let event = OwnedHandle::try_from(event).map_err(|_| io::Error::last_os_error())?;
        Ok(Self(event))
    }

    pub fn wake(&self) {
        SetEvent(self.as_handle());
    }

    pub fn clear(&self) {
        ResetEvent(self.as_handle());
    }
}

impl AsHandle for Waker {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

impl Pollable for Waker {
    fn target(&self) -> Target {
        Target::Event(self.0.as_raw_handle() as usize)
    }
}
