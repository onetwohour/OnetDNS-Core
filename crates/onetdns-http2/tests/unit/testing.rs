//! The counting allocator, and the frames that the tests of several modules exchange.

use std::alloc::System;
use std::io::{Read, Write};

use onetdns_core::test_alloc::Counting;

use crate::frame::{write_frame, FrameHeader};
use crate::wire::read_frame_into;
use crate::H2Error;

#[global_allocator]
static ALLOCATOR: Counting<System> = Counting(System);

pub(crate) fn read_frame<S: Read>(stream: &mut S) -> Result<(FrameHeader, Vec<u8>), H2Error> {
    let mut payload = Vec::new();
    read_frame_into(stream, &mut payload).map(|h| (h, payload))
}

pub(crate) fn send_frame<S: Write>(
    stream: &mut S,
    kind: u8,
    flags: u8,
    sid: u32,
    payload: &[u8],
) -> std::io::Result<()> {
    let mut frame = Vec::new();
    write_frame(&mut frame, kind, flags, sid, payload);
    stream.write_all(&frame)
}
