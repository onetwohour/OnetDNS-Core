//! The counting allocator, and a frame reader that the tests of several modules share.

use std::io::Read;

use crate::frame::FrameHeader;
use crate::wire::read_frame_into;
use crate::H2Error;

#[global_allocator]
static ALLOCATOR: onetdns_core::test_alloc::Counting = onetdns_core::test_alloc::Counting;

pub(crate) fn read_frame<S: Read>(stream: &mut S) -> Result<(FrameHeader, Vec<u8>), H2Error> {
    let mut payload = Vec::new();
    read_frame_into(stream, &mut payload).map(|h| (h, payload))
}
