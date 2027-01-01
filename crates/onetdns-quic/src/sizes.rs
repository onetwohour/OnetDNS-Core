use crate::cid::MAX_CID_LEN;
use crate::varint;

/// RFC 9000: a smaller datagram with an Initial is dropped.
pub const MIN_INITIAL_DATAGRAM: usize = 1200;

/// RFC 9000: the most an endpoint may send without path MTU discovery.
pub(crate) const MAX_DATAGRAM: usize = 1200;

/// A 1500-byte Ethernet frame over IPv4.
pub const MAX_RECV_UDP_PAYLOAD: u64 = 1500 - 20 - 8;

const _: [(); 0] = [(); (MAX_RECV_UDP_PAYLOAD < 1200) as usize];

const _: [(); 0] = [(); (MAX_RECV_UDP_PAYLOAD < MAX_DATAGRAM as u64) as usize];

/// Two length-prefixed IDs, a 2-byte length, a 4-byte number and a 16-byte tag.
pub(crate) const MAX_LONG_HEADER_OVERHEAD: usize = 1 + 4 + 2 * (1 + MAX_CID_LEN) + 2 + 4 + 16;

pub(crate) const MAX_SHORT_HEADER_OVERHEAD: usize = 1 + MAX_CID_LEN + 4 + 16;

/// The longest encoding, so any gap in acknowledgments decodes.
pub(crate) const PN_LEN: usize = 4;

/// One bit each of `SpaceState::recv_mask`.
const ACK_WINDOW: u64 = u128::BITS as u64;

/// One-byte ranges over every other packet; longer ones leave room for fewer.
pub(crate) const MAX_ACK_FRAME: usize = {
    let ranges = ACK_WINDOW / 2 - 1;
    1 + varint::MAX_LEN + 1 + varint::len(ranges) + 1 + 2 * ranges as usize
};

/// Frame type, error code, offending frame type and reason length.
pub(crate) const MAX_CLOSE_FRAME_OVERHEAD: usize = 1 + 8 + 8 + 2;

pub(crate) const fn close_reason_room(token: usize) -> usize {
    let frames = MAX_DATAGRAM
        - (MAX_LONG_HEADER_OVERHEAD + 2 + token)
        - MAX_LONG_HEADER_OVERHEAD
        - MAX_SHORT_HEADER_OVERHEAD;
    frames / 3 - MAX_CLOSE_FRAME_OVERHEAD
}

/// A client repeats it in every Initial, beside the longest ACK and three close frames.
pub(crate) const MAX_RETRY_TOKEN: usize = {
    let beside_ack = MAX_DATAGRAM - MAX_LONG_HEADER_OVERHEAD - 2 - MAX_ACK_FRAME;
    let beside_close = MAX_DATAGRAM
        - (MAX_LONG_HEADER_OVERHEAD + 2)
        - MAX_LONG_HEADER_OVERHEAD
        - MAX_SHORT_HEADER_OVERHEAD
        - 3 * MAX_CLOSE_FRAME_OVERHEAD;
    if beside_ack < beside_close {
        beside_ack
    } else {
        beside_close
    }
};

const _: () = assert!(varint::len(MAX_RETRY_TOKEN as u64) == 2);

const _: usize = close_reason_room(MAX_RETRY_TOKEN);
