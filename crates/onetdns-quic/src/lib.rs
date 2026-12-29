//! QUIC and HTTP/3, sans-IO: datagrams go in, the state advances, and datagrams to send come out.
//! The caller does the I/O.

/// Connection state machine.
pub mod conn;
pub mod doq;
pub mod frame;
pub mod h3;
pub mod packet;
pub mod params;
pub mod protect;
pub mod qpack;
pub mod reset;
pub mod retry;
pub mod varint;

#[cfg(test)]
mod testing;

#[cfg(test)]
#[global_allocator]
static ALLOCATOR: onetdns_core::test_alloc::Counting = onetdns_core::test_alloc::Counting;

pub use conn::{
    ClosePeriod, Connection, PeerClose, QuicDiagnostic, QuicError, Role, MAX_RECV_UDP_PAYLOAD,
    MIN_INITIAL_DATAGRAM,
};
pub use doq::{DoqClient, DoqResponse};
pub use h3::{H3Client, H3Connection, H3Error, H3Response};

use onetdns_tls::keyschedule::{hkdf_expand_label_into, hkdf_extract, Hash};

/// QUIC version 1 salt for Initial key derivation.
pub const INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// Anyone who sees the first connection ID can derive these. Initial protection only stops
/// attackers that cannot see the packets.
pub fn initial_secrets(dcid: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prk = hkdf_extract(Hash::Sha256, &INITIAL_SALT, dcid);
    let mut client = [0; 32];
    let mut server = [0; 32];
    hkdf_expand_label_into(Hash::Sha256, &prk, "client in", b"", &mut client);
    hkdf_expand_label_into(Hash::Sha256, &prk, "server in", b"", &mut server);
    (client, server)
}
