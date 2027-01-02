mod cid;
pub mod conn;
pub mod doq;
mod doq_client;
pub mod frame;
pub mod h3;
pub mod packet;
pub mod params;
pub mod protect;
pub mod qpack;
pub mod reset;
pub mod retry;
mod sizes;
pub mod varint;
pub mod version;

#[cfg(test)]
#[path = "../tests/unit/testing.rs"]
mod testing;

pub use cid::Cid;
pub use conn::{ClosePeriod, Connection, PeerClose, QuicDiagnostic, QuicError, Role};
pub use doq_client::{DoqClient, DoqResponse};
pub use h3::{H3Client, H3Connection, H3Error, H3Request};
pub use sizes::{MAX_RECV_UDP_PAYLOAD, MIN_INITIAL_DATAGRAM};

use onetdns_tls::kdf::{Derived, Hash, Kdf};

/// RFC 9001.
pub const INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// Anyone who sees the first connection ID can derive these.
pub fn initial_secrets(dcid: &[u8]) -> [Derived; 2] {
    let (_, initial) = Kdf::extract(Hash::Sha256, &INITIAL_SALT, &[dcid]);
    ["client in", "server in"].map(|label| initial.derive(label, b""))
}
