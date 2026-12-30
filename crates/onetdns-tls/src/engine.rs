//! Sans-IO handshake engine for QUIC: it never touches a socket. Handshake data goes in, the state
//! advances, and outgoing data and derived secrets come out.
//!
//! Separate from the blocking implementation in conn: the two share wire primitives, config, and
//! negotiate but keep their own state machines.

mod client;
mod server;
#[cfg(test)]
#[path = "../tests/unit/engine/testing.rs"]
mod testing;

pub use client::ClientHandshake;
pub use server::ServerHandshake;

use std::fmt;

use crate::handshake::HandshakeMsg;
use crate::keyschedule::Transcript;

pub const EXT_QUIC_TRANSPORT_PARAMETERS: u16 = 0x0039;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
/// Which keys protect the handshake data.
pub enum Level {
    Initial,
    Handshake,
    Application,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Secret {
    pub suite: u16,
    pub secret: Vec<u8>,
}

/// Leaves the secret out, so a log line or panic message cannot carry it.
impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Secret")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret.zeroize();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretPair {
    pub level: Level,
    pub client: Secret,
    pub server: Secret,
}

/// Appends `msg` to `out`, the bytes waiting to go out at one level, and to `transcript`.
fn send(out: &mut Vec<u8>, transcript: &mut Transcript, msg: &HandshakeMsg) {
    let start = out.len();
    msg.encode_into(out);
    transcript.update(&out[start..]);
}

#[cfg(test)]
#[path = "../tests/unit/engine.rs"]
mod tests;
