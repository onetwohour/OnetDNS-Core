//! Handshake message framing. Messages ignore record boundaries: one can span several records, and
//! one record can hold several.
//!
//! Each read names the types it takes, and a message of another type, or one longer than its type
//! allows, fails on its header; otherwise one length field could hold this side's memory.

use std::sync::{Arc, OnceLock};

use onetdns_core::memory::{Budget, Buffer, Holder, Share};

use crate::keyschedule::Hash;
use crate::TlsError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeType(pub u8);

#[allow(non_upper_case_globals)]
impl HandshakeType {
    pub const ClientHello: HandshakeType = HandshakeType(1);
    /// Sets the suite and keys.
    pub const ServerHello: HandshakeType = HandshakeType(2);
    pub const NewSessionTicket: HandshakeType = HandshakeType(4);
    pub const EndOfEarlyData: HandshakeType = HandshakeType(5);
    pub const EncryptedExtensions: HandshakeType = HandshakeType(8);
    pub const Certificate: HandshakeType = HandshakeType(11);

    /// TLS 1.2 only.
    pub const ServerKeyExchange: HandshakeType = HandshakeType(12);
    pub const CertificateRequest: HandshakeType = HandshakeType(13);

    /// TLS 1.2 only.
    pub const ServerHelloDone: HandshakeType = HandshakeType(14);
    /// Proves possession of the private key.
    pub const CertificateVerify: HandshakeType = HandshakeType(15);

    /// TLS 1.2 only.
    pub const ClientKeyExchange: HandshakeType = HandshakeType(16);
    /// Confirms the whole handshake transcript; the last check against a forged handshake.
    pub const Finished: HandshakeType = HandshakeType(20);
    pub const KeyUpdate: HandshakeType = HandshakeType(24);

    /// The longest body of this type, with every field at its longest in RFC 8446, or in RFC 5246
    /// and RFC 8422 for the TLS 1.2 forms. Zero for ServerHelloDone, which has none, and for a type
    /// this side never reads.
    pub(crate) const fn max_len(self) -> usize {
        match self {
            Self::ClientHello => 2 + 32 + (1 + 32) + (2 + 0xfffe) + (1 + 0xff) + (2 + 0xffff),
            Self::ServerHello => 2 + 32 + (1 + 32) + 2 + 1 + (2 + 0xffff),
            Self::NewSessionTicket => 4 + 4 + (1 + 0xff) + (2 + 0xffff) + (2 + 0xfffe),
            Self::EncryptedExtensions => 2 + 0xffff,
            // Its fields could hold more than the 24-bit length of a message.
            Self::Certificate => 0xff_ffff,
            // ECDHE parameters and their signature, the only key exchange of the suites here.
            Self::ServerKeyExchange => 3 + (1 + 0xff) + 2 + (2 + 0xffff),
            // The TLS 1.2 form: types, signature schemes, authorities. The TLS 1.3 form is shorter.
            Self::CertificateRequest => (1 + 0xff) + (2 + 0xffff) + (2 + 0xffff),
            Self::CertificateVerify => 2 + (2 + 0xffff),
            Self::ClientKeyExchange => 1 + 0xff,
            // The suites here hash with SHA-384 at the longest; TLS 1.2 sends 12 bytes.
            Self::Finished => Hash::Sha384.len(),
            Self::KeyUpdate => 1,
            _ => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeMsg {
    pub msg_type: HandshakeType,
    pub body: Vec<u8>,
}

impl HandshakeMsg {
    pub fn new(msg_type: HandshakeType, body: Vec<u8>) -> Self {
        Self { msg_type, body }
    }

    /// What stands before the body: the type and the length.
    pub(crate) fn header(&self) -> [u8; 4] {
        let [_, a, b, c] = (self.body.len() as u32).to_be_bytes();
        [self.msg_type.0, a, b, c]
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.header());
        out.extend_from_slice(&self.body);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(4 + self.body.len());
        self.encode_into(&mut v);
        v
    }

    /// None when the message is incomplete. Decode when the length is past what the type allows,
    /// which the four header bytes show.
    pub fn parse(buf: &[u8]) -> Result<Option<(HandshakeMsg, usize)>, TlsError> {
        let Some(len) = body_len(buf) else {
            return Ok(None);
        };
        let msg_type = HandshakeType(buf[0]);
        if len > msg_type.max_len() {
            return Err(TlsError::Decode);
        }
        if buf.len() < 4 + len {
            return Ok(None);
        }
        Ok(Some((
            HandshakeMsg {
                msg_type,
                body: buf[4..4 + len].to_vec(),
            },
            4 + len,
        )))
    }

    /// The comparison is constant time. UnexpectedMessage when another message comes in Finished's
    /// place, Decode when the length differs, BadSignature when the value differs.
    pub(crate) fn verify_finished(&self, expected: &[u8]) -> Result<(), TlsError> {
        if self.msg_type != HandshakeType::Finished {
            return Err(TlsError::UnexpectedMessage);
        }
        if self.body.len() != expected.len() {
            return Err(TlsError::Decode);
        }
        if !crate::keyschedule::ct_eq(&self.body, expected) {
            return Err(TlsError::BadSignature);
        }
        Ok(())
    }
}

/// The body length the header at the front of `buf` gives, once the header is in.
fn body_len(buf: &[u8]) -> Option<usize> {
    let header = buf.get(..4)?;
    Some(usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3]))
}

/// What handshake messages still arriving hold together.
pub fn budget() -> &'static Arc<Budget> {
    static BUDGET: OnceLock<Arc<Budget>> = OnceLock::new();
    BUDGET.get_or_init(|| Arc::new(Budget::new(Holder::HandshakeMessages.bytes())))
}

/// Needed because messages ignore record boundaries. The bytes of messages still arriving draw on
/// a share of one budget, so a peer holds what the budget gives rather than what a length field
/// allows; the share goes back once every message that arrived is taken.
pub struct HandshakeReader {
    pending: Option<Buffer>,
    budget: Arc<Budget>,
}

impl Default for HandshakeReader {
    fn default() -> Self {
        Self::new()
    }
}

impl HandshakeReader {
    pub fn new() -> Self {
        Self::drawing_on(budget().clone())
    }

    fn drawing_on(budget: Arc<Budget>) -> Self {
        Self {
            pending: None,
            budget,
        }
    }

    pub(crate) fn retained_payload_bytes(&self) -> usize {
        self.pending
            .as_ref()
            .map_or(0, |pending| pending.share().held())
    }

    /// Internal when the budget refuses the room.
    pub fn feed(&mut self, fragment: &[u8]) -> Result<(), TlsError> {
        if fragment.is_empty() {
            return Ok(());
        }
        let pending = self
            .pending
            .get_or_insert_with(|| Buffer::new(Share::new(self.budget.clone())));
        // Once the header is in, the room doubles no further than the message.
        let message = body_len(pending).map_or(0, |len| 4 + len);
        if pending.extend(fragment, message) {
            Ok(())
        } else {
            Err(TlsError::Internal)
        }
    }

    pub(crate) fn has_pending(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|pending| !pending.is_empty())
    }

    /// The next message once it is whole, when its type is one of `accepts`. Another type fails on
    /// its first byte, so the reader never buffers toward a message this side would refuse.
    pub fn next_message(
        &mut self,
        accepts: &[HandshakeType],
    ) -> Result<Option<HandshakeMsg>, TlsError> {
        let Some(pending) = &mut self.pending else {
            return Ok(None);
        };
        if let Some(&kind) = pending.first() {
            if !accepts.contains(&HandshakeType(kind)) {
                return Err(TlsError::UnexpectedMessage);
            }
        }
        let Some((msg, consumed)) = HandshakeMsg::parse(pending)? else {
            return Ok(None);
        };
        if consumed == pending.len() {
            self.pending = None;
        } else {
            pending.consume(consumed);
        }
        Ok(Some(msg))
    }
}

#[cfg(test)]
#[path = "../tests/unit/handshake.rs"]
mod tests;
