//! Handshake message framing. Messages ignore record boundaries: one can span several records, and
//! one record can hold several.
//!
//! Each read names the types it takes, and a message of another type, or one longer than its type
//! allows, fails on its header; otherwise one length field could hold this side's memory.

use crate::keyschedule::Hash;
use crate::wire::Writer;
use crate::TlsError;

/// The longest Certificate this side reads. Its 24-bit length would let one message hold 16 MiB.
pub(crate) const MAX_CERTIFICATE_MESSAGE: usize = 1024 * 1024;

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
    /// and RFC 8422 for the TLS 1.2 forms; a Certificate has this side's limit instead. Zero for a
    /// type this side never reads.
    pub(crate) const fn max_len(self) -> usize {
        match self {
            Self::ClientHello => 2 + 32 + (1 + 32) + (2 + 0xfffe) + (1 + 0xff) + (2 + 0xffff),
            Self::ServerHello => 2 + 32 + (1 + 32) + 2 + 1 + (2 + 0xffff),
            Self::NewSessionTicket => 4 + 4 + (1 + 0xff) + (2 + 0xffff) + (2 + 0xfffe),
            Self::EncryptedExtensions => 2 + 0xffff,
            Self::Certificate => MAX_CERTIFICATE_MESSAGE,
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

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let mut w = Writer::new();
        w.u8(self.msg_type.0);
        w.vec24(|w| w.bytes(&self.body));
        out.extend_from_slice(&w.buf);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(4 + self.body.len());
        self.encode_into(&mut v);
        v
    }

    /// None when the message is incomplete. Decode when the length is past what the type allows,
    /// which the four header bytes show.
    pub fn parse(buf: &[u8]) -> Result<Option<(HandshakeMsg, usize)>, TlsError> {
        if buf.len() < 4 {
            return Ok(None);
        }
        let msg_type = HandshakeType(buf[0]);
        let len = ((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | buf[3] as usize;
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

#[derive(Default)]
/// Needed because messages ignore record boundaries.
pub struct HandshakeReader {
    buf: Vec<u8>,
}

impl HandshakeReader {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn retained_payload_bytes(&self) -> usize {
        self.buf.capacity()
    }

    pub fn feed(&mut self, fragment: &[u8]) {
        self.buf.extend_from_slice(fragment);
    }

    pub(crate) fn has_pending(&self) -> bool {
        !self.buf.is_empty()
    }

    /// The next message once it is whole, when its type is one of `accepts`. Another type fails on
    /// its first byte, so the reader never buffers toward a message this side would refuse.
    pub fn next_message(
        &mut self,
        accepts: &[HandshakeType],
    ) -> Result<Option<HandshakeMsg>, TlsError> {
        if let Some(&kind) = self.buf.first() {
            if !accepts.contains(&HandshakeType(kind)) {
                return Err(TlsError::UnexpectedMessage);
            }
        }
        match HandshakeMsg::parse(&self.buf)? {
            Some((msg, consumed)) => {
                self.buf.drain(..consumed);
                Ok(Some(msg))
            }
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(kind: HandshakeType, len: usize) -> Vec<u8> {
        let len = u32::try_from(len).unwrap().to_be_bytes();
        vec![kind.0, len[1], len[2], len[3]]
    }

    #[test]
    /// A type the read does not take fails on its first byte, and a length past what the type
    /// allows on the four header bytes, so the reader never buffers toward either; a length at the
    /// limit waits for its body.
    fn a_refused_message_fails_before_its_body() {
        let mut other_type = HandshakeReader::new();
        other_type.feed(&[HandshakeType::Certificate.0]);
        assert_eq!(
            other_type.next_message(&[HandshakeType::Finished]),
            Err(TlsError::UnexpectedMessage),
            "받지 않는 종류의 첫 바이트를 받아들였습니다"
        );

        for (kind, longest) in [
            (HandshakeType::ClientHello, 131_396),
            (HandshakeType::Certificate, MAX_CERTIFICATE_MESSAGE),
            (HandshakeType::Finished, 48),
            (HandshakeType::KeyUpdate, 1),
            (HandshakeType::ServerHelloDone, 0),
        ] {
            let mut at_limit = HandshakeReader::new();
            at_limit.feed(&header(kind, longest));
            assert_eq!(
                at_limit
                    .next_message(&[kind])
                    .map(|message| message.is_some()),
                Ok(longest == 0),
                "{kind:?}: 상한 안의 길이를 거절했습니다"
            );

            let mut past_limit = HandshakeReader::new();
            past_limit.feed(&header(kind, longest + 1));
            assert_eq!(
                past_limit.next_message(&[kind]),
                Err(TlsError::Decode),
                "{kind:?}: 상한을 넘는 길이를 받아들였습니다"
            );
        }
    }
}
