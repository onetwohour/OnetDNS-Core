pub mod aead;
pub mod cert;
pub mod config;
pub mod conn;
pub mod der;
pub mod engine;
pub mod handshake;
pub mod hpke;
mod identity;
pub mod issue;
pub mod kdf;
pub mod keyschedule;
pub mod kx;
pub mod msg;
pub mod negotiate;
pub mod record;
pub mod revoke;
pub mod session;
mod signature;
pub mod sys;
#[cfg(test)]
#[path = "../tests/unit/testing.rs"]
mod testing;
pub mod tls12;
pub mod trust;
pub mod wire;
pub mod x509;

pub use aead::{Aead, RecordCrypto};
pub use cert::{
    certificate_verify_content, CertificateList, CertificateRequestMsg, CertificateVerify,
};
pub use config::{ClientConfig, InsecureVerifier, ServerConfig, ServerResumption};
pub use conn::{
    client_handshake, server_handshake, ReadWrite, TlsConnection, TlsHandshake, TlsStream,
};
pub use engine::{Handshake, Level, Output, Secret, SecretPair, EXT_QUIC_TRANSPORT_PARAMETERS};
pub use handshake::{HandshakeMsg, HandshakeReader, HandshakeType};
pub use identity::{p256_from_pem, p256_to_pem, Identity, IdentityError};
pub use issue::SelfSigned;
pub use kdf::{Hash, Kdf};
pub use keyschedule::{KeySchedule, Transcript};
pub use kx::KeyExchange;
pub use msg::{ClientHello, Extension, ServerHello, HRR_RANDOM};
pub use negotiate::KeyExchangePolicy;
pub use record::{ContentType, RecordReader, TlsRecord, MAX_FRAGMENT};
pub use revoke::{build_ocsp_request, check_ocsp_response, Crl, RevocationStatus};
pub use session::{ResumptionState, Ticketer, TlsSession};
pub use signature::verify_signature;
pub use trust::{verify_chain, verify_client_chain, TrustStore};
pub use wire::{Reader, Writer};
pub use x509::X509;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsError {
    Decode,

    RecordOverflow,

    Decrypt,

    BadCert,

    UnknownCa,

    /// Also when a certificate is not yet valid.
    CertificateExpired,

    /// Not certificate_revoked, as an unchecked status ends here too.
    CertificateUnknown,

    /// RFC 7301; RFC 9001 has QUIC clients close with it too.
    NoApplicationProtocol,

    BadSignature,

    UnsupportedSig(u16),

    Io(std::io::ErrorKind),

    UnexpectedMessage,

    IllegalParameter,

    HandshakeFailure,

    ProtocolVersion,

    MissingExtension,

    UnsupportedExtension,

    UnsupportedCertificate,

    CertificateRequired,

    Internal,

    CloseNotify,

    /// At a record boundary, so a protocol that states its lengths may take it as normal.
    Eof,

    PeerAlert {
        level: u8,
        description: u8,
    },

    /// Sending more would reuse a nonce.
    SeqExhausted,
}

impl TlsError {
    /// None for I/O, the peer's own close or alert, and a spent sequence number.
    pub fn alert(&self) -> Option<u8> {
        match self {
            TlsError::UnexpectedMessage => Some(10),
            TlsError::Decrypt => Some(20),
            TlsError::RecordOverflow => Some(22),
            TlsError::HandshakeFailure => Some(40),
            TlsError::BadCert => Some(42),
            TlsError::UnsupportedCertificate => Some(43),
            TlsError::CertificateExpired => Some(45),
            TlsError::CertificateUnknown => Some(46),
            TlsError::UnknownCa => Some(48),
            TlsError::IllegalParameter | TlsError::UnsupportedSig(_) => Some(47),
            TlsError::Decode => Some(50),
            TlsError::BadSignature => Some(51),
            TlsError::ProtocolVersion => Some(70),
            TlsError::Internal => Some(80),
            TlsError::MissingExtension => Some(109),
            TlsError::UnsupportedExtension => Some(110),
            TlsError::CertificateRequired => Some(116),
            TlsError::NoApplicationProtocol => Some(120),
            TlsError::Io(_)
            | TlsError::CloseNotify
            | TlsError::Eof
            | TlsError::PeerAlert { .. }
            | TlsError::SeqExhausted => None,
        }
    }
}

impl std::fmt::Display for TlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TlsError::Decode => write!(f, "Could not parse TLS message"),
            TlsError::RecordOverflow => write!(f, "TLS record length exceeds the limit"),
            TlsError::Decrypt => write!(f, "Could not decrypt TLS record"),
            TlsError::BadCert => write!(f, "Invalid certificate or public key"),
            TlsError::UnknownCa => write!(f, "Certificate chain does not reach a trusted root"),
            TlsError::CertificateExpired => write!(f, "Certificate is expired or not yet valid"),
            TlsError::CertificateUnknown => write!(f, "Certificate was rejected by local policy"),
            TlsError::NoApplicationProtocol => write!(f, "No common application protocol"),
            TlsError::BadSignature => write!(f, "Signature verification failed"),
            TlsError::UnsupportedSig(s) => write!(f, "Unsupported signature scheme: {s}"),
            TlsError::Io(kind) => write!(f, "I/O error on the TLS connection: {kind}"),
            TlsError::UnexpectedMessage => write!(f, "Unexpected TLS message"),
            TlsError::IllegalParameter => write!(f, "Illegal TLS parameter"),
            TlsError::HandshakeFailure => write!(f, "No acceptable TLS parameters"),
            TlsError::ProtocolVersion => write!(f, "Unsupported TLS version"),
            TlsError::MissingExtension => write!(f, "Required TLS extension is missing"),
            TlsError::UnsupportedExtension => write!(f, "Unsolicited TLS extension"),
            TlsError::UnsupportedCertificate => write!(f, "Unsupported certificate key type"),
            TlsError::CertificateRequired => {
                write!(f, "Peer did not send a required certificate")
            }
            TlsError::Internal => write!(f, "Internal TLS error"),
            TlsError::CloseNotify => write!(f, "Received TLS close_notify"),
            TlsError::Eof => write!(f, "Peer closed the connection without a TLS close_notify"),
            TlsError::PeerAlert { level, description } => write!(
                f,
                "Peer sent a TLS alert: level={level}, description={description}"
            ),
            TlsError::SeqExhausted => write!(f, "TLS record sequence exhausted"),
        }
    }
}

impl std::error::Error for TlsError {}

impl From<std::io::Error> for TlsError {
    fn from(error: std::io::Error) -> Self {
        TlsError::Io(error.kind())
    }
}

impl From<TlsError> for std::io::Error {
    fn from(error: TlsError) -> Self {
        let kind = match error {
            TlsError::Io(kind) => return kind.into(),
            TlsError::Eof => std::io::ErrorKind::UnexpectedEof,
            _ => std::io::ErrorKind::InvalidData,
        };
        std::io::Error::new(kind, error)
    }
}

#[cfg(test)]
#[path = "../tests/unit/root.rs"]
mod tests;
