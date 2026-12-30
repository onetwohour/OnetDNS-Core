//! Handshake message encoding and parsing: client and server hellos and their extensions.
//!
//! Non-canonical encodings are rejected. If one meaning could be written several ways,
//! implementations would read it differently, and that difference becomes a way to steer
//! negotiation.

use crate::handshake::{HandshakeMsg, HandshakeType};
use crate::wire::{Reader, Writer};
use crate::TlsError;

mod extension;

pub use extension::Extension;

pub mod consts {

    pub const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
    pub const TLS_AES_256_GCM_SHA384: u16 = 0x1302;
    pub const TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

    pub const X25519: u16 = 0x001d;
    pub const SECP256R1: u16 = 0x0017;
    pub const SECP384R1: u16 = 0x0018;
    pub const SECP256R1MLKEM768: u16 = 0x11eb;
    pub const X25519MLKEM768: u16 = 0x11ec;
    pub const SECP384R1MLKEM1024: u16 = 0x11ed;

    pub const ED25519: u16 = 0x0807;
    pub const MLDSA44: u16 = 0x0904;
    pub const MLDSA65: u16 = 0x0905;
    pub const MLDSA87: u16 = 0x0906;
    pub const ECDSA_SECP256R1_SHA256: u16 = 0x0403;
    pub const ECDSA_SECP384R1_SHA384: u16 = 0x0503;
    pub const RSA_PSS_RSAE_SHA256: u16 = 0x0804;
    pub const RSA_PSS_RSAE_SHA384: u16 = 0x0805;
    pub const RSA_PSS_RSAE_SHA512: u16 = 0x0806;
    /// TLS 1.3 uses it only for certificate signatures.
    pub const RSA_PKCS1_SHA256: u16 = 0x0401;
    pub const RSA_PKCS1_SHA384: u16 = 0x0501;
    pub const RSA_PKCS1_SHA512: u16 = 0x0601;

    pub const EXT_SERVER_NAME: u16 = 0;
    pub const EXT_SUPPORTED_GROUPS: u16 = 10;
    pub const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
    pub const EXT_ALPN: u16 = 16;
    /// Must be the last extension.
    pub const EXT_PRE_SHARED_KEY: u16 = 41;
    pub const EXT_EARLY_DATA: u16 = 42;
    /// TLS 1.3 is negotiated through this.
    pub const EXT_SUPPORTED_VERSIONS: u16 = 43;
    pub const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 45;
    /// Public values sent ahead to save a round trip.
    pub const EXT_KEY_SHARE: u16 = 51;

    /// Resumption with a key exchange too, keeping forward secrecy.
    pub const PSK_DHE_KE: u8 = 1;
    /// Carried in HelloRetryRequest.
    pub const EXT_COOKIE: u16 = 44;

    pub const TLS13: u16 = 0x0304;
    pub const TLS12: u16 = 0x0303;
    /// A hello whose legacy_version is at or below this is protocol_version.
    pub const SSL30: u16 = 0x0300;
}

/// A ServerHello with this random is a HelloRetryRequest; not telling them apart breaks the
/// handshake.
pub const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

use consts::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSessionTicket {
    pub lifetime_secs: u32,
    pub age_add: u32,
    pub nonce: Vec<u8>,
    pub ticket: Vec<u8>,
    pub extensions: Vec<Extension>,
}

impl NewSessionTicket {
    pub fn parse(body: &[u8]) -> Result<NewSessionTicket, TlsError> {
        let mut r = Reader::new(body);
        let lifetime_secs = r.u32()?;
        let age_add = r.u32()?;
        let nonce = r.vec8()?.to_vec();
        let ticket = r.vec16()?.to_vec();
        let extensions = Extension::parse_list(r.vec16()?)?;
        if !r.is_empty() || ticket.is_empty() {
            return Err(TlsError::Decode);
        }
        Ok(NewSessionTicket {
            lifetime_secs,
            age_add,
            nonce,
            ticket,
            extensions,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(self.lifetime_secs);
        w.u32(self.age_add);
        w.vec8(|w| w.bytes(&self.nonce));
        w.vec16(|w| w.bytes(&self.ticket));
        w.vec16(|w| {
            for e in &self.extensions {
                e.encode_into(w);
            }
        });
        w.buf
    }

    pub fn max_early_data(&self) -> u32 {
        Extension::find(&self.extensions, EXT_EARLY_DATA)
            .and_then(|e| e.as_early_data_max())
            .unwrap_or(0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    pub legacy_version: u16,
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub cipher_suites: Vec<u16>,
    pub compression_methods: Vec<u8>,
    pub extensions: Vec<Extension>,
}

impl ClientHello {
    pub(crate) fn retained_payload_bytes(&self) -> usize {
        self.session_id
            .capacity()
            .saturating_add(
                self.cipher_suites
                    .capacity()
                    .saturating_mul(std::mem::size_of::<u16>()),
            )
            .saturating_add(self.compression_methods.capacity())
            .saturating_add(
                self.extensions
                    .capacity()
                    .saturating_mul(std::mem::size_of::<Extension>()),
            )
            .saturating_add(self.extensions.iter().fold(0usize, |total, extension| {
                total.saturating_add(extension.data.capacity())
            }))
    }

    /// Follows RFC 8446: with supported_versions, only that list counts and legacy_version is
    /// ignored; without it, a legacy_version of 1.2 or higher offers 1.2. A legacy_version of
    /// 0x0304 without the extension still gets a 1.2 answer. ProtocolVersion when legacy_version is
    /// SSL 3.0 or lower; Decode when supported_versions is malformed.
    pub(crate) fn offers_version(&self, version: u16) -> Result<bool, TlsError> {
        if self.legacy_version <= SSL30 {
            return Err(TlsError::ProtocolVersion);
        }
        match self.ext(EXT_SUPPORTED_VERSIONS) {
            Some(extension) => Ok(extension
                .as_supported_versions_client()
                .ok_or(TlsError::Decode)?
                .contains(&version)),
            None => Ok(version == TLS12 && self.legacy_version >= TLS12),
        }
    }

    /// Also checks the extensions RFC 8446 requires of a TLS 1.3 hello: with a PSK offer,
    /// psk_key_exchange_modes; without one, signature_algorithms and supported_groups.
    /// supported_groups and key_share come together or not at all. legacy_version plays no part in
    /// version negotiation, so only SSL 3.0 or lower is rejected.
    ///
    /// The PSK extension must be last: the binder covers the bytes before it, so anything after it
    /// would go unauthenticated.
    pub(crate) fn validate_tls13(&self) -> Result<(), TlsError> {
        if !self.offers_version(TLS13)? {
            return Err(TlsError::ProtocolVersion);
        }
        if self.compression_methods != [0] {
            return Err(TlsError::IllegalParameter);
        }
        if self
            .extensions
            .iter()
            .position(|extension| extension.ext_type == EXT_PRE_SHARED_KEY)
            .is_some_and(|position| position + 1 != self.extensions.len())
        {
            return Err(TlsError::IllegalParameter);
        }
        let has = |ext_type| self.ext(ext_type).is_some();
        let complete = has(EXT_SUPPORTED_GROUPS) == has(EXT_KEY_SHARE)
            && if has(EXT_PRE_SHARED_KEY) {
                has(EXT_PSK_KEY_EXCHANGE_MODES)
            } else {
                has(EXT_SUPPORTED_GROUPS) && has(EXT_SIGNATURE_ALGORITHMS)
            };
        if !complete {
            return Err(TlsError::MissingExtension);
        }
        Ok(())
    }

    /// Picks in this side's preference order. An empty `supported` means ALPN is not used, and
    /// nothing is picked when the client sent no extension. When both sides use ALPN with no
    /// overlap, the handshake ends with NoApplicationProtocol, as RFC 7301 requires.
    pub(crate) fn select_alpn(&self, supported: &[Vec<u8>]) -> Result<Option<Vec<u8>>, TlsError> {
        if supported.is_empty() {
            return Ok(None);
        }
        let Some(extension) = self.ext(EXT_ALPN) else {
            return Ok(None);
        };
        let offered = extension.as_alpn().ok_or(TlsError::Decode)?;
        supported
            .iter()
            .find(|protocol| offered.contains(protocol))
            .cloned()
            .map(Some)
            .ok_or(TlsError::NoApplicationProtocol)
    }

    /// Empty when the extension is absent.
    pub(crate) fn signature_algorithms(&self) -> Vec<u16> {
        self.ext(EXT_SIGNATURE_ALGORITHMS)
            .and_then(Extension::as_signature_algorithms)
            .unwrap_or_default()
    }

    pub(crate) fn offers_signature_scheme(&self, scheme: u16) -> bool {
        self.signature_algorithms().contains(&scheme)
    }

    /// Whether the second ClientHello after a HelloRetryRequest changed only what is allowed.
    pub(crate) fn is_valid_retry_of(&self, first: &ClientHello) -> bool {
        if self.legacy_version != first.legacy_version
            || self.random != first.random
            || self.session_id != first.session_id
            || self.cipher_suites != first.cipher_suites
            || self.compression_methods != first.compression_methods
            || self.ext(EXT_EARLY_DATA).is_some()
        {
            return false;
        }

        let unchanged = |extension: &Extension, other: &ClientHello| {
            other
                .ext(extension.ext_type)
                .is_some_and(|candidate| candidate.data == extension.data)
        };
        for extension in &first.extensions {
            if !matches!(
                extension.ext_type,
                EXT_KEY_SHARE | EXT_COOKIE | EXT_EARLY_DATA | EXT_PRE_SHARED_KEY
            ) && !unchanged(extension, self)
            {
                return false;
            }
        }
        for extension in &self.extensions {
            if !matches!(
                extension.ext_type,
                EXT_KEY_SHARE | EXT_COOKIE | EXT_PRE_SHARED_KEY
            ) && !unchanged(extension, first)
            {
                return false;
            }
        }

        let first_psks = first
            .ext(EXT_PRE_SHARED_KEY)
            .map(Extension::as_pre_shared_key_client);
        let retry_psks = self
            .ext(EXT_PRE_SHARED_KEY)
            .map(Extension::as_pre_shared_key_client);
        match (first_psks, retry_psks) {
            (Some(None), _) | (_, Some(None)) | (None, Some(Some(_))) => false,
            (_, None) => true,
            (Some(Some((first_ids, _))), Some(Some((retry_ids, _)))) => {
                let mut remaining = first_ids.as_slice();
                retry_ids.into_iter().all(|(retry_id, _)| {
                    let Some(position) = remaining
                        .iter()
                        .position(|(first_id, _)| *first_id == retry_id)
                    else {
                        return false;
                    };
                    remaining = &remaining[position + 1..];
                    true
                })
            }
        }
    }

    /// Rejects the whole hello when an extension this stack interprets is malformed. Treating it as
    /// absent would answer hellos other implementations reject, and would even send a
    /// HelloRetryRequest for a hello with a broken key share.
    pub fn parse(body: &[u8]) -> Result<ClientHello, TlsError> {
        let mut r = Reader::new(body);
        let legacy_version = r.u16()?;
        let random: [u8; 32] = r.take(32)?.try_into().map_err(|_| TlsError::Decode)?;
        let session_id = r.vec8()?.to_vec();
        if session_id.len() > 32 {
            return Err(TlsError::Decode);
        }
        let cs = r.vec16()?;
        if cs.is_empty() {
            return Err(TlsError::Decode);
        }
        let mut csr = Reader::new(cs);
        let mut cipher_suites = Vec::new();
        while !csr.is_empty() {
            cipher_suites.push(csr.u16()?);
        }
        let compression_methods = r.vec8()?.to_vec();
        if compression_methods.is_empty() {
            return Err(TlsError::Decode);
        }
        let extensions = Extension::parse_list(r.vec16()?)?;
        if extensions
            .iter()
            .any(|extension| extension.client_hello_syntax_ok() == Some(false))
        {
            return Err(TlsError::Decode);
        }

        if !r.is_empty() {
            return Err(TlsError::Decode);
        }
        Ok(ClientHello {
            legacy_version,
            random,
            session_id,
            cipher_suites,
            compression_methods,
            extensions,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u16(self.legacy_version);
        w.bytes(&self.random);
        w.vec8(|w| w.bytes(&self.session_id));
        w.vec16(|w| {
            for cs in &self.cipher_suites {
                w.u16(*cs);
            }
        });
        w.vec8(|w| w.bytes(&self.compression_methods));
        w.vec16(|w| {
            for e in &self.extensions {
                e.encode_into(w);
            }
        });
        w.buf
    }

    pub fn from_handshake(msg: &HandshakeMsg) -> Result<ClientHello, TlsError> {
        if msg.msg_type != HandshakeType::ClientHello {
            return Err(TlsError::UnexpectedMessage);
        }
        ClientHello::parse(&msg.body)
    }

    pub fn to_handshake(&self) -> HandshakeMsg {
        HandshakeMsg::new(HandshakeType::ClientHello, self.encode())
    }

    pub fn ext(&self, ext_type: u16) -> Option<&Extension> {
        Extension::find(&self.extensions, ext_type)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    pub legacy_version: u16,
    pub random: [u8; 32],
    /// The client's session ID, echoed back.
    pub session_id_echo: Vec<u8>,
    pub cipher_suite: u16,
    pub extensions: Vec<Extension>,
}

impl ServerHello {
    /// `hrr` says whether this is a HelloRetryRequest. The session ID is compared with the
    /// client's; a difference means a man in the middle changed it. An extension that cannot appear
    /// in this message is IllegalParameter when this side offered that type, since it is in the
    /// wrong place, and UnsupportedExtension when it did not. supported_versions sets the version,
    /// so legacy_version is rejected only at SSL 3.0 or lower.
    pub(crate) fn validate_tls13(&self, hello: &ClientHello, hrr: bool) -> Result<(), TlsError> {
        if self.legacy_version <= SSL30 {
            return Err(TlsError::ProtocolVersion);
        }
        if self.session_id_echo != hello.session_id {
            return Err(TlsError::IllegalParameter);
        }
        let version = self
            .ext(EXT_SUPPORTED_VERSIONS)
            .ok_or(TlsError::MissingExtension)?
            .as_supported_versions_server()
            .ok_or(TlsError::Decode)?;
        if version != TLS13 {
            return Err(TlsError::IllegalParameter);
        }
        for extension in &self.extensions {
            let allowed = matches!(extension.ext_type, EXT_SUPPORTED_VERSIONS | EXT_KEY_SHARE)
                || (hrr && extension.ext_type == EXT_COOKIE)
                || (!hrr && extension.ext_type == EXT_PRE_SHARED_KEY);
            if allowed {
                continue;
            }
            return Err(if hello.ext(extension.ext_type).is_some() {
                TlsError::IllegalParameter
            } else {
                TlsError::UnsupportedExtension
            });
        }
        Ok(())
    }

    /// RFC 8446 requires the chosen group to be among the first hello's supported groups with no
    /// key share sent for it, and the request to change something in the hello. A request with only
    /// a cookie is answered by keeping the first hello's key shares and adding the cookie. Returns
    /// the group to send a key share for in the second hello, or None for a cookie-only request.
    /// IllegalParameter when the request breaks the spec.
    pub(crate) fn validate_retry_request(
        &self,
        hello: &ClientHello,
    ) -> Result<Option<u16>, TlsError> {
        self.validate_tls13(hello, true)?;
        let selected = match self.ext(EXT_KEY_SHARE) {
            Some(extension) => Some(extension.as_key_share_hrr().ok_or(TlsError::Decode)?),
            None => None,
        };
        let offered_groups = hello
            .ext(EXT_SUPPORTED_GROUPS)
            .and_then(Extension::as_supported_groups)
            .unwrap_or_default();
        let shared_groups: Vec<u16> = hello
            .ext(EXT_KEY_SHARE)
            .and_then(Extension::as_key_share_client)
            .unwrap_or_default()
            .into_iter()
            .map(|(group, _)| group)
            .collect();
        match selected {
            Some(group) if !offered_groups.contains(&group) || shared_groups.contains(&group) => {
                Err(TlsError::IllegalParameter)
            }
            Some(group) => Ok(Some(group)),
            None if self.ext(EXT_COOKIE).is_some() => Ok(None),
            None => Err(TlsError::IllegalParameter),
        }
    }

    /// `sent` is the groups this side sent a key share for in its last hello.
    /// MissingExtension when there is no key share: this stack never offers resumption without one,
    /// so the server must send it. IllegalParameter when the server picked a group this side sent
    /// no key share for.
    pub(crate) fn key_share(&self, sent: &[u16]) -> Result<(u16, Vec<u8>), TlsError> {
        let (group, key) = self
            .ext(EXT_KEY_SHARE)
            .ok_or(TlsError::MissingExtension)?
            .as_key_share_server()
            .ok_or(TlsError::Decode)?;
        if !sent.contains(&group) {
            return Err(TlsError::IllegalParameter);
        }
        Ok((group, key))
    }

    pub fn parse(body: &[u8]) -> Result<ServerHello, TlsError> {
        let mut r = Reader::new(body);
        let legacy_version = r.u16()?;
        let random: [u8; 32] = r.take(32)?.try_into().map_err(|_| TlsError::Decode)?;
        let session_id_echo = r.vec8()?.to_vec();
        if session_id_echo.len() > 32 {
            return Err(TlsError::Decode);
        }
        let cipher_suite = r.u16()?;
        let legacy_compression = r.u8()?;
        if legacy_compression != 0 {
            return Err(TlsError::IllegalParameter);
        }
        let extensions = Extension::parse_list(r.vec16()?)?;

        if !r.is_empty() {
            return Err(TlsError::Decode);
        }
        Ok(ServerHello {
            legacy_version,
            random,
            session_id_echo,
            cipher_suite,
            extensions,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u16(self.legacy_version);
        w.bytes(&self.random);
        w.vec8(|w| w.bytes(&self.session_id_echo));
        w.u16(self.cipher_suite);
        w.u8(0);
        w.vec16(|w| {
            for e in &self.extensions {
                e.encode_into(w);
            }
        });
        w.buf
    }

    pub fn from_handshake(msg: &HandshakeMsg) -> Result<ServerHello, TlsError> {
        if msg.msg_type != HandshakeType::ServerHello {
            return Err(TlsError::UnexpectedMessage);
        }
        ServerHello::parse(&msg.body)
    }

    pub fn to_handshake(&self) -> HandshakeMsg {
        HandshakeMsg::new(HandshakeType::ServerHello, self.encode())
    }

    pub fn ext(&self, ext_type: u16) -> Option<&Extension> {
        Extension::find(&self.extensions, ext_type)
    }
}

#[cfg(test)]
#[path = "../tests/unit/msg.rs"]
mod tests;
