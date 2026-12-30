//! The extensions hellos and tickets carry: the type and length container, and the encoders
//! and readers for the types this stack interprets.

use super::consts::*;
use crate::tls12::{EXT_EC_POINT_FORMATS, EXT_EXTENDED_MASTER_SECRET, EXT_RENEGOTIATION_INFO};
use crate::wire::{Reader, Writer};
use crate::TlsError;

/// Whether `name` fits server_name, where RFC 6066 has a DNS host name: 253 bytes of text at most.
pub(crate) fn is_host_name(name: &[u8]) -> bool {
    !name.is_empty() && name.len() <= 253 && name.is_ascii() && !name.contains(&0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    pub ext_type: u16,
    pub data: Vec<u8>,
}

impl Extension {
    pub fn new(ext_type: u16, data: Vec<u8>) -> Self {
        Self { ext_type, data }
    }

    pub fn encode_into(&self, w: &mut Writer) {
        w.u16(self.ext_type);
        w.vec16(|w| w.bytes(&self.data));
    }

    /// Rejects duplicates.
    pub fn parse_list(bytes: &[u8]) -> Result<Vec<Extension>, TlsError> {
        let mut r = Reader::new(bytes);
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        while !r.is_empty() {
            let ext_type = r.u16()?;
            if !seen.insert(ext_type) {
                return Err(TlsError::Decode);
            }
            let data = r.vec16()?.to_vec();
            out.push(Extension { ext_type, data });
        }
        Ok(out)
    }

    pub(crate) fn parse_vector(bytes: &[u8]) -> Result<Vec<Extension>, TlsError> {
        let mut reader = Reader::new(bytes);
        let extensions = Self::parse_list(reader.vec16()?)?;
        if !reader.is_empty() {
            return Err(TlsError::Decode);
        }
        Ok(extensions)
    }

    pub fn find(exts: &[Extension], ext_type: u16) -> Option<&Extension> {
        exts.iter().find(|e| e.ext_type == ext_type)
    }

    pub fn supported_versions_client(versions: &[u16]) -> Extension {
        let mut w = Writer::new();
        w.vec8(|w| {
            for v in versions {
                w.u16(*v);
            }
        });
        Extension::new(EXT_SUPPORTED_VERSIONS, w.buf)
    }

    pub fn supported_versions_server(version: u16) -> Extension {
        let mut w = Writer::new();
        w.u16(version);
        Extension::new(EXT_SUPPORTED_VERSIONS, w.buf)
    }

    pub fn key_share_client(entries: &[(u16, Vec<u8>)]) -> Extension {
        let mut w = Writer::new();
        w.vec16(|w| {
            for (g, k) in entries {
                w.u16(*g);
                w.vec16(|w| w.bytes(k));
            }
        });
        Extension::new(EXT_KEY_SHARE, w.buf)
    }

    pub fn key_share_server(group: u16, key: &[u8]) -> Extension {
        let mut w = Writer::new();
        w.u16(group);
        w.vec16(|w| w.bytes(key));
        Extension::new(EXT_KEY_SHARE, w.buf)
    }

    pub fn supported_groups(groups: &[u16]) -> Extension {
        let mut w = Writer::new();
        w.vec16(|w| {
            for g in groups {
                w.u16(*g);
            }
        });
        Extension::new(EXT_SUPPORTED_GROUPS, w.buf)
    }

    pub fn signature_algorithms(schemes: &[u16]) -> Extension {
        let mut w = Writer::new();
        w.vec16(|w| {
            for s in schemes {
                w.u16(*s);
            }
        });
        Extension::new(EXT_SIGNATURE_ALGORITHMS, w.buf)
    }

    pub fn server_name(host: &str) -> Extension {
        let mut w = Writer::new();
        w.vec16(|w| {
            w.u8(0);
            w.vec16(|w| w.bytes(host.as_bytes()));
        });
        Extension::new(EXT_SERVER_NAME, w.buf)
    }

    pub fn alpn(protocols: &[&[u8]]) -> Extension {
        let mut w = Writer::new();
        w.vec16(|w| {
            for p in protocols {
                w.vec8(|w| w.bytes(p));
            }
        });
        Extension::new(EXT_ALPN, w.buf)
    }

    pub fn psk_key_exchange_modes(modes: &[u8]) -> Extension {
        let mut w = Writer::new();
        w.vec8(|w| w.bytes(modes));
        Extension::new(EXT_PSK_KEY_EXCHANGE_MODES, w.buf)
    }

    pub fn pre_shared_key_client(
        identity: &[u8],
        obfuscated_age: u32,
        binder_len: usize,
    ) -> Extension {
        let mut w = Writer::new();
        w.vec16(|w| {
            w.vec16(|w| w.bytes(identity));
            w.u32(obfuscated_age);
        });
        w.vec16(|w| {
            w.vec8(|w| w.bytes(&vec![0u8; binder_len]));
        });
        Extension::new(EXT_PRE_SHARED_KEY, w.buf)
    }

    pub fn pre_shared_key_server(selected: u16) -> Extension {
        let mut w = Writer::new();
        w.u16(selected);
        Extension::new(EXT_PRE_SHARED_KEY, w.buf)
    }

    pub fn early_data() -> Extension {
        Extension::new(EXT_EARLY_DATA, Vec::new())
    }

    pub fn early_data_nst(max: u32) -> Extension {
        let mut w = Writer::new();
        w.u32(max);
        Extension::new(EXT_EARLY_DATA, w.buf)
    }

    pub fn key_share_hrr(group: u16) -> Extension {
        let mut w = Writer::new();
        w.u16(group);
        Extension::new(EXT_KEY_SHARE, w.buf)
    }

    pub fn as_key_share_hrr(&self) -> Option<u16> {
        let mut r = Reader::new(&self.data);
        let group = r.u16().ok()?;
        r.is_empty().then_some(group)
    }

    pub fn cookie(data: &[u8]) -> Extension {
        let mut w = Writer::new();
        w.vec16(|w| w.bytes(data));
        Extension::new(EXT_COOKIE, w.buf)
    }

    pub fn as_cookie(&self) -> Option<Vec<u8>> {
        let mut r = Reader::new(&self.data);
        let cookie = r.vec16().ok()?.to_vec();
        (!cookie.is_empty() && r.is_empty()).then_some(cookie)
    }

    pub fn as_supported_versions_client(&self) -> Option<Vec<u16>> {
        let mut r = Reader::new(&self.data);
        let list = r.vec8().ok()?;
        if !r.is_empty() || list.is_empty() {
            return None;
        }
        let mut lr = Reader::new(list);
        let mut out = Vec::new();
        while !lr.is_empty() {
            out.push(lr.u16().ok()?);
        }
        Some(out)
    }

    pub fn as_supported_versions_server(&self) -> Option<u16> {
        let mut r = Reader::new(&self.data);
        let version = r.u16().ok()?;
        r.is_empty().then_some(version)
    }

    pub fn as_key_share_client(&self) -> Option<Vec<(u16, Vec<u8>)>> {
        let mut r = Reader::new(&self.data);
        let list = r.vec16().ok()?;
        if !r.is_empty() {
            return None;
        }
        let mut lr = Reader::new(list);
        let mut out = Vec::new();
        while !lr.is_empty() {
            let group = lr.u16().ok()?;
            let key = lr.vec16().ok()?.to_vec();
            if key.is_empty() {
                return None;
            }
            out.push((group, key));
        }
        Some(out)
    }

    pub fn as_key_share_server(&self) -> Option<(u16, Vec<u8>)> {
        let mut r = Reader::new(&self.data);
        let group = r.u16().ok()?;
        let key = r.vec16().ok()?.to_vec();
        (!key.is_empty() && r.is_empty()).then_some((group, key))
    }

    /// None when malformed or when no usable host name is present.
    pub fn as_server_name(&self) -> Option<String> {
        self.parse_server_name().ok().flatten()
    }

    /// An error when malformed; None when no entry holds a host name. The list and the host name
    /// must not be empty, and there must be only one host name entry. Entries of other types are
    /// read as length-prefixed values too.
    fn parse_server_name(&self) -> Result<Option<String>, TlsError> {
        let mut r = Reader::new(&self.data);
        let list = r.vec16()?;
        if !r.is_empty() || list.is_empty() {
            return Err(TlsError::Decode);
        }
        let mut lr = Reader::new(list);
        let mut host: Option<&[u8]> = None;
        while !lr.is_empty() {
            let ntype = lr.u8()?;
            let name = lr.vec16()?;
            if ntype == 0 {
                if name.is_empty() || host.is_some() {
                    return Err(TlsError::Decode);
                }
                host = Some(name);
            }
        }
        let name = host.filter(|name| is_host_name(name));
        Ok(name.and_then(|name| String::from_utf8(name.to_vec()).ok()))
    }

    pub fn as_alpn(&self) -> Option<Vec<Vec<u8>>> {
        let mut r = Reader::new(&self.data);
        let list = r.vec16().ok()?;
        if !r.is_empty() || list.is_empty() {
            return None;
        }
        let mut lr = Reader::new(list);
        let mut out = Vec::new();
        while !lr.is_empty() {
            let protocol = lr.vec8().ok()?.to_vec();
            if protocol.is_empty() {
                return None;
            }
            out.push(protocol);
        }
        Some(out)
    }

    /// Returns one protocol from `offered`. UnsupportedExtension when it came without an offer,
    /// Decode when malformed, IllegalParameter when it is not exactly one or not in the offered
    /// list.
    pub(crate) fn selected_alpn(&self, offered: &[Vec<u8>]) -> Result<Vec<u8>, TlsError> {
        if offered.is_empty() {
            return Err(TlsError::UnsupportedExtension);
        }
        let mut protocols = self.as_alpn().ok_or(TlsError::Decode)?;
        if protocols.len() != 1 || !offered.contains(&protocols[0]) {
            return Err(TlsError::IllegalParameter);
        }
        Ok(protocols.remove(0))
    }

    pub fn as_psk_modes(&self) -> Option<Vec<u8>> {
        let mut r = Reader::new(&self.data);
        let modes = r.vec8().ok()?.to_vec();
        (!modes.is_empty() && r.is_empty()).then_some(modes)
    }

    pub fn as_ec_point_formats(&self) -> Option<Vec<u8>> {
        let mut r = Reader::new(&self.data);
        let formats = r.vec8().ok()?.to_vec();
        (!formats.is_empty() && r.is_empty()).then_some(formats)
    }

    pub fn as_supported_groups(&self) -> Option<Vec<u16>> {
        let mut r = Reader::new(&self.data);
        let list = r.vec16().ok()?;
        if !r.is_empty() || list.is_empty() {
            return None;
        }
        let mut lr = Reader::new(list);
        let mut out = Vec::new();
        while !lr.is_empty() {
            out.push(lr.u16().ok()?);
        }
        Some(out)
    }

    pub fn as_signature_algorithms(&self) -> Option<Vec<u16>> {
        let mut reader = Reader::new(&self.data);
        let list = reader.vec16().ok()?;
        if !reader.is_empty() || list.is_empty() {
            return None;
        }
        let mut list_reader = Reader::new(list);
        let mut algorithms = Vec::new();
        while !list_reader.is_empty() {
            algorithms.push(list_reader.u16().ok()?);
        }
        Some(algorithms)
    }

    pub fn as_pre_shared_key_client(&self) -> Option<(Vec<(Vec<u8>, u32)>, Vec<Vec<u8>>)> {
        let mut r = Reader::new(&self.data);
        let ids_raw = r.vec16().ok()?;
        let mut ir = Reader::new(ids_raw);
        let mut identities = Vec::new();
        while !ir.is_empty() {
            let identity = ir.vec16().ok()?.to_vec();
            if identity.is_empty() {
                return None;
            }
            let age = ir.u32().ok()?;
            identities.push((identity, age));
        }
        let binders_raw = r.vec16().ok()?;
        if !r.is_empty() || identities.is_empty() {
            return None;
        }
        let mut br = Reader::new(binders_raw);
        let mut binders = Vec::new();
        while !br.is_empty() {
            let binder = br.vec8().ok()?.to_vec();
            if binder.len() < 32 {
                return None;
            }
            binders.push(binder);
        }
        (identities.len() == binders.len()).then_some((identities, binders))
    }

    pub fn as_pre_shared_key_server(&self) -> Option<u16> {
        let mut r = Reader::new(&self.data);
        let selected = r.u16().ok()?;
        r.is_empty().then_some(selected)
    }

    pub fn as_early_data_max(&self) -> Option<u32> {
        let mut r = Reader::new(&self.data);
        let max = r.u32().ok()?;
        r.is_empty().then_some(max)
    }

    /// None for types this stack does not interpret, which are passed over unread as RFC 8446
    /// requires. QUIC transport parameters are read by the QUIC layer, so they count as not
    /// interpreted here.
    pub fn client_hello_syntax_ok(&self) -> Option<bool> {
        let ok = match self.ext_type {
            EXT_SERVER_NAME => self.parse_server_name().is_ok(),
            EXT_SUPPORTED_GROUPS => self.as_supported_groups().is_some(),
            EXT_SIGNATURE_ALGORITHMS => self.as_signature_algorithms().is_some(),
            EXT_ALPN => self.as_alpn().is_some(),
            EXT_EXTENDED_MASTER_SECRET | EXT_EARLY_DATA => self.data.is_empty(),
            EXT_PRE_SHARED_KEY => self.as_pre_shared_key_client().is_some(),
            EXT_SUPPORTED_VERSIONS => self.as_supported_versions_client().is_some(),
            EXT_COOKIE => self.as_cookie().is_some(),
            EXT_PSK_KEY_EXCHANGE_MODES => self.as_psk_modes().is_some(),
            EXT_KEY_SHARE => self.as_key_share_client().is_some(),
            EXT_RENEGOTIATION_INFO => {
                let mut r = Reader::new(&self.data);
                r.vec8().is_ok() && r.is_empty()
            }
            EXT_EC_POINT_FORMATS => self.as_ec_point_formats().is_some(),
            _ => return None,
        };
        Some(ok)
    }
}
