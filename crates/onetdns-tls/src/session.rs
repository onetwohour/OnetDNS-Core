use zeroize::Zeroizing;

use crate::aead::{aead_open, aead_seal, Aead};
use crate::sys::fill_random;

/// Seven days, the most TLS 1.3 allows.
pub const MAX_TICKET_LIFETIME_SECS: u32 = 604_800;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsSession {
    pub server_name: String,

    pub suite: u16,

    pub psk: Vec<u8>,

    pub ticket: Vec<u8>,
    /// RFC 8446's ticket_age_add.
    pub lifetime_secs: u32,
    pub age_add: u32,

    pub max_early_data: u32,

    pub alpn: Option<Vec<u8>>,

    pub server_transport_params: Vec<u8>,

    pub obtained_at_ms: u64,
}

impl Drop for TlsSession {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.psk.zeroize();
    }
}

impl TlsSession {
    /// Sent as is, the age would let connections be tracked.
    pub fn obfuscated_age(&self, now_ms: u64) -> u32 {
        let age = now_ms
            .saturating_sub(self.obtained_at_ms)
            .min(u32::MAX as u64) as u32;
        age.wrapping_add(self.age_add)
    }

    pub fn is_fresh(&self, now_ms: u64) -> bool {
        let age_secs = now_ms.saturating_sub(self.obtained_at_ms) / 1000;
        age_secs < self.lifetime_secs.min(MAX_TICKET_LIFETIME_SECS) as u64
    }

    pub fn footprint(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.server_name.capacity()
            + self.psk.capacity()
            + self.ticket.capacity()
            + self.alpn.as_ref().map_or(0, Vec::capacity)
            + self.server_transport_params.capacity()
    }

    /// RFC 8446 lets a PSK go with another suite of the same hash.
    pub(crate) fn hash(&self) -> Option<crate::keyschedule::Hash> {
        crate::keyschedule::suite_params(self.suite).map(|(hash, _)| hash)
    }
}

pub(crate) struct ClientResumption {
    server_name: String,
    hash: crate::keyschedule::Hash,
    suite: u16,
    master: Vec<u8>,
    ticket: Option<(crate::msg::NewSessionTicket, u64)>,
}

impl Drop for ClientResumption {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.master.zeroize();
    }
}

impl ClientResumption {
    pub(crate) fn new(
        server_name: String,
        hash: crate::keyschedule::Hash,
        suite: u16,
        master: Vec<u8>,
    ) -> Self {
        Self {
            server_name,
            hash,
            suite,
            master,
            ticket: None,
        }
    }

    /// A ticket without a lifetime resumes nothing, so the one before stays.
    pub(crate) fn receive(&mut self, ticket: crate::msg::NewSessionTicket) {
        if ticket.lifetime_secs > 0 {
            self.ticket = Some((ticket, onetdns_core::unix_now_ms()));
        }
    }

    pub(crate) fn take_session(
        &mut self,
        alpn: Option<&[u8]>,
        server_transport_params: &[u8],
    ) -> Option<TlsSession> {
        let (ticket, obtained_at_ms) = self.ticket.take()?;
        Some(TlsSession {
            server_name: self.server_name.clone(),
            suite: self.suite,
            psk: crate::keyschedule::resumption_psk(self.hash, &self.master, &ticket.nonce),
            lifetime_secs: ticket.lifetime_secs.min(MAX_TICKET_LIFETIME_SECS),
            age_add: ticket.age_add,
            max_early_data: ticket.max_early_data(),
            ticket: ticket.ticket,
            alpn: alpn.map(<[u8]>::to_vec),
            server_transport_params: server_transport_params.to_vec(),
            obtained_at_ms,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResumptionState {
    pub server_name: Option<String>,

    pub suite: u16,
    pub psk: Vec<u8>,
    pub alpn: Option<Vec<u8>>,

    pub issued_ms: u64,
    pub age_add: u32,
    pub lifetime_secs: u32,
    pub max_early_data: u32,
}

impl Drop for ResumptionState {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.psk.zeroize();
    }
}

impl ResumptionState {
    /// RFC 8446 lets a PSK go with another suite of the same hash.
    pub(crate) fn hash(&self) -> Option<crate::keyschedule::Hash> {
        crate::keyschedule::suite_params(self.suite).map(|(hash, _)| hash)
    }

    /// RFC 8446: the reported ticket age serves only 0-RTT freshness checks.
    pub(crate) fn expired(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.issued_ms) > u64::from(self.lifetime_secs) * 1000
    }

    fn serialize(&self) -> Option<Vec<u8>> {
        if self.psk.is_empty() || self.psk.len() > u8::MAX as usize {
            return None;
        }
        if self
            .alpn
            .as_ref()
            .is_some_and(|alpn| alpn.is_empty() || alpn.len() > u8::MAX as usize)
        {
            return None;
        }
        if self.server_name.as_ref().is_some_and(|server_name| {
            server_name.is_empty() || server_name.len() > 253 || !server_name.is_ascii()
        }) {
            return None;
        }
        let mut v = Vec::new();
        v.extend_from_slice(&self.suite.to_be_bytes());
        v.push(self.psk.len() as u8);
        v.extend_from_slice(&self.psk);
        match &self.alpn {
            Some(a) => {
                v.push(a.len() as u8);
                v.extend_from_slice(a);
            }
            None => v.push(0),
        }
        match &self.server_name {
            Some(server_name) => {
                v.push(server_name.len() as u8);
                v.extend_from_slice(server_name.as_bytes());
            }
            None => v.push(0),
        }
        v.extend_from_slice(&self.issued_ms.to_be_bytes());
        v.extend_from_slice(&self.age_add.to_be_bytes());
        v.extend_from_slice(&self.lifetime_secs.to_be_bytes());
        v.extend_from_slice(&self.max_early_data.to_be_bytes());
        Some(v)
    }

    fn deserialize(b: &[u8]) -> Option<ResumptionState> {
        let suite = u16::from_be_bytes([*b.first()?, *b.get(1)?]);
        let mut i = 2usize;
        let psk_len = *b.get(i)? as usize;
        i += 1;
        let psk = b.get(i..i + psk_len)?.to_vec();
        i += psk_len;
        let alpn_len = *b.get(i)? as usize;
        i += 1;
        let alpn = if alpn_len == 0 {
            None
        } else {
            let a = b.get(i..i + alpn_len)?.to_vec();
            i += alpn_len;
            Some(a)
        };
        let server_name_len = *b.get(i)? as usize;
        i += 1;
        let server_name = if server_name_len == 0 {
            None
        } else {
            let name = b.get(i..i + server_name_len)?;
            i += server_name_len;
            let name = std::str::from_utf8(name).ok()?;
            if !name.is_ascii() {
                return None;
            }
            Some(name.to_string())
        };
        let issued_ms = u64::from_be_bytes(b.get(i..i + 8)?.try_into().ok()?);
        i += 8;
        let age_add = u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?);
        i += 4;
        let lifetime_secs = u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?);
        i += 4;
        let max_early_data = u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?);
        if b.len() != i + 4 {
            return None;
        }
        Some(ResumptionState {
            server_name,
            suite,
            psk,
            alpn,
            issued_ms,
            age_add,
            lifetime_secs,
            max_early_data,
        })
    }
}

const TICKET_AAD: &[u8] = b"onetdns-ticket-v1";

pub struct Ticketer {
    key: [u8; 32],
}

impl Ticketer {
    pub fn new() -> Self {
        let mut key = [0u8; 32];
        fill_random(&mut key);
        let ticketer = Ticketer { key };
        use zeroize::Zeroize;
        key.zeroize();
        ticketer
    }

    pub fn from_key(mut key: [u8; 32]) -> Self {
        let ticketer = Ticketer { key };
        use zeroize::Zeroize;
        key.zeroize();
        ticketer
    }

    /// Opens every ticket and forges new ones: only for the process that takes over.
    pub fn key(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.key)
    }

    pub fn seal(&self, state: &ResumptionState) -> Option<Vec<u8>> {
        let state = Zeroizing::new(state.serialize()?);
        let mut nonce = [0u8; 12];
        fill_random(&mut nonce);
        let sealed = aead_seal(Aead::Aes256Gcm, &self.key, &nonce, TICKET_AAD, &state);
        Some([&nonce[..], &sealed].concat())
    }

    pub fn open(&self, ticket: &[u8]) -> Option<ResumptionState> {
        let (nonce, sealed) = ticket.split_first_chunk()?;
        let state = aead_open(Aead::Aes256Gcm, &self.key, nonce, TICKET_AAD, sealed).ok()?;
        ResumptionState::deserialize(&Zeroizing::new(state))
    }
}

impl Drop for Ticketer {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.key.zeroize();
    }
}

impl Default for Ticketer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[path = "../tests/unit/session.rs"]
mod tests;
