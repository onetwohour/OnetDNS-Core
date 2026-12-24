//! Session resumption: the resumption state goes into a ticket given to the client, and the server
//! restores it by opening the ticket instead of remembering it.
//!
//! Tickets are encrypted and authenticated; otherwise a client could make up resumption state and
//! this side would trust it.

use crate::sys::fill_random;

/// Seven days, the most TLS 1.3 allows.
pub const MAX_TICKET_LIFETIME_SECS: u32 = 604_800;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsSession {
    /// Not reused for another SNI.
    pub server_name: String,

    pub suite: u16,

    pub psk: Vec<u8>,

    pub ticket: Vec<u8>,
    /// Added to hide the age.
    pub lifetime_secs: u32,
    pub age_add: u32,

    pub max_early_data: u32,

    pub alpn: Option<Vec<u8>>,

    pub server_transport_params: Vec<u8>,

    /// The age is measured from here.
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

    /// Bytes the session holds in memory, itself and its allocations, counted by capacity.
    pub fn footprint(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.server_name.capacity()
            + self.psk.capacity()
            + self.ticket.capacity()
            + self.alpn.as_ref().map_or(0, Vec::capacity)
            + self.server_transport_params.capacity()
    }

    /// None for an unknown suite. RFC 8446 lets a PSK be used with another suite that has the same
    /// hash.
    pub(crate) fn hash(&self) -> Option<crate::keyschedule::Hash> {
        crate::keyschedule::suite_params(self.suite).map(|(hash, _)| hash)
    }
}

/// What a client keeps to resume: the secret its handshake ended with and the newest ticket the
/// server sent. It resumes with one session, so a newer ticket replaces the one before, and only
/// the ticket taken costs a PSK derivation.
pub(crate) struct ClientResumption {
    server_name: String,
    hash: crate::keyschedule::Hash,
    suite: u16,
    /// Covers the handshake through the server Finished.
    master: Vec<u8>,
    /// The newest ticket and when it came, until taken.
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

    /// The session from the newest ticket since the last call.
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
/// Resumption state carried inside a ticket.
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
    /// Same rule as `TlsSession::hash`.
    pub(crate) fn hash(&self) -> Option<crate::keyschedule::Hash> {
        crate::keyschedule::suite_params(self.suite).map(|(hash, _)| hash)
    }

    /// Past its lifetime. The ticket age the client reports serves only 0-RTT freshness checks
    /// (RFC 8446), which this crate does not make.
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

    /// Opens every ticket sealed with it and forges new ones, so it goes only to a process taking
    /// over this one's listeners. Never store it.
    pub fn key(&self) -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new(self.key)
    }

    pub fn seal(&self, state: &ResumptionState) -> Option<Vec<u8>> {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        let cipher = aes_gcm::Aes256Gcm::new_from_slice(&self.key)
            .expect("Session encryption key must be 32 bytes");
        let mut nonce = [0u8; 12];
        fill_random(&mut nonce);
        let mut plaintext = state.serialize()?;
        let encrypted = cipher.encrypt(
            (&nonce).into(),
            Payload {
                msg: &plaintext,
                aad: b"onetdns-ticket-v1",
            },
        );
        use zeroize::Zeroize;
        plaintext.zeroize();
        let ct = encrypted.ok()?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ct);
        Some(out)
    }

    /// None when authentication fails; tickets from another server or tampered ones stop here.
    pub fn open(&self, ticket: &[u8]) -> Option<ResumptionState> {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        if ticket.len() < 12 + 16 {
            return None;
        }
        let cipher = aes_gcm::Aes256Gcm::new_from_slice(&self.key).ok()?;
        let nonce: [u8; 12] = ticket[..12].try_into().ok()?;
        let mut pt = cipher
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: &ticket[12..],
                    aad: b"onetdns-ticket-v1",
                },
            )
            .ok()?;
        let state = ResumptionState::deserialize(&pt);
        use zeroize::Zeroize;
        pt.zeroize();
        state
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
mod tests {
    use super::*;

    fn sample_state() -> ResumptionState {
        ResumptionState {
            server_name: Some("dns.example".to_string()),
            suite: 0x1301,
            psk: vec![7u8; 32],
            alpn: Some(b"doq".to_vec()),
            issued_ms: 1_700_000_000_000,
            age_add: 0xDEADBEEF,
            lifetime_secs: 7200,
            max_early_data: 0xffff_ffff,
        }
    }

    #[test]
    fn ticket_seal_open_roundtrip() {
        let t = Ticketer::new();
        let st = sample_state();
        let ticket = t.seal(&st).unwrap();
        assert_eq!(t.open(&ticket), Some(st));
    }

    #[test]
    fn a_ticketer_built_from_the_key_opens_the_tickets() {
        let t = Ticketer::new();
        let st = sample_state();
        let ticket = t.seal(&st).unwrap();
        assert_eq!(Ticketer::from_key(*t.key()).open(&ticket), Some(st));
    }

    #[test]
    fn tampered_or_foreign_ticket_rejected() {
        let t = Ticketer::new();
        let mut ticket = t.seal(&sample_state()).unwrap();
        let n = ticket.len();
        ticket[n - 1] ^= 0xFF;
        assert_eq!(t.open(&ticket), None, "변조 티켓은 열리지 않아야");

        let other = Ticketer::new();
        let foreign = other.seal(&sample_state()).unwrap();
        assert_eq!(t.open(&foreign), None, "다른 STEK 티켓은 열리지 않아야");
        assert_eq!(t.open(&[0u8; 8]), None, "짧은 티켓 거부");
    }

    #[test]
    fn state_alpn_none_roundtrip() {
        let t = Ticketer::from_key([9u8; 32]);
        let mut st = sample_state();
        st.alpn = None;
        let ticket = t.seal(&st).unwrap();
        assert_eq!(t.open(&ticket), Some(st));
    }

    #[test]
    fn oversized_or_empty_length_prefixed_state_is_rejected() {
        let t = Ticketer::from_key([9u8; 32]);
        let mut st = sample_state();
        st.psk.clear();
        assert!(t.seal(&st).is_none());

        st.psk = vec![7; u8::MAX as usize + 1];
        assert!(t.seal(&st).is_none());

        st.psk = vec![7; 32];
        st.alpn = Some(Vec::new());
        assert!(t.seal(&st).is_none());

        st.alpn = Some(vec![b'a'; u8::MAX as usize + 1]);
        assert!(t.seal(&st).is_none());

        st.alpn = None;
        st.server_name = Some(String::new());
        assert!(t.seal(&st).is_none());
        st.server_name = Some("a".repeat(254));
        assert!(t.seal(&st).is_none());
        st.server_name = Some("한글.example".to_string());
        assert!(t.seal(&st).is_none());
    }

    #[test]
    fn obfuscated_age_wraps() {
        let s = TlsSession {
            server_name: "dns.example".to_string(),
            suite: 0x1301,
            psk: vec![],
            ticket: vec![],
            lifetime_secs: 10,
            age_add: u32::MAX,
            max_early_data: 0,
            alpn: None,
            server_transport_params: vec![],
            obtained_at_ms: 1000,
        };

        assert_eq!(s.obfuscated_age(3000), 2000u32.wrapping_add(u32::MAX));
        assert!(s.is_fresh(1000 + 9_999));
        assert!(!s.is_fresh(1000 + 10_000));
    }

    #[test]
    /// Even when the server states a longer lifetime.
    fn ticket_freshness_never_exceeds_seven_days() {
        let mut session = TlsSession {
            server_name: "dns.example".to_string(),
            suite: 0x1301,
            psk: vec![1; 32],
            ticket: vec![2],
            lifetime_secs: u32::MAX,
            age_add: 0,
            max_early_data: 0,
            alpn: None,
            server_transport_params: Vec::new(),
            obtained_at_ms: 1_000,
        };
        assert!(session.is_fresh(1_000 + 604_799_000));
        assert!(!session.is_fresh(1_000 + 604_800_000));
        session.lifetime_secs = 60;
        assert!(!session.is_fresh(1_000 + 60_000));
    }
}
