//! TSIG checks on authoritative requests and the error responses for failed ones.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::AtomicU64;

use onetdns_core::log::sampled;
use onetdns_core::memory::{map_entry_bytes, Holder};
use onetdns_core::{unix_now, MutexExt};
use onetdns_dnssec::tsig::{
    TsigError, TsigKey, TsigRecordData, UnsignedTsigError, VerifiedTsig, WireVerification,
};
use onetdns_proto::{Message, ResponseCode};

use crate::native::response::edns_error_resp;
use crate::native::NativeServer;

/// The key a request was verified with; the response must be signed with the same key.
pub(super) type TsigContext = (std::sync::Arc<TsigKey>, VerifiedTsig);

#[derive(Debug, PartialEq, Eq)]
enum SignatureUse {
    /// Not seen before; it is remembered until it expires.
    First,
    Replayed,
    /// Not seen before, and there is no room to remember it.
    NoRoom,
}

/// Signatures of replay-protected requests, each kept until it expires so none is accepted twice.
/// Full, it turns new signatures away rather than forget one that is still valid.
pub(crate) struct SeenSignatures {
    /// Seeded digests of replay keys. Two signatures sharing one only turn the second away.
    digests: HashSet<u64>,
    /// (expiry, digest), the soonest first.
    expiries: BinaryHeap<Reverse<(u64, u64)>>,
    hasher: RandomState,
    cap: usize,
}

impl SeenSignatures {
    /// What one signature holds: its slots in the set, and in the heap, which doubles as it grows.
    const ENTRY_BYTES: usize = map_entry_bytes::<u64>() + 2 * size_of::<Reverse<(u64, u64)>>();

    pub(crate) fn new() -> Self {
        Self::with_cap(Holder::TsigSignatures.bytes() / Self::ENTRY_BYTES)
    }

    fn with_cap(cap: usize) -> Self {
        Self {
            digests: HashSet::new(),
            expiries: BinaryHeap::new(),
            hasher: RandomState::new(),
            cap,
        }
    }

    /// `signature` is a [`VerifiedTsig::replay_key`], valid until `expiry`.
    fn note(&mut self, signature: &[u8], expiry: u64, now: u64) -> SignatureUse {
        while let Some(&Reverse((soonest, digest))) = self.expiries.peek() {
            if soonest >= now {
                break;
            }
            self.expiries.pop();
            self.digests.remove(&digest);
        }
        let digest = self.hasher.hash_one(signature);
        if self.digests.contains(&digest) {
            return SignatureUse::Replayed;
        }
        if self.digests.len() >= self.cap
            || self.digests.try_reserve(1).is_err()
            || self.expiries.try_reserve(1).is_err()
        {
            return SignatureUse::NoRoom;
        }
        self.digests.insert(digest);
        self.expiries.push(Reverse((expiry, digest)));
        SignatureUse::First
    }
}

impl NativeServer {
    /// With `replay_protected`, each signature is accepted only once.
    pub(crate) fn check_tsig(
        &self,
        request: &Message,
        raw: Option<&[u8]>,
        required: bool,
        replay_protected: bool,
    ) -> Result<Option<TsigContext>, Message> {
        let signed = onetdns_dnssec::tsig::contains_tsig(request);
        if !signed && !required {
            return Ok(None);
        }
        // Error responses echo the request's OPT and get RA before any signature, which covers
        // both.
        let features = self.features.load();
        let error = |code| {
            let mut response = edns_error_resp(request, code, features.edns_buffer);
            response.header.recursion_available =
                features.recursion_available(request.header.opcode);
            response
        };
        if !signed {
            return Err(error(ResponseCode::Refused));
        }
        let form_err = || error(ResponseCode::FormErr);
        let unsigned = |tsig_error| match onetdns_dnssec::tsig::request_data(request) {
            Ok(request_tsig) => {
                unsigned_tsig_error_response(error(ResponseCode(9)), &request_tsig, tsig_error)
            }
            Err(_) => form_err(),
        };
        let Some(key_name) = onetdns_dnssec::tsig::peek_key_name(request) else {
            return Err(form_err());
        };
        let authority = self.authority.load();
        let Some(key) = authority.tsig_keys.get(&key_name).cloned() else {
            return Err(unsigned(UnsignedTsigError::BadKey));
        };
        let Some(wire) = raw else {
            return Err(form_err());
        };
        let now = unix_now();
        match onetdns_dnssec::tsig::verify_wire_detailed(wire, &key, now, None) {
            Ok(WireVerification::Valid { tsig, .. }) => {
                if replay_protected {
                    if let Some(code) = self.reuse_refusal(&key, &tsig, now) {
                        return Err(signed_tsig_error_response(error(code), &key, &tsig));
                    }
                }
                Ok(Some((key, tsig)))
            }
            Ok(WireVerification::BadTime { tsig, .. }) => Err(signed_badtime_response(
                error(ResponseCode(9)),
                &key,
                &tsig,
                now,
            )),
            Err(TsigError::Missing | TsigError::InvalidMessage) => Err(form_err()),
            Err(TsigError::BadKey | TsigError::BadAlg) => Err(unsigned(UnsignedTsigError::BadKey)),
            Err(TsigError::BadSig) => Err(unsigned(UnsignedTsigError::BadSig)),
            Err(TsigError::BadTime { .. }) => {
                unreachable!("Detailed TSIG verification keeps the BADTIME context")
            }
        }
    }

    /// Remembers the signature of a replay-protected request until it expires, or says how to
    /// refuse the request: NOTAUTH for a signature already used, SERVFAIL when there is no room to
    /// remember it.
    fn reuse_refusal(&self, key: &TsigKey, tsig: &VerifiedTsig, now: u64) -> Option<ResponseCode> {
        let noted =
            self.seen_signatures
                .lock_recover()
                .note(tsig.replay_key(), tsig.valid_until(), now);
        match noted {
            SignatureUse::First => None,
            SignatureUse::Replayed => {
                static REPLAYED: AtomicU64 = AtomicU64::new(0);
                if let Some(count) = sampled(&REPLAYED) {
                    onetdns_core::warn!(event = "authority.tsig_replay_blocked", key = %key.name.to_ascii_lower(), count = count, "Blocked a replayed TSIG request");
                }
                Some(ResponseCode(9))
            }
            SignatureUse::NoRoom => {
                static NO_ROOM: AtomicU64 = AtomicU64::new(0);
                if let Some(count) = sampled(&NO_ROOM) {
                    onetdns_core::warn!(event = "authority.tsig_signatures_full", key = %key.name.to_ascii_lower(), count = count, "Refused a TSIG request: signatures kept against replay fill their memory share until some expire");
                }
                Some(ResponseCode::ServFail)
            }
        }
    }
}

/// A peer whose key is unknown cannot be signed for.
pub(super) fn unsigned_tsig_error_response(
    mut response: Message,
    request_tsig: &TsigRecordData,
    error: UnsignedTsigError,
) -> Message {
    onetdns_dnssec::tsig::append_unsigned_error(&mut response, request_tsig, error);
    if response.try_encode().is_err() {
        response.questions.clear();
        response.additionals.clear();
        onetdns_dnssec::tsig::append_unsigned_error(&mut response, request_tsig, error);
    }
    response
}

/// Carries this server's time so the peer can correct its clock.
fn signed_badtime_response(
    mut response: Message,
    key: &TsigKey,
    request_tsig: &VerifiedTsig,
    server_now: u64,
) -> Message {
    if onetdns_dnssec::tsig::sign_badtime_response(&mut response, key, request_tsig, server_now)
        .is_err()
    {
        response.questions.clear();
        response.additionals.clear();
        onetdns_dnssec::tsig::sign_badtime_response(&mut response, key, request_tsig, server_now)
            .expect("A minimal BADTIME response can always be encoded before TSIG signing");
    }
    response
}

pub(super) fn signed_tsig_error_response(
    mut response: Message,
    key: &TsigKey,
    request_tsig: &VerifiedTsig,
) -> Message {
    if onetdns_dnssec::tsig::sign_response_message(&mut response, key, unix_now(), request_tsig)
        .is_err()
    {
        response.questions.clear();
        response.additionals.clear();
        onetdns_dnssec::tsig::sign_response_message(&mut response, key, unix_now(), request_tsig)
            .expect("A minimal TSIG error response can always be encoded before signing");
    }
    response
}

#[cfg(test)]
mod tests {
    use super::{SeenSignatures, SignatureUse};

    #[test]
    fn a_signature_stays_refused_until_it_expires() {
        let mut seen = SeenSignatures::with_cap(4);
        assert_eq!(seen.note(b"first", 100, 40), SignatureUse::First);
        assert_eq!(
            seen.note(b"first", 100, 100),
            SignatureUse::Replayed,
            "유효 시간의 마지막 초에 다시 쓴 서명을 받았습니다"
        );
        assert_eq!(seen.note(b"other", 100, 100), SignatureUse::First);
        assert_eq!(
            seen.note(b"first", 100, 101),
            SignatureUse::First,
            "끝난 서명을 잊지 않았습니다"
        );
    }

    #[test]
    fn a_full_record_turns_new_signatures_away_and_forgets_none() {
        let mut seen = SeenSignatures::with_cap(2);
        assert_eq!(seen.note(b"soon", 100, 0), SignatureUse::First);
        assert_eq!(seen.note(b"late", 200, 0), SignatureUse::First);
        assert_eq!(
            seen.note(b"new", 300, 50),
            SignatureUse::NoRoom,
            "다 찬 기록이 새 서명을 받았습니다"
        );
        assert_eq!(
            seen.note(b"soon", 100, 50),
            SignatureUse::Replayed,
            "자리를 내려고 아직 유효한 서명을 잊었습니다"
        );
        assert_eq!(
            seen.note(b"new", 300, 101),
            SignatureUse::First,
            "끝난 서명의 자리를 새 서명에 내주지 않았습니다"
        );
        assert_eq!(seen.note(b"late", 200, 101), SignatureUse::Replayed);
    }
}
