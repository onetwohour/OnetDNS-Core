use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::AtomicU64;
use std::sync::Mutex;

use onetdns_core::log::sampled;
use onetdns_core::memory::{map_entry_bytes, Holder};
use onetdns_core::{unix_now, MutexExt};
use onetdns_dnssec::tsig::{
    TsigError, TsigKey, TsigRecordData, UnsignedTsigError, VerifiedTsig, WireVerification,
};
use onetdns_proto::{Message, ResponseCode, Writer};
use onetdns_runtime::{answer_limit, encode_for, Transport};
use onetdns_zones::tsig::TsigKeys;

use crate::edns::edns_error_resp;
use crate::{NativeFeatures, NativeServer};

pub(crate) type TsigContext = (std::sync::Arc<TsigKey>, VerifiedTsig);

#[derive(Debug, PartialEq, Eq)]
enum SignatureUse {
    First,
    Replayed,
    NoRoom,
}

/// Full, it refuses new signatures rather than forget one that is still valid.
pub(crate) struct SeenSignatures {
    /// Two signatures sharing a digest only turn the second away.
    digests: HashSet<u64>,
    expiries: BinaryHeap<Reverse<(u64, u64)>>,
    hasher: RandomState,
    cap: usize,
}

impl SeenSignatures {
    /// Its slots in the set, and in the heap, which doubles as it grows.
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
    pub(crate) fn check_tsig(
        &self,
        request: &Message,
        raw: Option<&[u8]>,
        required: bool,
    ) -> Result<Option<TsigContext>, Message> {
        if !required && !onetdns_dnssec::tsig::contains_tsig(request) {
            return Ok(None);
        }
        let (features, authority) = (self.features.load(), self.zones.settings.load());
        verify(request, raw, required, &features, &authority.tsig_keys)
    }
}

pub(super) fn verify(
    request: &Message,
    raw: Option<&[u8]>,
    required: bool,
    features: &NativeFeatures,
    keys: &TsigKeys,
) -> Result<Option<TsigContext>, Message> {
    let signed = onetdns_dnssec::tsig::contains_tsig(request);
    if !signed && !required {
        return Ok(None);
    }
    let error = |code| {
        let mut response = edns_error_resp(request, code, features.edns_buffer);
        response.header.recursion_available = features.recursion_available(request.header.opcode);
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
    let Some(key) = keys.get(&key_name).cloned() else {
        return Err(unsigned(UnsignedTsigError::BadKey));
    };
    let Some(wire) = raw else {
        return Err(form_err());
    };
    let now = unix_now();
    match onetdns_dnssec::tsig::verify_wire_detailed(wire, &key, now, None) {
        Ok(WireVerification::Valid { tsig, .. }) => Ok(Some((key, tsig))),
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

pub(super) fn refuse_reuse(
    request: &Message,
    (key, tsig): &TsigContext,
    features: &NativeFeatures,
    seen: &Mutex<SeenSignatures>,
) -> Option<Message> {
    let mut seen = seen.lock_recover();
    let code = match seen.note(tsig.replay_key(), tsig.valid_until(), unix_now()) {
        SignatureUse::First => return None,
        SignatureUse::Replayed => {
            static REPLAYED: AtomicU64 = AtomicU64::new(0);
            if let Some(count) = sampled(&REPLAYED) {
                onetdns_core::warn!(event = "authority.tsig_replay_blocked", key = %key.name.to_ascii_lower(), count = count, "Blocked a replayed TSIG request");
            }
            ResponseCode(9)
        }
        SignatureUse::NoRoom => {
            static NO_ROOM: AtomicU64 = AtomicU64::new(0);
            if let Some(count) = sampled(&NO_ROOM) {
                onetdns_core::warn!(event = "authority.tsig_signatures_full", key = %key.name.to_ascii_lower(), count = count, "Refused a TSIG request: signatures kept against replay fill their memory share until some expire");
            }
            ResponseCode::ServFail
        }
    };
    let mut response = edns_error_resp(request, code, features.edns_buffer);
    response.header.recursion_available = features.recursion_available(request.header.opcode);
    Some(signed_tsig_error_response(response, key, tsig))
}

/// A peer whose key is unknown cannot be signed for.
pub(super) fn unsigned_tsig_error_response(
    mut response: Message,
    request_tsig: &TsigRecordData,
    error: UnsignedTsigError,
) -> Message {
    onetdns_dnssec::tsig::append_unsigned_error(&mut response, request_tsig, error);
    if response.try_encode().is_err() {
        response.question = None;
        response.additionals.clear();
        response.edns = None;
        onetdns_dnssec::tsig::append_unsigned_error(&mut response, request_tsig, error);
    }
    response
}

/// Signed as bytes, so that an answer cut to fit is signed as well.
pub(crate) fn write_signed<'o>(
    transport: Transport,
    request: &Message,
    answer: &Message,
    (key, request_tsig): &TsigContext,
    out: &'o mut Writer,
) -> &'o [u8] {
    let longest = out.limit();
    let room =
        answer_limit(transport, request.udp_size(), out).saturating_sub(key.signature_bytes());
    out.clear();
    if room >= 12 {
        out.limit_to(room);
        encode_for(transport, request, answer, out);
        out.limit_to(longest);
        onetdns_dnssec::tsig::sign_response_wire(out, key, unix_now(), request_tsig)
            .expect("the room for the signature was left");
    }
    &out.buf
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
        response.question = None;
        response.additionals.clear();
        response.edns = None;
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
        response.question = None;
        response.additionals.clear();
        response.edns = None;
        onetdns_dnssec::tsig::sign_response_message(&mut response, key, unix_now(), request_tsig)
            .expect("A minimal TSIG error response can always be encoded before signing");
    }
    response
}

#[cfg(test)]
#[path = "../../tests/unit/authority/tsig.rs"]
mod tests;
