//! TSIG checks on authoritative requests and the error responses for failed ones.

use std::sync::atomic::AtomicU64;

use onetdns_core::log::sampled;
use onetdns_core::{unix_now, MutexExt};
use onetdns_dnssec::tsig::{
    TsigError, TsigKey, TsigRecordData, UnsignedTsigError, VerifiedTsig, WireVerification,
};
use onetdns_proto::{Message, ResponseCode};

use crate::native::response::{edns_error_resp, error_resp};
use crate::native::NativeServer;

/// The key a request was verified with; the response must be signed with the same key.
pub(super) type TsigContext = (TsigKey, VerifiedTsig);

impl NativeServer {
    /// With `replay_protected`, each signature is accepted only once.
    pub(crate) fn check_tsig(
        &self,
        request: &Message,
        raw: Option<&[u8]>,
        required: bool,
        replay_protected: bool,
    ) -> Result<Option<TsigContext>, Message> {
        if !onetdns_dnssec::tsig::contains_tsig(request) {
            return if required {
                Err(error_resp(request, ResponseCode::Refused))
            } else {
                Ok(None)
            };
        }
        // TSIG error responses echo the request's OPT too, placed before the signature so the MAC
        // covers it.
        let edns_buffer = self.features.load().edns_buffer;
        let form_err = || edns_error_resp(request, ResponseCode::FormErr, edns_buffer);
        let unsigned = |error| match onetdns_dnssec::tsig::request_data(request) {
            Ok(request_tsig) => {
                unsigned_tsig_error_response(request, &request_tsig, error, edns_buffer)
            }
            Err(_) => form_err(),
        };
        let Some(key_name) = onetdns_dnssec::tsig::peek_key_name(request) else {
            return Err(form_err());
        };
        let authority = self.authority.load();
        let Some(key) = crate::zones::tsig::find_name(&authority.tsig_keys, &key_name).cloned()
        else {
            return Err(unsigned(UnsignedTsigError::BadKey));
        };
        let Some(wire) = raw else {
            return Err(form_err());
        };
        let now = unix_now();
        match onetdns_dnssec::tsig::verify_wire_detailed(wire, &key, now, None) {
            Ok(WireVerification::Valid { tsig, .. }) => {
                if replay_protected && !self.first_tsig_use(&key, &tsig, now) {
                    static REPLAYED: AtomicU64 = AtomicU64::new(0);
                    if let Some(count) = sampled(&REPLAYED) {
                        onetdns_core::warn!(event = "authority.tsig_replay_blocked", key = %key.name.to_ascii_lower(), count = count, "Blocked a replayed TSIG request");
                    }
                    return Err(signed_tsig_error_response(
                        request,
                        &key,
                        &tsig,
                        ResponseCode(9),
                        edns_buffer,
                    ));
                }
                Ok(Some((key, tsig)))
            }
            Ok(WireVerification::BadTime { tsig, .. }) => Err(signed_badtime_response(
                request,
                &key,
                &tsig,
                now,
                edns_buffer,
            )),
            Err(TsigError::Missing | TsigError::InvalidMessage) => Err(form_err()),
            Err(TsigError::BadKey | TsigError::BadAlg) => Err(unsigned(UnsignedTsigError::BadKey)),
            Err(TsigError::BadSig) => Err(unsigned(UnsignedTsigError::BadSig)),
            Err(TsigError::BadTime { .. }) => {
                unreachable!("Detailed TSIG verification keeps the BADTIME context")
            }
        }
    }

    /// Remembers the signature until it expires; false when it was already used.
    fn first_tsig_use(&self, key: &TsigKey, tsig: &VerifiedTsig, now: u64) -> bool {
        let mut replay_key = key.name.to_ascii_lower().into_bytes();
        replay_key.push(0);
        replay_key.extend_from_slice(tsig.mac());
        let mut replay = self.tsig_replay.lock_recover();
        if replay
            .peek(&replay_key)
            .is_some_and(|expires| *expires >= now)
        {
            return false;
        }
        replay.put(replay_key, tsig.valid_until());
        true
    }
}

/// A peer whose key is unknown cannot be signed for.
pub(super) fn unsigned_tsig_error_response(
    request: &Message,
    request_tsig: &TsigRecordData,
    error: UnsignedTsigError,
    udp_payload: u16,
) -> Message {
    let mut response = edns_error_resp(request, ResponseCode(9), udp_payload);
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
    request: &Message,
    key: &TsigKey,
    request_tsig: &VerifiedTsig,
    server_now: u64,
    udp_payload: u16,
) -> Message {
    let mut response = edns_error_resp(request, ResponseCode(9), udp_payload);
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
    request: &Message,
    key: &TsigKey,
    request_tsig: &VerifiedTsig,
    code: ResponseCode,
    udp_payload: u16,
) -> Message {
    let mut response = edns_error_resp(request, code, udp_payload);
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
