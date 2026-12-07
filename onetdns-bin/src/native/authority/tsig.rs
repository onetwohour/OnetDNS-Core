//! TSIG checks on authoritative requests and the error responses for failed ones.

use std::sync::atomic::AtomicU64;

use onetdns_core::log::sampled;
use onetdns_core::{unix_now, MutexExt};
use onetdns_proto::{Message, ResponseCode};

use crate::native::response::{edns_error_resp, error_resp};
use crate::native::NativeServer;

/// The key a request was verified with; the response must be signed with the same key.
pub(super) type TsigContext = (
    onetdns_dnssec::tsig::TsigKey,
    onetdns_dnssec::tsig::VerifiedTsig,
);

impl NativeServer {
    /// Remembers each signature so a captured request cannot be replayed.
    pub(crate) fn check_tsig(
        &self,
        request: &Message,
        raw: Option<&[u8]>,
        required: bool,
        replay_protected: bool,
    ) -> Result<Option<TsigContext>, Message> {
        let authority = self.authority.load();
        // TSIG error responses echo the request's OPT too, placed before the signature so the MAC
        // covers it.
        let edns_buffer = self.features.load().edns_buffer;
        if onetdns_dnssec::tsig::contains_tsig(request) {
            let Some(key_name) = onetdns_dnssec::tsig::peek_key_name(request) else {
                return Err(edns_error_resp(request, ResponseCode::FormErr, edns_buffer));
            };
            let Some(key) = crate::tsig::find_name(&authority.tsig_keys, &key_name).cloned() else {
                let request_tsig = match onetdns_dnssec::tsig::request_data(request) {
                    Ok(data) => data,
                    Err(_) => {
                        return Err(edns_error_resp(request, ResponseCode::FormErr, edns_buffer))
                    }
                };
                return Err(unsigned_tsig_error_response(
                    request,
                    &request_tsig,
                    onetdns_dnssec::tsig::UnsignedTsigError::BadKey,
                    edns_buffer,
                ));
            };
            let now = unix_now();
            let verified = match raw {
                Some(wire) => onetdns_dnssec::tsig::verify_wire_detailed(wire, &key, now, None),
                None => return Err(edns_error_resp(request, ResponseCode::FormErr, edns_buffer)),
            };
            match verified {
                Ok(onetdns_dnssec::tsig::WireVerification::Valid { tsig, .. }) => {
                    if replay_protected {
                        let mut replay_key = key.name.to_ascii_lower().into_bytes();
                        replay_key.push(0);
                        replay_key.extend_from_slice(tsig.mac());
                        let mut replay = self.tsig_replay.lock_recover();
                        if replay
                            .peek(&replay_key)
                            .is_some_and(|expires| *expires >= now)
                        {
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
                        replay.put(replay_key, tsig.valid_until());
                    }
                    Ok(Some((key, tsig)))
                }
                Ok(onetdns_dnssec::tsig::WireVerification::BadTime { tsig, .. }) => Err(
                    signed_badtime_response(request, &key, &tsig, now, edns_buffer),
                ),
                Err(
                    onetdns_dnssec::tsig::TsigError::Missing
                    | onetdns_dnssec::tsig::TsigError::InvalidMessage,
                ) => Err(edns_error_resp(request, ResponseCode::FormErr, edns_buffer)),
                Err(
                    error @ (onetdns_dnssec::tsig::TsigError::BadKey
                    | onetdns_dnssec::tsig::TsigError::BadAlg
                    | onetdns_dnssec::tsig::TsigError::BadSig),
                ) => {
                    let request_tsig = match onetdns_dnssec::tsig::request_data(request) {
                        Ok(data) => data,
                        Err(_) => {
                            return Err(edns_error_resp(
                                request,
                                ResponseCode::FormErr,
                                edns_buffer,
                            ))
                        }
                    };
                    let response_error = if matches!(
                        error,
                        onetdns_dnssec::tsig::TsigError::BadKey
                            | onetdns_dnssec::tsig::TsigError::BadAlg
                    ) {
                        onetdns_dnssec::tsig::UnsignedTsigError::BadKey
                    } else {
                        onetdns_dnssec::tsig::UnsignedTsigError::BadSig
                    };
                    Err(unsigned_tsig_error_response(
                        request,
                        &request_tsig,
                        response_error,
                        edns_buffer,
                    ))
                }
                Err(onetdns_dnssec::tsig::TsigError::BadTime) => {
                    unreachable!("Detailed TSIG verification keeps the BADTIME context")
                }
            }
        } else if required {
            Err(error_resp(request, ResponseCode::Refused))
        } else {
            Ok(None)
        }
    }
}

/// A peer whose key is unknown cannot be signed for.
pub(super) fn unsigned_tsig_error_response(
    request: &Message,
    request_tsig: &onetdns_dnssec::tsig::TsigRecordData,
    error: onetdns_dnssec::tsig::UnsignedTsigError,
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
    key: &onetdns_dnssec::tsig::TsigKey,
    request_tsig: &onetdns_dnssec::tsig::VerifiedTsig,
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
    key: &onetdns_dnssec::tsig::TsigKey,
    request_tsig: &onetdns_dnssec::tsig::VerifiedTsig,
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
