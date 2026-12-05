//! Resumption with a ticket: the session a client offers, its binder, and whether the server
//! takes it.

use crate::config::{ClientConfig, ServerConfig};
use crate::handshake::HandshakeMsg;
use crate::keyschedule::{suite_params, Hash, KeySchedule, Transcript};
use crate::msg::consts::*;
use crate::msg::{ClientHello, Extension};
use crate::TlsError;

/// A session the blocking client can offer now.
pub(super) fn fresh_client_session(cfg: &ClientConfig) -> Option<&crate::session::TlsSession> {
    cfg.session.as_ref().filter(|session| {
        session.server_name == cfg.server_name
            && session.is_fresh(onetdns_core::unix_now_ms())
            && suite_params(session.suite).is_some()
            && session
                .alpn
                .as_ref()
                .is_none_or(|alpn| cfg.alpn.contains(alpn))
    })
}

/// Replaces the PSK binder placeholder with the real value.
pub(super) fn encode_client_hello(
    hello: &ClientHello,
    session: Option<&crate::session::TlsSession>,
    binder_prefix: &[u8],
) -> Result<Vec<u8>, TlsError> {
    let mut wire = hello.to_handshake().encode();
    let Some(session) = session else {
        return Ok(wire);
    };
    let (hash, _) = suite_params(session.suite).ok_or(TlsError::Internal)?;
    let binders_len = 2 + 1 + hash.len();
    if wire.len() <= binders_len {
        return Err(TlsError::Internal);
    }
    let mut binder_transcript = Transcript::new(hash);
    binder_transcript.update(binder_prefix);
    binder_transcript.update(&wire[..wire.len() - binders_len]);
    let truncated_hash = binder_transcript.hash();
    let schedule = KeySchedule::new_with_psk(hash, &session.psk);
    let binder = schedule.psk_binder(&truncated_hash);
    let offset = wire.len() - binder.len();
    wire[offset..].copy_from_slice(&binder);
    Ok(wire)
}

/// `hash` belongs to the chosen suite; RFC 8446 allows a PSK with any suite of the same hash,
/// not only the ticket's.
pub(super) fn accept_client_psk(
    cfg: &ServerConfig,
    hello: &ClientHello,
    message: &HandshakeMsg,
    hash: Hash,
    negotiated_alpn: &Option<Vec<u8>>,
    binder_prefix: &[u8],
) -> Result<Option<crate::session::ResumptionState>, TlsError> {
    let Some(resumption) = &cfg.resumption else {
        return Ok(None);
    };
    if cfg.client_ca.is_some()
        || !hello
            .ext(EXT_PSK_KEY_EXCHANGE_MODES)
            .and_then(Extension::as_psk_modes)
            .is_some_and(|modes| modes.contains(&PSK_DHE_KE))
    {
        return Ok(None);
    }
    let Some((identities, binders)) = hello
        .ext(EXT_PRE_SHARED_KEY)
        .and_then(Extension::as_pre_shared_key_client)
    else {
        return Ok(None);
    };
    let (Some((identity, obfuscated_age)), Some(binder)) = (identities.first(), binders.first())
    else {
        return Ok(None);
    };
    let Some(state) = resumption.ticketer.open(identity) else {
        return Ok(None);
    };
    let offered_server_name = hello
        .ext(EXT_SERVER_NAME)
        .and_then(Extension::as_server_name);
    if state.server_name != offered_server_name
        || state.alpn != *negotiated_alpn
        || state.hash() != Some(hash)
    {
        return Ok(None);
    }

    let wire = message.encode();
    let binders_len = 2 + binders.iter().map(|value| 1 + value.len()).sum::<usize>();
    if wire.len() <= binders_len {
        return Ok(None);
    }
    let mut binder_transcript = Transcript::new(hash);
    binder_transcript.update(binder_prefix);
    binder_transcript.update(&wire[..wire.len() - binders_len]);
    let truncated_hash = binder_transcript.hash();
    let schedule = KeySchedule::new_with_psk(hash, &state.psk);
    let expected = schedule.psk_binder(&truncated_hash);
    if !crate::keyschedule::ct_eq(&expected, binder) {
        return Err(TlsError::BadSignature);
    }

    let now = onetdns_core::unix_now_ms();
    let server_age = now.saturating_sub(state.issued_ms);
    let client_age = obfuscated_age.wrapping_sub(state.age_add) as u64;
    if server_age > state.lifetime_secs as u64 * 1000 || client_age.abs_diff(server_age) > 10_000 {
        return Ok(None);
    }
    Ok(Some(state))
}

#[cfg(test)]
mod tests;
