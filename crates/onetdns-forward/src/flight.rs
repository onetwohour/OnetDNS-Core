//! Single-flight for authority queries: one exchange per question and server, which later callers
//! join instead of sending their own.

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use onetdns_core::flight::FlightTable;
use onetdns_proto::{Message, Name};

use crate::authority::AuthorityTransport;
use crate::ForwardError;

/// Single-flight key: destination server, transport, and normalized query wire, with the
/// transaction ID cleared and, when configured, the question name's case folded. Otherwise the same
/// query would get a new key every time and single-flight would group nothing. The transport is
/// part of it so a plaintext retry does not wait on the encrypted exchange it falls back from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct AuthorityQueryKey {
    server: SocketAddr,

    transport: AuthorityTransport,

    normalized_wire: Arc<[u8]>,
}

impl AuthorityQueryKey {
    /// From the encoded query, falling back to the message; None when the query is not grouped.
    pub(crate) fn for_flight(
        server: SocketAddr,
        transport: AuthorityTransport,
        wire: &[u8],
        request: &Message,
        normalize_question_case: bool,
    ) -> Option<Self> {
        Self::from_wire(server, transport, wire, normalize_question_case)
            .or_else(|| Self::from_request(server, transport, request, normalize_question_case))
    }

    /// `normalize_question_case` folds case for 0x20 encoding. None when the key material exceeds
    /// the limit; that query is not grouped.
    fn from_wire(
        server: SocketAddr,
        transport: AuthorityTransport,
        wire: &[u8],
        normalize_question_case: bool,
    ) -> Option<Self> {
        if wire.len() < 12 || wire.len() > MAX_AUTHORITY_FLIGHT_KEY_BYTES {
            return None;
        }
        if wire[4] != 0 || wire[5] != 1 {
            return None;
        }
        let mut normalized_wire: Arc<[u8]> = wire.into();
        let normalized = Arc::get_mut(&mut normalized_wire)?;
        normalized[0] = 0;
        normalized[1] = 0;
        if normalize_question_case {
            let mut i = 12;
            loop {
                let len = usize::from(*normalized.get(i)?);
                if len == 0 {
                    break;
                }

                if len & 0xC0 != 0 {
                    return None;
                }
                let end = i + 1 + len;
                for b in normalized.get_mut(i + 1..end)? {
                    b.make_ascii_lowercase();
                }
                i = end;
            }
        }
        Some(Self {
            server,
            transport,
            normalized_wire,
        })
    }

    fn from_request(
        server: SocketAddr,
        transport: AuthorityTransport,
        request: &Message,
        normalize_question_case: bool,
    ) -> Option<Self> {
        request.questions.first()?;
        let mut normalized = request.clone();
        normalized.header.id = 0;
        if normalize_question_case {
            for question in &mut normalized.questions {
                let labels = question
                    .name
                    .labels()
                    .iter()
                    .map(|label| label.iter().map(u8::to_ascii_lowercase).collect())
                    .collect();
                question.name = Name::from_labels(labels).ok()?;
            }
        }
        let normalized_wire = normalized.try_encode().ok()?;
        if normalized_wire.len() > MAX_AUTHORITY_FLIGHT_KEY_BYTES {
            return None;
        }
        Some(Self {
            server,
            transport,
            normalized_wire: normalized_wire.into(),
        })
    }
}

/// Without it, a cold cache would pass every concurrent query for a name straight upstream.
static AUTHORITY_FLIGHTS: OnceLock<FlightTable<AuthorityQueryKey, Result<Message, ForwardError>>> =
    OnceLock::new();
/// Past this, new queries go out ungrouped.
const MAX_AUTHORITY_FLIGHTS: usize = 1024;

/// Keeps large queries from bloating the key map.
const MAX_AUTHORITY_FLIGHT_KEY_BYTES: usize = 4_096;

/// A leader that ends without an answer gives its followers the timeout they would have waited out.
pub(crate) fn authority_flights(
) -> &'static FlightTable<AuthorityQueryKey, Result<Message, ForwardError>> {
    AUTHORITY_FLIGHTS
        .get_or_init(|| FlightTable::new(MAX_AUTHORITY_FLIGHTS, || Err(ForwardError::Timeout)))
}

/// Whether a query follows a flight to `server`.
#[cfg(test)]
pub(crate) fn flight_followed(server: SocketAddr) -> bool {
    authority_flights().is_followed(|key| key.server == server)
}

#[cfg(test)]
mod tests;
