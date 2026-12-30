//! Blocking queries to one authoritative server, as the recursive resolver sends them, and how the
//! question's name case is checked.

use std::net::SocketAddr;
use std::time::Duration;

use onetdns_core::flight::Joined;
use onetdns_core::memory::Holder;
use onetdns_proto::Message;

use crate::flight::{authority_flights, AuthorityQueryKey};
use crate::opportunistic::{self, Encryption};
use crate::source::note_response_addr;
use crate::tcp_query::tcp_exchange;
use crate::udp::udp_exchange;
use crate::{next_id, ForwardError};

/// The bytes each table about authoritative servers may hold. Delegations let an attacker pick the
/// servers, so four tables split the share: RFC 9539 statuses, resumption tickets, and the servers
/// whose connections are not reused, one table for TCP and one for encryption.
pub(crate) fn server_table_bytes() -> usize {
    Holder::AuthorityServers.bytes() / 4
}

#[derive(Clone, Copy, PartialEq)]
/// Mixed case in queries makes spoofed answers harder to match, but the answer must echo the mix
/// exactly, so it works only with upstreams that do.
pub(crate) enum CasePolicy {
    Normalized,

    Exact,

    /// Compares ignoring case but returns the caller's form.
    MergedExact,
}

/// Queries a given server directly, as the recursive resolver does with authoritative servers.
/// Question case is merged in the response.
pub fn query_server(
    server: SocketAddr,
    request: &Message,
    timeout: Duration,
) -> Result<Message, ForwardError> {
    query_server_with_case_policy(
        server,
        request,
        timeout,
        CasePolicy::Normalized,
        AuthorityTransport::Udp,
    )
}

/// The answer's question case must match what was sent exactly: this is where 0x20 encoding is
/// checked, and a case pattern different from the random one sent is treated as spoofed and
/// dropped.
pub fn query_server_case_sensitive(
    server: SocketAddr,
    request: &Message,
    timeout: Duration,
) -> Result<Message, ForwardError> {
    query_server_with_case_policy(
        server,
        request,
        timeout,
        CasePolicy::Exact,
        AuthorityTransport::Udp,
    )
}

/// For when 0x20 encoding is off.
pub fn query_server_case_merged(
    server: SocketAddr,
    request: &Message,
    timeout: Duration,
) -> Result<Message, ForwardError> {
    query_server_with_case_policy(
        server,
        request,
        timeout,
        CasePolicy::MergedExact,
        AuthorityTransport::Udp,
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuthorityTransport {
    /// Falls back to TCP on a truncated answer.
    Udp,

    /// TCP from the start, for networks where a middlebox intercepts UDP 53 and answers itself;
    /// there, UDP answers do not come from the authoritative server.
    Tcp,

    /// Opportunistic encryption to the server's encrypted endpoint; see `OpportunisticEncryption`.
    Encrypted(Encryption),
}

/// `merge_case` compares ignoring case and returns the caller's form; otherwise names are
/// lowercased.
pub fn query_server_over(
    server: SocketAddr,
    request: &Message,
    timeout: Duration,
    transport: AuthorityTransport,
    merge_case: bool,
) -> Result<Message, ForwardError> {
    let policy = if merge_case {
        CasePolicy::MergedExact
    } else {
        CasePolicy::Normalized
    };
    query_server_with_case_policy(server, request, timeout, policy, transport)
}

fn query_server_with_case_policy(
    server: SocketAddr,
    request: &Message,
    timeout: Duration,
    policy: CasePolicy,
    transport: AuthorityTransport,
) -> Result<Message, ForwardError> {
    let normalize_key_case = policy != CasePolicy::Exact;
    let exact_wire_echo = policy != CasePolicy::Normalized;

    let wire = crate::with_query_wire(request, <[u8]>::to_vec)?;
    let joined =
        AuthorityQueryKey::for_flight(server, transport, &wire, request, normalize_key_case)
            .map(|key| authority_flights().join(key));
    let result = match joined {
        Some(Joined::Leader(leader)) => {
            let result = query_server_uncollapsed(
                server,
                request,
                timeout,
                exact_wire_echo,
                wire,
                transport,
            );
            leader.finish(&result);
            result
        }
        Some(Joined::Follower(follower)) => {
            follower.wait(timeout).unwrap_or(Err(ForwardError::Timeout))
        }
        Some(Joined::Alone) | None => {
            return query_server_uncollapsed(
                server,
                request,
                timeout,
                exact_wire_echo,
                wire,
                transport,
            );
        }
    };

    let result = conform_authority_answer(request, policy, result);
    if result.is_ok() {
        note_response_addr(server);
    }
    result
}

/// Makes a shared answer this caller's: the 0x20 check under `Exact`, and its ID, opcode, and
/// question.
pub(crate) fn conform_authority_answer(
    request: &Message,
    policy: CasePolicy,
    mut result: Result<Message, ForwardError>,
) -> Result<Message, ForwardError> {
    if policy == CasePolicy::Exact
        && result
            .as_ref()
            .is_ok_and(|response| !questions_case_exact(&request.questions, &response.questions))
    {
        result = Err(ForwardError::BadResponse);
    }
    if let Ok(response) = &mut result {
        response.header.id = request.header.id;
        response.header.opcode = request.header.opcode;
        if policy != CasePolicy::Exact {
            response.questions = request.questions.clone();
        }
    }
    result
}

/// Octet-for-octet comparison of question sections, the core of the 0x20 check.
pub(crate) fn questions_case_exact(
    sent: &[onetdns_proto::Question],
    received: &[onetdns_proto::Question],
) -> bool {
    sent.len() == received.len()
        && sent.iter().zip(received).all(|(left, right)| {
            left.qtype == right.qtype
                && left.qclass == right.qclass
                && left.name.labels().len() == right.name.labels().len()
                && left
                    .name
                    .labels()
                    .iter()
                    .zip(right.name.labels())
                    .all(|(left, right)| left == right)
        })
}

/// Exchanges directly, outside single-flight.
fn query_server_uncollapsed(
    server: SocketAddr,
    request: &Message,
    timeout: Duration,
    require_exact_question_case: bool,
    mut wire: Vec<u8>,
    transport: AuthorityTransport,
) -> Result<Message, ForwardError> {
    let wire_id = next_id();
    wire[0..2].copy_from_slice(&wire_id.to_be_bytes());
    let mut response = match transport {
        AuthorityTransport::Udp => udp_exchange(
            server,
            &wire,
            wire_id,
            request,
            timeout,
            require_exact_question_case,
        )?,
        AuthorityTransport::Tcp => tcp_exchange(server, &wire, wire_id, request, timeout)?,
        AuthorityTransport::Encrypted(encryption) => {
            opportunistic::exchange(server, encryption, &wire, wire_id, request, timeout)?
        }
    };
    response.header.id = request.header.id;
    Ok(response)
}

#[cfg(test)]
#[path = "../tests/unit/authority.rs"]
mod tests;
