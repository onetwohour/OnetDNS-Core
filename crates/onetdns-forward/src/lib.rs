//! Forwarding to upstreams over plain and encrypted transports. Each transport has its own module
//! (doh, dot, doq, doh3); forwarder picks upstreams and fails over, reactor does the same for many
//! queries on one thread, and authority and authority_query send the recursive resolver's queries
//! to authoritative servers.
//!
//! Never pass an upstream's AD bit through: that would vouch to clients for DNSSEC authenticity
//! this server did not check.

mod authority;
mod authority_query;
mod bootstrap;
mod classify;
mod connect;
mod deadline;
mod dnscrypt;
mod doh;
mod doh3;
mod doq;
mod dot;
mod flight;
mod forwarder;
mod idle;
pub mod odoh;
pub mod ohttp;
mod opportunistic;
mod quicdrive;
#[cfg(unix)]
pub mod reactor;
mod socks5;
mod source;
mod stats;
mod tcp_query;
#[cfg(test)]
mod testing;
mod trust;
mod udp;
mod upstream;

pub use authority::{
    query_server, query_server_case_merged, query_server_case_sensitive, query_server_over,
    AuthorityTransport,
};
pub use authority_query::{wait_any, AuthorityQuery};
pub use bootstrap::resolve_via_bootstrap;
pub use connect::{outgoing_bind, set_query_source, trial_query_source, TrialSource};
pub use forwarder::{Forwarder, Strategy};
pub use onetdns_proto::Message;
pub use onetdns_tls::TrustStore;
pub use opportunistic::{encrypted_servers, EncryptedRoute, Encryption, OpportunisticEncryption};
pub use socks5::Socks5Proxy;
pub use source::{
    clear_response_source, note_cache_hit, note_response_source, restore_response_source,
    take_response_source, ResponseSource, SourceLabel,
};
pub use stats::{ForwardStats, UpstreamStatReport};
pub use trust::{clear_revocation_hook, set_key_exchange_policy, set_revocation_hook};
pub use udp::UPSTREAM_UDP_PAYLOAD;
pub use upstream::{Endpoint, Transport, Upstream};

use std::cell::RefCell;
use std::io::ErrorKind;
use std::sync::atomic::{AtomicUsize, Ordering};

use onetdns_proto::{RecordType, Writer};

/// Counts one more, unless `count` is already at `max`.
fn reserve_within(count: &AtomicUsize, max: usize) -> bool {
    count
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            (n < max).then_some(n + 1)
        })
        .is_ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardError {
    /// No upstream left to try.
    NoUpstream,

    Timeout,

    Io(String),

    /// The response does not match the query, which may also mean spoofing.
    BadResponse,

    /// No socket or thread was free to ask with, or no memory to take the answer in. Says nothing
    /// about the upstream.
    Busy,
}

impl std::fmt::Display for ForwardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ForwardError::NoUpstream => write!(f, "No upstream DNS server available"),
            ForwardError::Timeout => write!(f, "Upstream DNS server timed out"),
            ForwardError::Io(s) => write!(f, "I/O error talking to the upstream DNS server: {s}"),
            ForwardError::BadResponse => {
                write!(
                    f,
                    "Upstream DNS server sent a response that does not match the query"
                )
            }
            ForwardError::Busy => write!(
                f,
                "No socket or memory was free to ask the upstream DNS server"
            ),
        }
    }
}

impl std::error::Error for ForwardError {}

/// A request whose connection failed, or whose server left it unprocessed.
pub(crate) struct Lost {
    pub(crate) error: ForwardError,
    /// The server left the request unprocessed, so a new connection may still answer it.
    unprocessed: bool,
}

impl Lost {
    pub(crate) fn unprocessed(error: ForwardError) -> Self {
        Lost {
            error,
            unprocessed: true,
        }
    }

    /// Whether to ask the request again on a new connection: the lost connection was `kept` from
    /// before and may have died while idle, or the server left the request unprocessed. A
    /// connection opened for the request that loses it shows the server failing.
    pub(crate) fn asks_again(&self, kept: bool) -> bool {
        kept || self.unprocessed
    }
}

impl From<ForwardError> for Lost {
    fn from(error: ForwardError) -> Self {
        Lost {
            error,
            unprocessed: false,
        }
    }
}

pub(crate) fn question_matches(req: &Message, resp: &Message) -> bool {
    req.questions.len() == resp.questions.len()
        && req.questions.iter().zip(&resp.questions).all(|(a, b)| {
            a.qtype == b.qtype && a.qclass == b.qclass && a.name.eq_ignore_case(&b.name)
        })
}

/// Both ID and question must match; otherwise anyone's response would enter this server's cache.
pub(crate) fn validate_response(
    request: &Message,
    response: &Message,
    expected_id: Option<u16>,
) -> Result<(), ForwardError> {
    if !response.header.response
        || response.header.opcode != request.header.opcode
        || expected_id.is_some_and(|id| response.header.id != id)
        || !question_matches(request, response)
    {
        return Err(ForwardError::BadResponse);
    }
    Ok(())
}

/// Takes `age`, the seconds an HTTP cache held a DoH answer, off its TTLs, as RFC 8484 has a DoH
/// client do, so the answer expires when it would have at the server.
pub(crate) fn age_answer(answer: &mut Message, age: u32) {
    let records = answer
        .answers
        .iter_mut()
        .chain(&mut answer.authorities)
        .chain(&mut answer.additionals);
    for record in records.filter(|record| record.rtype != RecordType::OPT) {
        record.ttl = record.ttl.saturating_sub(age);
    }
}

/// `QuotaExceeded` means `onetdns_core::upstream` had no socket to give, so nothing was sent.
pub(crate) fn io_err(e: std::io::Error) -> ForwardError {
    match e.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => ForwardError::Timeout,
        ErrorKind::QuotaExceeded => ForwardError::Busy,
        _ => ForwardError::Io(e.to_string()),
    }
}

/// Logs why an encrypted upstream connection failed. The reason is folded into TransportExhausted
/// on the way up, and only here is it known whether the certificate expired, the CA is unknown, or
/// the server is unreachable, which covers most encrypted upstream failures. Logs only power-of-two
/// occurrences per transport, since a dead upstream fails every query.
pub(crate) fn note_upstream_connect_failure(
    transport: &'static str,
    addr: impl std::fmt::Display,
    server_name: &str,
    error: &impl std::fmt::Display,
) {
    use std::sync::atomic::{AtomicU64, Ordering};
    /// Per transport: dot, doh, doq, doh3, dnscrypt.
    static COUNTS: [AtomicU64; 5] = [
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
    ];
    let slot = match transport {
        "dot" => 0,
        "doh" => 1,
        "doq" => 2,
        "dnscrypt" => 4,
        _ => 3,
    };
    let count = COUNTS[slot].fetch_add(1, Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        onetdns_core::warn!(event = "forward.upstream_connect_failed", transport = transport, addr = %addr, server_name = server_name, count = count, %error, "Could not connect to the encrypted upstream DNS server");
    }
}

/// Must be secure random: a sequential or predictable ID makes spoofed answers easy to match and
/// lowers the bar for cache poisoning.
fn next_id() -> u16 {
    u16::from_be_bytes(onetdns_core::ephemeral_random_array())
}

thread_local! {
    /// Keeps its buffer and compression table, so encoding a query allocates nothing once they
    /// have grown.
    static QUERY_WRITER: RefCell<Writer> = RefCell::new(Writer::new());
}

/// Lends `query` encoded to `use_wire`, from a buffer this thread keeps. `use_wire` must not
/// encode another query this way.
pub fn with_query_wire<R>(
    query: &Message,
    use_wire: impl FnOnce(&[u8]) -> R,
) -> Result<R, ForwardError> {
    QUERY_WRITER.with_borrow_mut(|w| {
        w.clear();
        match query.try_encode_into(w) {
            Ok(()) => Ok(use_wire(&w.buf)),
            Err(_) => Err(ForwardError::BadResponse),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kept_sockets_stop_at_the_limit_and_free_their_count() {
        let count = AtomicUsize::new(0);
        assert!((0..3).all(|_| reserve_within(&count, 3)));
        assert!(
            !reserve_within(&count, 3),
            "상한을 넘어 소켓을 보관했습니다"
        );
        assert_eq!(count.load(Ordering::Relaxed), 3);
        count.fetch_sub(1, Ordering::Relaxed);
        assert!(
            reserve_within(&count, 3),
            "돌려받은 몫을 다시 쓰지 못했습니다"
        );
    }

    #[test]
    /// The OPT TTL holds the extended rcode and flags, not a lifetime.
    fn the_age_an_http_cache_gave_comes_off_every_ttl_but_opt() {
        use onetdns_proto::{Edns, Name, RData, Record};
        let name = Name::from_str("www.example").unwrap();
        let mut answer = Message::query(0, name.clone(), RecordType::A);
        answer.answers.push(Record::new(
            name.clone(),
            600,
            RData::A([192, 0, 2, 1].into()),
        ));
        answer.authorities.push(Record::new(
            name.clone(),
            100,
            RData::A([192, 0, 2, 2].into()),
        ));
        let edns = Edns {
            dnssec_ok: true,
            ..Edns::default()
        };
        answer.additionals.push(edns.try_to_record().unwrap());
        let opt_ttl = answer.additionals[0].ttl;
        age_answer(&mut answer, 250);
        assert_eq!(
            (answer.answers[0].ttl, answer.authorities[0].ttl),
            (350, 0),
            "HTTP 캐시가 들고 있던 시간을 TTL 에서 빼지 않았습니다"
        );
        assert_eq!(answer.additionals[0].ttl, opt_ttl);
    }
}
