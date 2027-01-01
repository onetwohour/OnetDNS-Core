//! Never pass an upstream's AD bit on: this server has not checked what it claims.

mod bootstrap;
mod classify;
mod connect;
mod deadline;
mod dnscrypt;
mod exchange;
mod forwarder;
mod framing;
mod idle;
pub mod odoh;
pub mod ohttp;
mod opportunistic;
mod probe;
mod protocol;
mod quic;
pub mod reactor;
mod reply;
mod sealed;
mod socks5;
mod stats;
mod stream;
#[cfg(test)]
#[path = "../tests/unit/testing/mod.rs"]
mod testing;
mod trust;
mod udp;
mod upstream;

pub use bootstrap::resolve_via_bootstrap;
pub use connect::{outgoing_bind, set_query_source, trial_query_source, TrialSource};
pub use deadline::{Resend, MIN_PATIENCE};
pub use exchange::ConnectionExchange;
pub use forwarder::{Forwarder, Strategy};
pub use onetdns_proto::Message;
pub use onetdns_tls::TrustStore;
pub use opportunistic::{encrypted_servers, EncryptedRoute, Encryption, OpportunisticEncryption};
pub use socks5::Socks5Proxy;
pub use stats::UpstreamStatReport;
pub use trust::{clear_revocation_hook, set_key_exchange_policy, set_revocation_hook};
pub use udp::UPSTREAM_UDP_PAYLOAD;
pub use upstream::{Endpoint, HttpServer, HttpVersion, Transport, Upstream};

use std::cell::RefCell;
use std::io::ErrorKind;

use onetdns_proto::{Question, RecordType, Writer};
use onetdns_tls::TlsError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardError {
    NoUpstream,

    Timeout,

    Io(String),

    Tls(TlsError),

    Certificate(String),

    BadResponse,

    /// Says nothing about the upstream.
    Busy,
}

impl std::fmt::Display for ForwardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ForwardError::NoUpstream => write!(f, "No upstream DNS server available"),
            ForwardError::Timeout => write!(f, "Upstream DNS server timed out"),
            ForwardError::Io(s) | ForwardError::Certificate(s) => {
                write!(f, "I/O error talking to the upstream DNS server: {s}")
            }
            ForwardError::Tls(error) => write!(
                f,
                "I/O error talking to the upstream DNS server: TLS handshake failed: {error}"
            ),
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

impl From<std::io::Error> for ForwardError {
    /// `QuotaExceeded` means there was no socket to give, so nothing was sent.
    fn from(error: std::io::Error) -> Self {
        match error.kind() {
            ErrorKind::WouldBlock | ErrorKind::TimedOut => ForwardError::Timeout,
            ErrorKind::QuotaExceeded => ForwardError::Busy,
            _ => ForwardError::Io(error.to_string()),
        }
    }
}

pub(crate) struct Lost {
    pub(crate) error: ForwardError,
    unprocessed: bool,
}

impl Lost {
    pub(crate) fn unprocessed(error: ForwardError) -> Self {
        Lost {
            error,
            unprocessed: true,
        }
    }

    /// A connection opened for the request that loses it shows the server failing.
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

/// Whatever case the names are in: a server may fold what it echoes.
pub fn answers(question: &Question, response: &Message, id: Option<u16>) -> bool {
    let own = |echoed: &Question| {
        echoed.qtype == question.qtype
            && echoed.qclass == question.qclass
            && echoed.name.eq_ignore_case(&question.name)
    };
    response.header.response
        && response.header.opcode == 0
        && id.is_none_or(|id| response.header.id == id)
        && matches!(&response.questions[..], [echoed] if own(echoed))
}

pub(crate) fn validate_response(
    request: &Message,
    response: &Message,
    expected_id: Option<u16>,
) -> Result<(), ForwardError> {
    match &request.questions[..] {
        [question] if answers(question, response, expected_id) => Ok(()),
        _ => Err(ForwardError::BadResponse),
    }
}

/// RFC 8484: the answer expires when it would have at the server.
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

/// Only here is the reason known, and a dead upstream fails every query.
pub(crate) fn note_upstream_connect_failure(
    transport: &'static str,
    addr: impl std::fmt::Display,
    server_name: &str,
    error: &impl std::fmt::Display,
) {
    use std::sync::atomic::{AtomicU64, Ordering};
    const TRANSPORTS: [&str; 8] = [
        "tcp", "dot", "doh", "doq", "doh3", "dnscrypt", "odoh", "ohttp",
    ];
    static COUNTS: [AtomicU64; TRANSPORTS.len()] = [const { AtomicU64::new(0) }; TRANSPORTS.len()];
    let slot = TRANSPORTS.iter().position(|known| *known == transport);
    let count = COUNTS[slot.unwrap_or(0)].fetch_add(1, Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        onetdns_core::warn!(event = "forward.upstream_connect_failed", transport = transport, addr = %addr, server_name = server_name, count = count, %error, "Could not connect to the upstream DNS server");
    }
}

/// A predictable ID makes spoofed answers easy to match.
fn next_id() -> u16 {
    u16::from_be_bytes(onetdns_core::ephemeral_random_array())
}

thread_local! {
    static QUERY_WRITER: RefCell<Writer> = RefCell::new(Writer::new());
}

/// `use_wire` must not encode another query this way.
pub(crate) fn with_query_wire<R>(
    query: &Message,
    use_wire: impl FnOnce(&[u8]) -> R,
) -> Result<R, ForwardError> {
    QUERY_WRITER.with_borrow_mut(|w| {
        w.clear();
        match query.try_encode_query_into(w, UPSTREAM_UDP_PAYLOAD) {
            Ok(()) => Ok(use_wire(&w.buf)),
            Err(_) => Err(ForwardError::BadResponse),
        }
    })
}

#[cfg(test)]
#[path = "../tests/unit/root.rs"]
mod tests;
