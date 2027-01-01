use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::instant_after;
use onetdns_http2::ObliviousMedia;
use onetdns_tls::{TlsError, TrustStore};

use super::Token;
use crate::reply::Reply;
use crate::stats::UpstreamStat;
use crate::upstream::Endpoint;
use crate::{ForwardError, Lost};

pub use super::link::{Destination, LinkServer, LinkTry, Links, Protocol, Reached};

pub struct RelayServer {
    name: String,
    path: String,
    media: ObliviousMedia,
    trust: Arc<TrustStore>,
    stat: Arc<UpstreamStat>,
}

impl RelayServer {
    pub fn new(name: String, path: String, media: ObliviousMedia, trust: Arc<TrustStore>) -> Self {
        Self {
            name,
            path,
            media,
            trust,
            stat: Arc::default(),
        }
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn media(&self) -> ObliviousMedia {
        self.media
    }

    pub(super) fn sockets(&self) -> usize {
        usize::from(!self.stat.keeps_answering())
    }
}

pub struct RelayRequest {
    pub to: Arc<RelayServer>,
    pub addr: SocketAddr,
    pub message: Vec<u8>,
    pub timeout: Duration,
}

impl RelayRequest {
    fn send(
        &self,
        slot: usize,
        avoid: Option<usize>,
        links: &mut Links,
        now: Instant,
    ) -> Result<LinkTry, RelayError> {
        let server = &self.to;
        let endpoint = Endpoint::Direct(self.addr);
        let asked = LinkServer {
            endpoint: &endpoint,
            name: &server.name,
            path: &server.path,
            protocol: Protocol::Http2(Some(server.media)),
        };
        let to = Destination {
            server: asked,
            key: asked.key(),
            stat: &server.stat,
            trust: &server.trust,
            timeout: self.timeout,
            shared: true,
        };
        loop {
            match LinkTry::start(to, slot, &self.message, avoid, links, now) {
                Err(ForwardError::Busy) if links.close_idle() => {}
                sent => return sent.map_err(|error| RelayError::of(&error, Reached::Nothing)),
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Relayed {
    Message(Vec<u8>),
    Status(u16),
}

/// Named as the error types of RFC 9209.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayError {
    ConnectionRefused,
    ConnectionTimeout,
    ConnectionTerminated,
    TlsCertificate,
    TlsProtocol,
    HttpProtocol,
    HttpResponseTimeout,
    ProxyInternal,
}

impl RelayError {
    pub fn proxy_status(self) -> &'static str {
        match self {
            RelayError::ConnectionRefused => "connection_refused",
            RelayError::ConnectionTimeout => "connection_timeout",
            RelayError::ConnectionTerminated => "connection_terminated",
            RelayError::TlsCertificate => "tls_certificate_error",
            RelayError::TlsProtocol => "tls_protocol_error",
            RelayError::HttpProtocol => "http_protocol_error",
            RelayError::HttpResponseTimeout => "http_response_timeout",
            RelayError::ProxyInternal => "proxy_internal_error",
        }
    }

    fn of(error: &ForwardError, reached: Reached) -> Self {
        match error {
            ForwardError::Certificate(_)
            | ForwardError::Tls(
                TlsError::BadCert
                | TlsError::UnknownCa
                | TlsError::CertificateExpired
                | TlsError::CertificateUnknown,
            ) => RelayError::TlsCertificate,
            ForwardError::Tls(_) => RelayError::TlsProtocol,
            ForwardError::BadResponse => RelayError::HttpProtocol,
            ForwardError::Busy | ForwardError::NoUpstream => RelayError::ProxyInternal,
            ForwardError::Timeout if reached == Reached::Service => RelayError::HttpResponseTimeout,
            ForwardError::Timeout => RelayError::ConnectionTimeout,
            ForwardError::Io(_) if reached == Reached::Nothing => RelayError::ConnectionRefused,
            ForwardError::Io(_) => RelayError::ConnectionTerminated,
        }
    }
}

impl std::fmt::Display for RelayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.proxy_status())
    }
}

pub(super) struct Relay {
    pub token: Token,
    pub deadline: Instant,
    request: Arc<RelayRequest>,
    started: Instant,
    slot: usize,
    sent: LinkTry,
}

impl Relay {
    pub(super) fn start(
        request: &Arc<RelayRequest>,
        token: Token,
        slot: usize,
        links: &mut Links,
        now: Instant,
    ) -> Result<Self, RelayError> {
        Ok(Self {
            token,
            deadline: instant_after(now, request.timeout),
            sent: request.send(slot, None, links, now)?,
            request: request.clone(),
            started: now,
            slot,
        })
    }

    pub(super) fn advance(
        &mut self,
        links: &mut Links,
        now: Instant,
    ) -> Option<Result<Relayed, RelayError>> {
        let lost = match self.sent.advance(self.deadline, links, now)? {
            Ok(Reply::Dns { message, .. }) => {
                let elapsed = now.saturating_duration_since(self.started);
                let stat = &self.request.to.stat;
                stat.record(elapsed, self.sent.waited(), true);
                return Some(Ok(Relayed::Message(message)));
            }
            Ok(Reply::Status(200) | Reply::Reset) => return Some(Err(RelayError::HttpProtocol)),
            Ok(Reply::Status(status)) => return Some(Ok(Relayed::Status(status))),
            Ok(Reply::NoRoom) => return Some(Err(RelayError::ProxyInternal)),
            Ok(Reply::Refused) => {
                Lost::unprocessed(ForwardError::Io("The request was left unprocessed".into()))
            }
            Err(lost) => lost,
        };
        self.sent.leave(links);
        if self.deadline <= now || !self.may_ask_again(&lost) {
            return Some(Err(RelayError::of(&lost.error, self.sent.reached())));
        }
        let avoid = Some(self.sent.index());
        match self.request.send(self.slot, avoid, links, now) {
            Ok(sent) => {
                self.sent = sent;
                None
            }
            Err(error) => Some(Err(error)),
        }
    }

    /// RFC 9458 forbids sending a request again that the gateway may have seen.
    fn may_ask_again(&self, lost: &Lost) -> bool {
        match self.request.to.media {
            ObliviousMedia::Odoh => self.sent.asks_again(lost),
            ObliviousMedia::Ohttp => self.sent.asks_again_unseen(lost),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/reactor/relay.rs"]
mod tests;
