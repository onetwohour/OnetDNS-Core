//! DoH3: DNS over HTTP/3.

use std::net::SocketAddr;
use std::sync::Arc;

use onetdns_core::token::TokenIdentity;
use onetdns_http2::server::match_doh_path;
use onetdns_quic::h3::{self, H3DnsRequest, H3Error, H3_REQUEST_CANCELLED};
use onetdns_quic::H3Connection;
use onetdns_runtime::stream::Ending;
use onetdns_runtime::Transport;

use super::doh::{admit, http_freshness_secs};
use super::quic::{record, Protocol, Query};
use crate::native::NativeServer;

pub(super) struct Doh3 {
    pub path: String,
    /// Knows which path tokens a client entry lists.
    pub handler: Arc<NativeServer>,
}

impl Doh3 {
    /// See [`admit`].
    fn admit(
        &self,
        request: &H3DnsRequest,
        client: SocketAddr,
    ) -> Result<Option<TokenIdentity>, &'static str> {
        let token = match_doh_path(request.path(), &self.path).ok_or("404")?;
        let transport = Self::TRANSPORT.name();
        admit(&self.handler, transport, client, request.wire(), token)
    }
}

impl Protocol for Doh3 {
    type Conn = H3Connection;

    const TRANSPORT: Transport = Transport::DoH3;
    const UNANSWERED: u64 = H3_REQUEST_CANCELLED;

    fn next_query(
        &self,
        h3: &mut H3Connection,
        client: SocketAddr,
        ceiling: usize,
    ) -> Option<Query> {
        loop {
            let request = match h3.next_request(ceiling) {
                Ok(request) => request?,
                Err(error) => {
                    record::<Self>("quic_connection", client, error);
                    return None;
                }
            };
            let stream = request.stream_id;
            match self.admit(&request, client) {
                Ok(token) => {
                    return Some(Query {
                        stream,
                        wire: request.into_wire(),
                        token,
                    })
                }
                Err(status) => {
                    // A client that gave up on the stream needs no status.
                    let _ = h3.send_status(stream, status.as_bytes());
                }
            }
        }
    }

    fn frame(wire: &[u8]) -> Vec<u8> {
        h3::answer(wire, http_freshness_secs(wire))
    }

    fn close(why: Ending) -> (u64, &'static str) {
        let error = match why {
            Ending::Stopped => H3Error::NoError,
            Ending::Overload => H3Error::ExcessiveLoad,
        };
        (error.code(), error.reason())
    }

    fn go_away(h3: &mut H3Connection) -> bool {
        h3.go_away().is_ok()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/transport/doh3.rs"]
mod tests;
