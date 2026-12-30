//! DNS over TLS: the messages of DNS over TCP in TLS records.

use std::net::SocketAddr;
use std::sync::Arc;

use onetdns_runtime::stream::Messages;
use onetdns_runtime::Transport;
use onetdns_tls::TlsConnection;

use super::tls::Protocol;

pub(super) struct Dot;

impl Protocol for Dot {
    type Session = Messages;

    const TRANSPORT: Transport = Transport::DoT;

    fn start(self: &Arc<Self>, client: SocketAddr, tls: &TlsConnection) -> Messages {
        let identity = tls.client_auth_identity().map(Box::from);
        Messages::new(client, Self::TRANSPORT, identity)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/transport/dot.rs"]
mod tests;
