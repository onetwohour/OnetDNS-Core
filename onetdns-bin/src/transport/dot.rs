//! DNS over TLS: the messages of DNS over TCP in TLS records.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use onetdns_runtime::stream::Messages;
use onetdns_runtime::Transport;
use onetdns_tls::TlsConnection;

use super::tls::Protocol;
use crate::native::NativeServer;

pub(super) struct Dot(pub Arc<NativeServer>);

impl Protocol for Dot {
    type Session = Messages;

    const NAME: &'static str = onetdns_core::Transport::DoT.name();

    fn ignores(&self, source: IpAddr) -> bool {
        self.0.drops_source(source)
    }

    fn start(self: &Arc<Self>, client: SocketAddr, tls: &TlsConnection) -> Messages {
        let identity = tls.client_auth_identity().map(Box::from);
        Messages::new(client, Transport::DoT, identity)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/transport/dot.rs"]
mod tests;
