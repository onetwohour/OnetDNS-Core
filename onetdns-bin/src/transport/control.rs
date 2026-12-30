//! The management API over TLS.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use onetdns_control::{ControlConnection, ControlServer};
use onetdns_core::SnapshotCell;
use onetdns_runtime::stream::Service;
use onetdns_tls::{ServerConfig, TlsConnection};

use super::tls::{Protocol, TlsService};

struct HttpsControl {
    server: Arc<ControlServer>,
    /// The listener's.
    port: u16,
}

impl Protocol for HttpsControl {
    type Session = ControlConnection;

    const NAME: &'static str = "control";

    fn ignores(&self, _source: IpAddr) -> bool {
        false
    }

    fn start(self: &Arc<Self>, client: SocketAddr, _tls: &TlsConnection) -> ControlConnection {
        self.server.connect(client, self.port, true)
    }
}

pub(crate) fn https(
    certificate: Arc<SnapshotCell<ServerConfig>>,
    server: Arc<ControlServer>,
    port: u16,
) -> impl Service {
    TlsService::new(certificate, HttpsControl { server, port })
}
