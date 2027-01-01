use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use onetdns_control::{ControlConnection, ControlServer};
use onetdns_http2::{Need, H1, H2};
use onetdns_runtime::stream::{Next, Queries, Received, Session};
use onetdns_runtime::Transport;
use onetdns_tls::TlsConnection;

use super::http::{Client, Dashboard, Envelope, HttpService, Kept, Visit};
use super::tls::Protocol;

#[derive(Clone)]
pub(crate) struct DashboardSlot(
    Arc<onetdns_core::SnapshotCell<Option<(SocketAddr, Arc<ControlServer>)>>>,
);

impl Default for DashboardSlot {
    fn default() -> Self {
        Self(Arc::new(onetdns_core::SnapshotCell::from_pointee(None)))
    }
}

impl DashboardSlot {
    pub(crate) fn publish(&self, shared: Option<(SocketAddr, Arc<ControlServer>)>) {
        self.0.store(Arc::new(shared));
    }

    pub(crate) fn at(&self, addr: SocketAddr) -> DashboardAt {
        DashboardAt {
            slot: self.clone(),
            addr,
        }
    }
}

#[derive(Clone)]
pub(crate) struct DashboardAt {
    slot: DashboardSlot,
    addr: SocketAddr,
}

impl DashboardAt {
    /// Read per connection, so none reaches a dashboard that has moved.
    fn for_client(&self, peer: SocketAddr) -> Option<Dashboard> {
        let slot = self.slot.0.load();
        let (addr, web) = slot.as_ref().as_ref()?;
        (*addr == self.addr).then(|| Dashboard {
            web: web.clone(),
            peer,
            local: self.addr,
        })
    }
}

pub(super) struct Doh {
    pub service: HttpService,
    pub dashboard: Option<DashboardAt>,
}

impl Protocol for Doh {
    type Session = Http;

    const NAME: &'static str = onetdns_core::Transport::DoH.name();

    fn ignores(&self, source: IpAddr) -> bool {
        self.service.handler.drops_source(source)
    }

    fn start(self: &Arc<Self>, peer: SocketAddr, tls: &TlsConnection) -> Http {
        let version = if tls.alpn() == Some(b"h2") {
            Version::H2(Box::default())
        } else {
            Version::H1(H1::default())
        };
        let dashboard = self.dashboard.as_ref();
        Http {
            doh: self.clone(),
            peer,
            certificate: tls.client_auth_identity().map(Box::from),
            dashboard: dashboard.and_then(|dashboard| dashboard.for_client(peer)),
            version,
            kept: Kept::default(),
        }
    }
}

pub(super) struct Http {
    doh: Arc<Doh>,
    peer: SocketAddr,
    certificate: Option<Box<str>>,
    dashboard: Option<Dashboard>,
    version: Version,
    kept: Kept,
}

enum Version {
    H1(H1<Envelope>),
    H2(Box<H2<Envelope>>),
    Web(Box<ControlConnection>),
}

impl Http {
    fn turn_to_web(
        &mut self,
        input: &mut [u8],
        queries: &mut Queries<'_>,
        out: &mut Vec<u8>,
    ) -> Received {
        let Some(Dashboard { web, peer, local }) = self.dashboard.take() else {
            let (used, next) = (input.len(), Next::End);
            return Received { used, next };
        };
        let mut web = Box::new(ControlConnection::new(web, peer, local.port(), true));
        let received = web.receive(input, queries, out);
        self.version = Version::Web(web);
        received
    }
}

impl Session for Http {
    fn receive(
        &mut self,
        input: &mut [u8],
        queries: &mut Queries<'_>,
        out: &mut Vec<u8>,
    ) -> Received {
        let now = queries.now();
        let client = Client {
            service: &self.doh.service,
            transport: Transport::DoH,
            peer: self.peer,
            certificate: self.certificate.as_deref(),
            dashboard: self.dashboard.as_ref(),
        };
        let mut visit = Visit {
            client,
            queries,
            kept: &mut self.kept,
            shakes: false,
        };
        let received = match &mut self.version {
            Version::H1(h1) => {
                let need = h1.receive(input, &mut visit, now, out);
                let used = if need == Need::End { input.len() } else { 0 };
                Ok((used, need))
            }
            Version::H2(h2) => h2.receive(input, &mut visit, now, out),
            Version::Web(web) => return web.receive(input, queries, out),
        };
        let (used, need) = received.unwrap_or_else(|error| {
            client.record("http2_connection", format_args!("{error:?}"));
            (input.len(), Need::End)
        });
        let next = match need {
            Need::Input => Next::Input,
            Need::Room if visit.shakes => Next::Handshake,
            Need::Room => Next::Room,
            Need::Output => Next::Output,
            Need::Web => return self.turn_to_web(input, queries, out),
            Need::End => Next::End,
        };
        Received { used, next }
    }

    fn answer(&mut self, stream: u32, wire: &[u8], out: &mut Vec<u8>) -> Option<Next> {
        let peer = self.peer;
        let seal = |envelope: Envelope| envelope.seal(wire, peer);
        match &mut self.version {
            Version::H1(h1) => {
                h1.answer(seal, out);
                None
            }
            Version::H2(h2) => (!h2.answer(stream, seal, out)).then_some(Next::End),
            Version::Web(web) => web.answer(stream, wire, out),
        }
    }

    fn deadline(&self) -> Option<Instant> {
        match &self.version {
            Version::H1(h1) => h1.deadline(),
            Version::H2(h2) => h2.deadline(),
            Version::Web(web) => web.deadline(),
        }
    }

    fn held(&self) -> usize {
        self.kept.held()
            + match &self.version {
                Version::H1(_) => 0,
                Version::H2(h2) => h2.held(),
                Version::Web(web) => web.held(),
            }
    }

    fn paid(&self) -> usize {
        match &self.version {
            Version::H1(_) => 0,
            Version::H2(h2) => h2.paid(),
            Version::Web(web) => web.paid(),
        }
    }

    fn stop(&mut self, out: &mut Vec<u8>) {
        match &mut self.version {
            Version::H1(_) => {}
            Version::H2(h2) => h2.stop(out),
            Version::Web(web) => web.stop(out),
        }
    }

    fn close(&mut self, cut: Option<ErrorKind>, out: &mut Vec<u8>) {
        match &mut self.version {
            Version::H1(_) => {}
            Version::H2(h2) => h2.close(out),
            Version::Web(web) => web.close(cut, out),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/transport/doh.rs"]
mod tests;
