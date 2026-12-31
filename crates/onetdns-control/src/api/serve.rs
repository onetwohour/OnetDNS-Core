use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use onetdns_core::admission::ConnectionLimiter;
use onetdns_core::isolation::catch_request;
use onetdns_core::memory::{Budget, Share};
use onetdns_core::pace::MESSAGE_DEADLINE;
use onetdns_runtime::stream::{Service, Session, StreamConfig, Streams};
use onetdns_runtime::Handler;

use super::admission::Incoming;
use super::connection::ControlConnection;
use super::http::{answer, ConnInfo, Halt, Outcome, Response};
use super::live::Dashboards;
use super::AppState;

pub struct ControlServer {
    pub(super) state: AppState,
    pub(super) dashboards: Dashboards,
    retired: AtomicBool,
}

impl ControlServer {
    pub fn new(state: AppState) -> Arc<Self> {
        Arc::new(Self {
            state,
            dashboards: Dashboards::default(),
            retired: AtomicBool::new(false),
        })
    }

    pub fn connect(
        self: &Arc<Self>,
        peer: SocketAddr,
        local_port: u16,
        https: bool,
    ) -> ControlConnection {
        let conn = ConnInfo {
            peer,
            local_port,
            https,
        };
        ControlConnection::new(self.clone(), conn)
    }

    /// Another server takes its place, so its dashboards close and connect to that one.
    pub fn retire(&self) {
        self.retired.store(true, Ordering::Release);
        self.state.stats.arrived.advance();
    }

    pub(super) fn is_retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }

    pub fn admit<'h>(
        self: &Arc<Self>,
        lines: impl Iterator<Item = (&'h [u8], &'h [u8])> + Clone,
        connections: &Arc<Budget>,
        peer: SocketAddr,
        local_port: u16,
    ) -> Result<ControlRequest, Response> {
        let conn = ConnInfo {
            peer,
            local_port,
            https: true,
        };
        let connection = Share::new(connections.clone());
        match Incoming::of_http2(lines, connection, conn, &self.state) {
            Ok(request) => Ok(ControlRequest {
                server: self.clone(),
                request,
            }),
            Err(halt) => Err(halt.response()),
        }
    }

    pub(super) fn respond(&self, request: Incoming) -> Outcome {
        catch_request(|| answer(request, &self.state)).unwrap_or_else(|_| {
            Outcome::Response(Response::text(
                "500 Internal Server Error",
                "Management request failed",
            ))
        })
    }
}

pub struct ControlRequest {
    server: Arc<ControlServer>,
    request: Incoming,
}

impl ControlRequest {
    pub fn paid(&self) -> usize {
        self.request.paid()
    }

    pub fn take(&mut self, more: &[u8]) -> Result<(), Response> {
        self.request.take(more).map_err(Halt::response)
    }

    pub fn answer(self) -> Option<Response> {
        match self.server.respond(self.request) {
            Outcome::Response(response) => Some(response),
            Outcome::Dashboard(_) => None,
        }
    }
}

pub struct PlainControl {
    server: Arc<ControlServer>,
    port: u16,
}

impl PlainControl {
    pub fn new(server: Arc<ControlServer>, port: u16) -> Self {
        Self { server, port }
    }
}

impl Service for PlainControl {
    fn name(&self) -> &'static str {
        "control"
    }

    fn idle_timeout(&self) -> Duration {
        MESSAGE_DEADLINE
    }

    fn open(&self, peer: SocketAddr) -> Option<Box<dyn Session>> {
        Some(Box::new(self.server.connect(peer, self.port, false)))
    }
}

/// Apart from the DNS listeners', so a flood there keeps no one off this API.
pub fn control_streams() -> io::Result<Streams> {
    let config = StreamConfig {
        loops: 1,
        pin_cores: false,
        connections: ConnectionLimiter::of_management().clone(),
        ..StreamConfig::default()
    };
    Streams::start(Arc::new(NoQueries), &config)
}

struct NoQueries;

impl Handler for NoQueries {}

#[cfg(test)]
#[path = "../../tests/unit/api/serve.rs"]
mod tests;
