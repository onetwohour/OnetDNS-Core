use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use onetdns_core::admission::ConnectionLimiter;
use onetdns_core::isolation::catch_request;
use onetdns_core::memory::{Budget, Buffer};
use onetdns_core::pace::MESSAGE_DEADLINE;
use onetdns_proto::Message;
use onetdns_runtime::stream::{Service, Session, StreamConfig, Streams};
use onetdns_runtime::{Handler, RequestCtx};

use super::connection::ControlConnection;
use super::http::{answer, overloaded, too_large, ConnInfo, Outcome, Response};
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

    pub fn requests(&self) -> &Arc<Budget> {
        &self.state.requests
    }

    pub(super) fn respond(&self, received: Buffer, conn: ConnInfo) -> Outcome {
        catch_request(|| answer(received, conn, &self.state)).unwrap_or_else(|_| {
            Outcome::Response(Response::new(
                "500 Internal Server Error",
                "text/plain",
                "",
                b"Management request failed".as_slice(),
            ))
        })
    }

    pub fn answer(&self, request: Buffer, peer: SocketAddr, local_port: u16) -> Vec<u8> {
        let conn = ConnInfo {
            peer,
            local_port,
            https: true,
        };
        match self.respond(request, conn) {
            Outcome::Response(response) => response.into_bytes(),
            Outcome::Dashboard(_) => Vec::new(),
        }
    }

    pub fn too_large(&self, bytes: usize, peer: SocketAddr) -> Vec<u8> {
        too_large(Some(peer), bytes).response().into_bytes()
    }

    pub fn overloaded(&self, peer: SocketAddr) -> Vec<u8> {
        overloaded(Some(peer)).response().into_bytes()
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
    };
    Streams::start(Arc::new(NoQueries), &config)
}

struct NoQueries;

impl Handler for NoQueries {
    fn handle(&self, _request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
        None
    }
}

#[cfg(test)]
#[path = "../../tests/unit/api/serve.rs"]
mod tests;
