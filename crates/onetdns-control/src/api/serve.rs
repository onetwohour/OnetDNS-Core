use std::net::SocketAddr;
use std::sync::Arc;

use onetdns_core::isolation::catch_request;
use onetdns_core::memory::{Budget, Share};

use super::admission::Incoming;
use super::http::{answer, Outcome};
use super::live::Dashboards;
use super::AppState;
use crate::api::caller::ConnInfo;
use crate::api::halt::Halt;
use crate::api::response::Response;

pub struct ControlServer {
    pub(super) state: Arc<AppState>,
    pub(super) dashboards: Arc<Dashboards>,
}

impl ControlServer {
    pub fn new(state: AppState) -> Arc<Self> {
        let state = Arc::new(state);
        let dashboards = Arc::new(Dashboards::new(state.clone()));
        Arc::new(Self { state, dashboards })
    }

    /// Another server takes its place, so its dashboards close and connect to that one.
    pub fn retire(&self) {
        self.dashboards.retire();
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

#[cfg(test)]
#[path = "../../tests/unit/api/serve.rs"]
mod tests;
