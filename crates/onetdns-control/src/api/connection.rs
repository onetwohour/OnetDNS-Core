use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::pace::{Pace, MESSAGE_DEADLINE};
use onetdns_runtime::stream::{
    Next, Promise, Queries, Received, Service, Session, StreamConfig, Streams,
};
use onetdns_runtime::Handler;

use super::admission::{Arriving, Incoming};
use super::http::Outcome;
use super::live::{requested_graph, Viewer};
use super::serve::ControlServer;
use super::websocket::{
    close_frame, is_close, read_frame, write_frame, BrowserFrame, CLOSE, CLOSE_GOING_AWAY,
    CLOSE_NORMAL, CLOSE_PROTOCOL_ERROR, PING, PONG, TEXT,
};
use crate::api::caller::ConnInfo;
use crate::api::halt::{overloaded, Halt};
use crate::api::response::Response;

pub struct ControlConnection {
    server: Arc<ControlServer>,
    conn: ConnInfo,
    pace: Pace,
    stage: Stage,
}

enum Stage {
    Silent,
    Head(Arriving),
    Body(Box<Incoming>),
    Answering(Receiver<Answered>),
    Response(Response),
    Dashboard(Arc<Viewer>),
    Over,
}

enum Answered {
    Response(Response),
    Dashboard(Arc<Viewer>),
}

impl ControlConnection {
    pub fn new(server: Arc<ControlServer>, peer: SocketAddr, local_port: u16, https: bool) -> Self {
        let conn = ConnInfo {
            peer,
            local_port,
            https,
        };
        Self {
            server,
            conn,
            pace: Pace::default(),
            stage: Stage::Silent,
        }
    }

    fn read(&mut self, input: &[u8], queries: &mut Queries<'_>) -> Result<Option<Incoming>, Halt> {
        self.pace.moved(input.len(), queries.now());
        let request = match std::mem::replace(&mut self.stage, Stage::Over) {
            Stage::Body(mut request) => {
                let more = input.len().min(request.missing());
                request.take(&input[..more])?;
                request
            }
            begun => {
                let mut arriving = match begun {
                    Stage::Head(arriving) => arriving,
                    _ => Arriving::new(queries.share()),
                };
                let Some(head_len) = arriving.take(input, self.conn.peer)? else {
                    self.stage = Stage::Head(arriving);
                    return Ok(None);
                };
                Box::new(arriving.admit(head_len, self.conn, &self.server.state)?)
            }
        };
        if request.missing() == 0 {
            return Ok(Some(*request));
        }
        self.stage = Stage::Body(request);
        Ok(None)
    }

    fn hand_over(
        &mut self,
        request: Incoming,
        queries: &mut Queries<'_>,
        out: &mut Vec<u8>,
    ) -> Next {
        let (tell, told) = mpsc::channel();
        let server = self.server.clone();
        let job = move |promise: Promise| match server.respond(request) {
            Outcome::Response(response) => {
                let _ = tell.send(Answered::Response(response));
                promise.keep(Vec::new());
            }
            Outcome::Dashboard(subscriber) => {
                server.dashboards.join(subscriber, promise, |viewer| {
                    let _ = tell.send(Answered::Dashboard(viewer));
                });
            }
        };
        if !queries.run(0, 0, job) {
            return self.respond(overloaded(Some(self.conn.peer)).response(), out);
        }
        self.stage = Stage::Answering(told);
        Next::End
    }

    fn respond(&mut self, response: Response, out: &mut Vec<u8>) -> Next {
        self.stage = Stage::Response(response);
        self.send(out)
    }

    fn send(&mut self, out: &mut Vec<u8>) -> Next {
        if let Stage::Response(response) = &mut self.stage {
            if response.write(out) {
                return Next::Output;
            }
        }
        self.stage = Stage::Over;
        Next::End
    }

    fn read_frames(viewer: &Viewer, input: &mut [u8], out: &mut Vec<u8>) -> (usize, Option<u16>) {
        let mut used = 0;
        loop {
            let BrowserFrame {
                opcode,
                payload,
                len,
            } = match read_frame(&mut input[used..]) {
                Ok(Some(frame)) => frame,
                Ok(None) => return (used, None),
                Err(_) => return (used, Some(CLOSE_PROTOCOL_ERROR)),
            };
            match opcode {
                TEXT => {
                    if let Some(graph) = requested_graph(payload) {
                        viewer.show_graph(graph);
                    }
                }
                PING => write_frame(out, PONG, payload),
                CLOSE => return (used + len, Some(CLOSE_NORMAL)),
                _ => {}
            }
            used += len;
        }
    }
}

impl Session for ControlConnection {
    fn receive(
        &mut self,
        input: &mut [u8],
        queries: &mut Queries<'_>,
        out: &mut Vec<u8>,
    ) -> Received {
        let used = input.len();
        let next = match &mut self.stage {
            Stage::Silent | Stage::Head(_) | Stage::Body(_) => match self.read(input, queries) {
                Ok(Some(request)) => self.hand_over(request, queries, out),
                Ok(None) => Next::Input,
                Err(halt) => self.respond(halt.response(), out),
            },
            Stage::Response(_) => self.send(out),
            Stage::Dashboard(viewer) => {
                let (used, closing) = Self::read_frames(viewer, input, out);
                let Some(code) = closing else {
                    let next = Next::Input;
                    return Received { used, next };
                };
                out.extend_from_slice(&close_frame(code));
                self.stage = Stage::Over;
                Next::End
            }
            Stage::Answering(_) | Stage::Over => Next::End,
        };
        Received { used, next }
    }

    fn answer(&mut self, _stream: u32, wire: &[u8], out: &mut Vec<u8>) -> Option<Next> {
        if let Stage::Answering(told) = &self.stage {
            self.stage = match told.try_recv() {
                Ok(Answered::Response(response)) => Stage::Response(response),
                Ok(Answered::Dashboard(viewer)) => Stage::Dashboard(viewer),
                Err(_) => Stage::Over,
            };
            out.extend_from_slice(wire);
            return Some(match &self.stage {
                Stage::Response(_) => Next::Output,
                Stage::Dashboard(_) => Next::Input,
                _ => Next::End,
            });
        }
        if !matches!(self.stage, Stage::Dashboard(_)) {
            return None;
        }
        out.extend_from_slice(wire);
        is_close(wire).then(|| {
            self.stage = Stage::Over;
            Next::End
        })
    }

    fn deadline(&self) -> Option<Instant> {
        match &self.stage {
            Stage::Head(_) | Stage::Body(_) => self.pace.by(),
            _ => None,
        }
    }

    fn held(&self) -> usize {
        match &self.stage {
            Stage::Response(response) => response.unpaid(),
            _ => 0,
        }
    }

    fn paid(&self) -> usize {
        match &self.stage {
            Stage::Head(arriving) => arriving.paid(),
            Stage::Body(request) => request.paid(),
            _ => 0,
        }
    }

    fn stop(&mut self, out: &mut Vec<u8>) {
        if matches!(self.stage, Stage::Dashboard(_)) {
            out.extend_from_slice(&close_frame(CLOSE_GOING_AWAY));
            self.stage = Stage::Over;
        }
    }

    fn close(&mut self, cut: Option<ErrorKind>, out: &mut Vec<u8>) {
        let Some(cut) = cut else {
            return;
        };
        let begun = match &self.stage {
            Stage::Head(arriving) => arriving.begun(),
            Stage::Body(_) => true,
            _ => false,
        };
        match &self.stage {
            _ if begun => {
                if cut == ErrorKind::TimedOut {
                    Response::text(
                        "408 Request Timeout",
                        "Management request was not received in time",
                    )
                    .write(out);
                }
            }
            Stage::Response(_) => {}
            _ => return,
        }
        onetdns_core::debug!(event = "control.connection_closed", transport = "control", peer = %self.conn.peer, error = %std::io::Error::from(cut), "Closed dashboard connection");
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
        Some(Box::new(ControlConnection::new(
            self.server.clone(),
            peer,
            self.port,
            false,
        )))
    }
}

/// Apart from the DNS listeners', so a flood there keeps no one off this API.
pub fn control_streams() -> io::Result<Streams> {
    let config = StreamConfig {
        loops: 1,
        pin_cores: false,
        connections: onetdns_core::quota::managers().clone(),
        ..StreamConfig::default()
    };
    Streams::start(Arc::new(NoQueries), &config)
}

struct NoQueries;

impl Handler for NoQueries {}

#[cfg(test)]
#[path = "../../tests/unit/api/connection.rs"]
mod tests;
