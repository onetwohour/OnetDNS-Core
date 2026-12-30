//! A management connection: a request and its response, or a dashboard that stays.

use std::io::ErrorKind;
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::Instant;

use onetdns_runtime::stream::{Next, Promise, Queries, Received, Session};

use super::admission::Arriving;
use super::http::{overloaded, ConnInfo, Outcome, Response};
use super::live::{requested_graph, Dashboards, Viewer};
use super::serve::ControlServer;
use super::websocket::{
    close_frame, is_close, read_frame, write_frame, BrowserFrame, CLOSE, CLOSE_GOING_AWAY,
    CLOSE_NORMAL, CLOSE_PROTOCOL_ERROR, PING, PONG, TEXT,
};

pub struct ControlConnection {
    server: Arc<ControlServer>,
    conn: ConnInfo,
    stage: Stage,
}

enum Stage {
    Request(Arriving),
    /// What the request leads to comes from the thread that answers it.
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
    pub(super) fn new(server: Arc<ControlServer>, conn: ConnInfo) -> Self {
        let arriving = Arriving::new(&server.state.requests);
        Self {
            server,
            conn,
            stage: Stage::Request(arriving),
        }
    }

    /// Has a thread answer the whole request. The socket is left alone until it has.
    fn hand_over(&mut self, queries: &mut Queries<'_>, out: &mut Vec<u8>) -> Next {
        let Stage::Request(arriving) = std::mem::replace(&mut self.stage, Stage::Over) else {
            return Next::End;
        };
        let (tell, told) = mpsc::channel();
        let (server, conn, received) = (self.server.clone(), self.conn, arriving.into_received());
        let job = move |promise: Promise| match server.respond(received, conn) {
            Outcome::Response(response) => {
                let _ = tell.send(Answered::Response(response));
                promise.keep(Vec::new());
            }
            Outcome::Dashboard(subscriber) => {
                Dashboards::join(&server, subscriber, promise, |viewer| {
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

    /// Returns how much of `input` it read, and the code to close with if it is to.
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
            Stage::Request(arriving) => {
                let limit = self.server.state.requests.limit();
                match arriving.take(input, limit, queries.now(), self.conn.peer) {
                    Ok(true) => self.hand_over(queries, out),
                    Ok(false) => Next::Input,
                    Err(halt) => self.respond(halt.response(), out),
                }
            }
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
            Stage::Request(arriving) => arriving.by(),
            _ => None,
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
        match &self.stage {
            Stage::Request(arriving) if arriving.begun() => {
                if cut == ErrorKind::TimedOut {
                    let response = Response::new(
                        "408 Request Timeout",
                        "text/plain",
                        "",
                        b"Management request was not received in time".as_slice(),
                    );
                    out.extend_from_slice(&response.into_bytes());
                }
            }
            Stage::Response(_) => {}
            _ => return,
        }
        onetdns_core::debug!(event = "control.connection_closed", transport = "control", peer = %self.conn.peer, error = %std::io::Error::from(cut), "Closed dashboard connection");
    }
}

#[cfg(test)]
#[path = "../../tests/unit/api/connection.rs"]
mod tests;
