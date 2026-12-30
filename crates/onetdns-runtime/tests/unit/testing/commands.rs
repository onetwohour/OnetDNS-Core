use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::stream::{Next, Promise, Queries, Received, Service, Session};

/// A service whose sessions take commands of one byte each.
#[derive(Clone)]
pub(crate) struct Commands {
    pub(crate) idle: Duration,
    /// Why each connection ended, in turn.
    pub(crate) cuts: Arc<Mutex<Vec<Option<ErrorKind>>>>,
    pub(crate) promises: Arc<Mutex<Vec<Promise>>>,
}

impl Default for Commands {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(30),
            cuts: Arc::default(),
            promises: Arc::default(),
        }
    }
}

impl Service for Commands {
    fn name(&self) -> &'static str {
        "commands"
    }

    fn idle_timeout(&self) -> Duration {
        self.idle
    }

    fn open(&self, _: SocketAddr) -> Option<Box<dyn Session>> {
        Some(Box::new(Commanded {
            service: self.clone(),
            by: None,
            kept: Vec::new(),
            parts: 0,
        }))
    }
}

struct Commanded {
    service: Commands,
    by: Option<Instant>,
    kept: Vec<u8>,
    /// How many parts of an answer are yet to go out.
    parts: usize,
}

impl Commanded {
    fn go_on(&mut self, out: &mut Vec<u8>) -> Next {
        self.parts -= 1;
        out.extend_from_slice(b"part");
        if self.parts == 0 {
            Next::Input
        } else {
            Next::Output
        }
    }
}

impl Session for Commanded {
    fn receive(
        &mut self,
        input: &mut [u8],
        queries: &mut Queries<'_>,
        out: &mut Vec<u8>,
    ) -> Received {
        if self.parts > 0 {
            let (used, next) = (0, self.go_on(out));
            return Received { used, next };
        }
        for (used, command) in input.iter().enumerate() {
            match command {
                b'h' if !queries.handshake() => {
                    let next = Next::Handshake;
                    return Received { used, next };
                }
                b'h' => {
                    out.push(b'H');
                    let next = match input.get(used + 1) {
                        Some(b'h') => Next::Handshake,
                        _ => Next::Input,
                    };
                    let used = used + 1;
                    return Received { used, next };
                }
                b'p' => {
                    let promise = queries.promise(5, 1_000).unwrap();
                    self.service.promises.lock().unwrap().push(promise);
                }
                b'd' => self.by = Some(queries.now() + Duration::from_millis(50)),
                b'k' => self.kept.resize(1_000, 0),
                b'n' => {}
                b'j' => assert!(queries.run(5, 0, |promise| promise.keep(b"done".to_vec()))),
                b'q' => assert!(queries.run(5, 0, drop)),
                b'b' => queries.begin(),
                _ => {
                    let next = Next::End;
                    return Received { used, next };
                }
            }
        }
        let used = input.len();
        let next = Next::Input;
        Received { used, next }
    }

    fn answer(&mut self, stream: u32, wire: &[u8], out: &mut Vec<u8>) -> Option<Next> {
        assert_eq!(stream, 5);
        if wire == b"parts" {
            self.parts = 3;
            return Some(self.go_on(out));
        }
        if wire.is_empty() {
            out.extend_from_slice(b"none");
        }
        out.extend_from_slice(wire);
        (wire == b"last").then_some(Next::End)
    }

    fn deadline(&self) -> Option<Instant> {
        self.by
    }

    fn held(&self) -> usize {
        self.kept.capacity()
    }

    fn close(&mut self, cut: Option<ErrorKind>, out: &mut Vec<u8>) {
        self.service.cuts.lock().unwrap().push(cut);
        out.extend_from_slice(b"bye");
    }

    fn stop(&mut self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"stop");
    }
}
