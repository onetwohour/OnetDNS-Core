//! For tests: one connection served on the thread that calls, each request answered in place.

use std::io::{ErrorKind, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use onetdns_core::memory::Buffer;

use super::{DohAnswer, Need, Oblivious, ObliviousHttp, Reply, Request, Site, Web, H1, H2};
use crate::frame::{FrameHeader, FRAME_HEADER_LEN, PREFACE};
use crate::H2Error;

const PATIENCE: Duration = Duration::from_secs(10);

pub trait TestWeb: Web {
    fn answer(&self, request: Buffer) -> Vec<u8>;
}

pub struct TestServer<'a, H> {
    path: &'a str,
    handler: H,
    oblivious: Option<&'a dyn Oblivious>,
    ohttp: Option<&'a dyn ObliviousHttp>,
    web: Option<&'a dyn TestWeb>,
    stopping: &'a AtomicBool,
    last: Vec<u8>,
}

impl<'a, H> TestServer<'a, H>
where
    H: Fn(&[u8], Option<&str>) -> Result<Option<DohAnswer>, &'static str>,
{
    /// `handler` gives a query's answer or the status to refuse it with; None ends the connection
    /// without a word.
    pub fn new(path: &'a str, handler: H) -> Self {
        static NEVER: AtomicBool = AtomicBool::new(false);
        Self {
            path,
            handler,
            oblivious: None,
            ohttp: None,
            web: None,
            stopping: &NEVER,
            last: Vec::new(),
        }
    }

    pub fn oblivious_by(mut self, oblivious: Option<&'a dyn Oblivious>) -> Self {
        self.oblivious = oblivious;
        self
    }

    pub fn ohttp_by(mut self, ohttp: Option<&'a dyn ObliviousHttp>) -> Self {
        self.ohttp = ohttp;
        self
    }

    pub fn web_by(mut self, web: &'a dyn TestWeb) -> Self {
        self.web = Some(web);
        self
    }

    /// The graceful shutdown starts once it is set.
    pub fn stopping_at(mut self, stopping: &'a AtomicBool) -> Self {
        self.stopping = stopping;
        self
    }

    pub fn h2(mut self, stream: &mut (impl Read + Write)) -> Result<(), H2Error> {
        let mut connection = H2::new(PATIENCE);
        let (mut input, mut out) = (Vec::new(), Vec::new());
        let mut stopped = false;
        loop {
            if self.stopping.load(Ordering::Relaxed) && !std::mem::replace(&mut stopped, true) {
                connection.stop(&mut out);
            }
            let now = Instant::now();
            let frame = first_frame(&input);
            let received = connection.receive(frame, &mut self, now, &mut out);
            send(stream, &mut out)?;
            let (used, need) = received?;
            input.drain(..used);
            match need {
                Need::Output => {}
                Need::Input if used > 0 => {}
                Need::End => return Ok(()),
                Need::Room | Need::Leave => unreachable!("Every request is answered in place"),
                Need::Input => match read(stream, &mut input) {
                    Ok(true) => {}
                    Ok(false) => return Ok(()),
                    Err(_) if self.stopping.load(Ordering::Relaxed) => {
                        connection.close(&mut out);
                        return send(stream, &mut out);
                    }
                    Err(error) => return Err(error),
                },
            }
        }
    }

    /// Returns the bytes of a request meant for the web server.
    pub fn h1(mut self, stream: &mut (impl Read + Write)) -> Result<Option<Vec<u8>>, H2Error> {
        let mut connection = H1::new(PATIENCE);
        let (mut input, mut out) = (Vec::new(), Vec::new());
        loop {
            let need = connection.receive(&input, &mut self, Instant::now(), &mut out);
            send(stream, &mut out)?;
            match need {
                Need::Leave => return Ok(Some(input)),
                Need::Input if read(stream, &mut input)? => {}
                _ => return Ok(None),
            }
        }
    }
}

/// All a client sends before the server may answer in place, so that no answer waits for another.
fn first_frame(input: &[u8]) -> &[u8] {
    if input.starts_with(PREFACE) {
        return &input[..PREFACE.len()];
    }
    let whole = FrameHeader::parse(input).map(|h| FRAME_HEADER_LEN + h.length as usize);
    whole.and_then(|whole| input.get(..whole)).unwrap_or(input)
}

/// False at the end of the input.
fn read(stream: &mut impl Read, input: &mut Vec<u8>) -> Result<bool, H2Error> {
    let start = input.len();
    input.resize(start + 16 * 1024, 0);
    loop {
        let read = stream.read(&mut input[start..]);
        input.truncate(start + *read.as_ref().unwrap_or(&0));
        match read {
            Err(error) if error.kind() == ErrorKind::Interrupted => {
                input.resize(start + 16 * 1024, 0);
            }
            read => return read.map(|count| count > 0).map_err(|_| H2Error::Io),
        }
    }
}

fn send(stream: &mut impl Write, out: &mut Vec<u8>) -> Result<(), H2Error> {
    if !out.is_empty() {
        stream.write_all(out).map_err(|_| H2Error::Io)?;
        out.clear();
    }
    Ok(())
}

impl<H> Site for TestServer<'_, H>
where
    H: Fn(&[u8], Option<&str>) -> Result<Option<DohAnswer>, &'static str>,
{
    fn doh_path(&self) -> &str {
        self.path
    }

    fn web(&self) -> Option<&dyn Web> {
        self.web.map(|web| web as &dyn Web)
    }

    fn oblivious(&self) -> bool {
        self.oblivious.is_some() || self.ohttp.is_some()
    }

    fn relays(&self, path: &[u8]) -> bool {
        self.ohttp.is_some_and(|ohttp| ohttp.relays(path))
    }

    fn ask(&mut self, _: u32, request: Request<'_>) -> Reply<'_> {
        match request {
            Request::Dns { query, token } => match (self.handler)(query, token) {
                Ok(Some(DohAnswer { body, max_age })) => {
                    self.last = body;
                    let wire = &self.last;
                    Reply::Dns { wire, max_age }
                }
                Ok(None) => Reply::Silent,
                Err(status) => Reply::Status(status),
            },
            Request::Errand(errand) => errand
                .run(self.path, self.oblivious, self.ohttp)
                .map_or(Reply::Silent, Reply::Http),
            Request::Web(request) => self.web.map_or(Reply::Silent, |web| {
                let response = web.answer(request);
                Reply::Http(response)
            }),
        }
    }
}
