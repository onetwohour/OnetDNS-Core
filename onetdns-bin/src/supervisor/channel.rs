use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use onetdns_core::signal::Signal;
use onetdns_core::MutexExt;

use super::sys;
use crate::error::BoxResult;
use crate::generation::handoff::wire::{self, Frame, Reader, Stream, Writer, PROTOCOL};
use crate::generation::handoff::LinkError;
use crate::update::VERSION;

/// A descriptor on Unix, a handle on Windows.
pub(super) const CHANNEL_ENV: &str = "ONETDNS_SUPERVISOR_CHANNEL";

/// Its fixed fields are the same in every protocol.
pub(super) const HELLO: u8 = 0x10;
pub(super) const READY: u8 = 0x11;
pub(super) const SUCCESSOR: u8 = 0x12;

pub(super) const RUN: u8 = 0x20;
pub(super) const TAKE_OVER: u8 = 0x21;
pub(super) const LINK: u8 = 0x22;
pub(super) const NO_SUCCESSOR: u8 = 0x23;
pub(super) const END: u8 = 0x24;
/// Answers SUCCESSOR, or follows LINK.
pub(super) const CANCEL: u8 = 0x25;

/// The supervisor answers at once, so this only bounds one that stopped working.
const ANSWER_WAIT: Duration = Duration::from_secs(30);
/// The successor is started and put on trial before the answer.
const SUCCESSOR_WAIT: Duration = Duration::from_secs(120);

pub(super) struct Hello {
    pub(super) protocol: u32,
    pub(super) version: String,
}

impl Hello {
    fn own() -> Frame {
        let mut frame = Frame::new(HELLO);
        let mut out = Writer(&mut frame.payload);
        out.u32(PROTOCOL);
        out.bytes(VERSION.as_bytes());
        frame
    }

    /// Fixed fields only: what follows them may be of another protocol.
    pub(super) fn read(frame: &Frame) -> Result<Self, LinkError> {
        if frame.kind != HELLO || !frame.fds.is_empty() {
            return Err(LinkError::Unreadable);
        }
        let mut input = Reader(&frame.payload);
        let protocol = input.u32()?;
        let version =
            String::from_utf8(input.bytes()?.to_vec()).map_err(|_| LinkError::Unreadable)?;
        Ok(Self { protocol, version })
    }
}

pub(super) fn is_bare(frame: &Frame, kind: u8) -> bool {
    frame.kind == kind && frame.fds.is_empty() && Reader(&frame.payload).skip_later().is_ok()
}

pub(super) fn no_successor(reason: &str) -> Frame {
    let mut frame = Frame::new(NO_SUCCESSOR);
    Writer(&mut frame.payload).bytes(reason.as_bytes());
    frame
}

fn read_reason(frame: &Frame) -> Result<String, LinkError> {
    let mut input = Reader(&frame.payload);
    let reason = String::from_utf8(input.bytes()?.to_vec()).map_err(|_| LinkError::Unreadable)?;
    input.skip_later()?;
    Ok(reason)
}

/// A request holds the lock until its answer arrives.
static CHANNEL: OnceLock<Mutex<Stream>> = OnceLock::new();

pub(super) enum Start {
    Fresh,
    Successor(Stream),
}

pub(super) fn join() -> BoxResult<Option<Start>> {
    let Ok(named) = std::env::var(CHANNEL_ENV) else {
        return Ok(None);
    };
    std::env::remove_var(CHANNEL_ENV);
    let stream = sys::adopt(&named)?;
    wire::send(&stream, &Hello::own()).map_err(|error| {
        crate::anyhow!(format!(
            "Could not introduce this process to the supervisor: {error}"
        ))
    })?;
    let answer = wire::recv(&stream, Instant::now() + ANSWER_WAIT, &[])
        .map_err(|error| crate::anyhow!(format!("The supervisor did not answer: {error}")))?;
    let start = match answer.kind {
        RUN if is_bare(&answer, RUN) => Start::Fresh,
        TAKE_OVER => Start::Successor(sys::take_stream(answer).map_err(|error| {
            crate::anyhow!(format!("The supervisor's answer is unreadable: {error}"))
        })?),
        _ => {
            return Err(crate::anyhow!(
                "The supervisor answered with a message this version does not know"
            ))
        }
    };
    let _ = CHANNEL.set(Mutex::new(stream));
    Ok(Some(start))
}

fn channel() -> std::io::Result<&'static Mutex<Stream>> {
    CHANNEL.get().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotConnected, "No supervisor channel")
    })
}

#[cfg(unix)]
pub(super) fn watch_supervisor() -> BoxResult<()> {
    sys::watch_supervisor(&channel()?.lock_recover())
}

pub(super) fn ready() -> std::io::Result<()> {
    wire::send(&channel()?.lock_recover(), &Frame::new(READY))
}

pub(super) enum Reply {
    Link(Stream),
    Fallback(String),
    Cancelled,
}

pub(super) fn request_successor() -> Result<Reply, String> {
    let channel = channel().map_err(|error| error.to_string())?;
    let channel = channel.lock_recover();
    wire::send(&channel, &Frame::new(SUCCESSOR))
        .map_err(|error| format!("Could not ask the supervisor: {error}"))?;
    let answer = wire::recv(&channel, Instant::now() + SUCCESSOR_WAIT, &[])
        .map_err(|error| format!("The supervisor did not answer: {error}"))?;
    let unreadable = |error: LinkError| format!("The supervisor's answer is unreadable: {error}");
    match answer.kind {
        LINK => sys::take_stream(answer)
            .map(Reply::Link)
            .map_err(unreadable),
        NO_SUCCESSOR => read_reason(&answer)
            .map(Reply::Fallback)
            .map_err(unreadable),
        CANCEL if is_bare(&answer, CANCEL) => Ok(Reply::Cancelled),
        _ => Err(unreadable(LinkError::Unreadable)),
    }
}

/// Without an answer it goes by `handed`.
pub(super) fn settle(handed: bool, stop: &[&Signal]) -> bool {
    let Ok(channel) = channel() else {
        return handed;
    };
    let deadline = Instant::now() + crate::update::trial::TRIAL_DEADLINE;
    match wire::recv(&channel.lock_recover(), deadline, stop) {
        Ok(frame) if is_bare(&frame, END) => true,
        Ok(frame) if is_bare(&frame, CANCEL) => false,
        Ok(frame) => {
            onetdns_core::warn!(
                event = "handoff.unexpected_answer",
                kind = frame.kind,
                "The supervisor answered the handoff with a message this version does not know"
            );
            handed
        }
        Err(error) => {
            onetdns_core::warn!(event = "handoff.no_answer", %error, "The supervisor did not say how the handoff ended");
            handed
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/supervisor/channel.rs"]
mod tests;
