//! Frames between processes, with listening sockets passed alongside, and the handoff messages in
//! them. Both ends run different versions during an update, so the layout here is a contract
//! between versions.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::{Duration, Instant};

use onetdns_core::memory;
use zeroize::Zeroizing;

use super::{
    Carried, FromPredecessor, FromSuccessor, Link, LinkError, ListeningSocket, SocketPool,
    SocketRole, LINK_POLL,
};
use crate::transport::TicketKeys;

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;
#[cfg(unix)]
use unix as sys;
#[cfg(windows)]
use windows as sys;

#[cfg(any(test, target_os = "linux", target_os = "macos", windows))]
pub(crate) use sys::pair;
pub(crate) use sys::{Passed, Stream};

/// The handoff protocol: the frames on the supervisor channel and on the link between two workers,
/// and the messages in them. Each process states its number in its first frame, and both must use
/// the same; it is separate from the update contract so a change here does not cut off
/// self-updates. A release may add values at the end of a message, which older readers skip
/// (`Reader::skip_later`), and sockets in new roles, which older readers close; the number changes
/// only for what a reader must not skip. A carried state is not part of it: its reader drops a
/// format it does not know.
pub(crate) const PROTOCOL: u32 = 1;

/// Kind, payload length, and socket count.
const HEADER: usize = 9;
/// A peer that stops reading for this long is treated as gone.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);

const HELLO: u8 = 1;
const REQUEST: u8 = 2;
const READING: u8 = 3;
const READY: u8 = 4;
const SOCKETS: u8 = 5;
const RELEASED: u8 = 6;

pub(crate) struct Frame {
    pub(crate) kind: u8,
    pub(crate) payload: Zeroizing<Vec<u8>>,
    pub(crate) fds: Vec<Passed>,
}

/// SO_TYPE of a passed socket.
pub(super) enum SocketType {
    Datagram,
    Stream,
    Other,
}

impl Frame {
    pub(crate) fn new(kind: u8) -> Self {
        Self {
            kind,
            payload: Zeroizing::new(Vec::new()),
            fds: Vec::new(),
        }
    }
}

/// Lengths go in 32 bits.
fn max_frame() -> usize {
    memory::configured().min(u32::MAX as usize)
}

fn fits(payload: usize, sockets: usize) -> bool {
    let each = sys::ATTACHED.max(size_of::<Passed>());
    payload.saturating_add(sockets.saturating_mul(each)) <= max_frame()
}

pub(crate) fn send(stream: &Stream, frame: &Frame) -> io::Result<()> {
    if !fits(frame.payload.len(), frame.fds.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "The handoff message is too large",
        ));
    }
    stream.set_write_timeout(Some(SEND_TIMEOUT))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(HEADER + frame.payload.len()));
    bytes.push(frame.kind);
    bytes.extend_from_slice(&(frame.payload.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&(frame.fds.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&frame.payload);
    sys::write_frame(stream, &bytes, &frame.fds)
}

/// The next frame, waiting until `deadline` or until `abort` returns true.
pub(crate) fn recv(
    stream: &Stream,
    deadline: Instant,
    abort: &dyn Fn() -> bool,
) -> Result<Frame, LinkError> {
    let mut reader = FrameReader::default();
    loop {
        if abort() {
            return Err(LinkError::Aborted);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(LinkError::TimedOut);
        }
        sys::set_read_timeout(stream, left.min(LINK_POLL)).map_err(|_| LinkError::Gone)?;
        if let Some(frame) = reader.read(stream)? {
            return Ok(frame);
        }
    }
}

/// Puts a frame together from what has arrived, across calls.
#[derive(Default)]
pub(crate) struct FrameReader {
    header: [u8; HEADER],
    /// Allocated once the header is complete.
    payload: Option<Zeroizing<Vec<u8>>>,
    /// What follows the payload about each passed socket; allocated once the payload is complete.
    attached: Option<Vec<u8>>,
    filled: usize,
    fds: Vec<Passed>,
}

impl FrameReader {
    /// Reads until the socket has nothing more, by its timeout or because it does not block. Some
    /// once a whole frame has arrived.
    pub(crate) fn read(&mut self, stream: &Stream) -> Result<Option<Frame>, LinkError> {
        loop {
            if self.payload.is_none() && self.filled == HEADER {
                let length = self.declared(1) as usize;
                if !fits(length, self.declared(5) as usize) {
                    return Err(LinkError::Unreadable);
                }
                self.payload = Some(Zeroizing::new(vec![0u8; length]));
                self.filled = 0;
            }
            if self.attached.is_none()
                && self
                    .payload
                    .as_ref()
                    .is_some_and(|payload| payload.len() == self.filled)
            {
                self.attached = Some(vec![0u8; self.declared(5) as usize * sys::ATTACHED]);
                self.filled = 0;
            }
            if let Some(attached) = self
                .attached
                .take_if(|attached| attached.len() == self.filled)
            {
                self.filled = 0;
                let payload = self.payload.take().expect("the payload comes first");
                let mut fds = std::mem::take(&mut self.fds);
                fds.extend(sys::attach(&attached)?);
                if fds.len() != self.declared(5) as usize {
                    return Err(LinkError::Unreadable);
                }
                return Ok(Some(Frame {
                    kind: self.header[0],
                    payload,
                    fds,
                }));
            }
            let buf = match (&mut self.payload, &mut self.attached) {
                (None, _) => &mut self.header[self.filled..],
                (Some(payload), None) => &mut payload[self.filled..],
                (Some(_), Some(attached)) => &mut attached[self.filled..],
            };
            match sys::read_some(stream, buf, &mut self.fds) {
                Ok(0) => return Err(LinkError::Gone),
                Ok(received) => self.filled += received,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Ok(None)
                }
                Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                    return Err(LinkError::Unreadable)
                }
                Err(_) => return Err(LinkError::Gone),
            }
        }
    }

    /// The u32 in the header at `at`: the payload length at 1, the descriptor count at 5.
    fn declared(&self, at: usize) -> u32 {
        u32::from_be_bytes(self.header[at..at + 4].try_into().expect("four bytes"))
    }
}

/// A handoff message as a frame.
pub(crate) trait Message: Sized {
    fn encode(self) -> Frame;
    fn decode(frame: Frame) -> Result<Self, LinkError>;
}

impl<Out: Message, In: Message> Link<Out, In> {
    pub(crate) fn over(stream: Stream) -> Self {
        Self {
            stream,
            messages: std::marker::PhantomData,
        }
    }

    pub(crate) fn send(&self, message: Out) -> Result<(), LinkError> {
        send(&self.stream, &message.encode()).map_err(|_| LinkError::Gone)
    }

    /// The next message, waiting until `deadline` or until `abort` returns true.
    pub(crate) fn recv(
        &self,
        deadline: Instant,
        abort: &dyn Fn() -> bool,
    ) -> Result<In, LinkError> {
        In::decode(recv(&self.stream, deadline, abort)?)
    }
}

/// Tells the successor the protocol and the credential key, which it needs before it builds
/// anything that makes digests. The predecessor's first message on the link.
pub(crate) fn introduce(stream: &Stream, credential_key: &[u8; 32]) -> Result<(), LinkError> {
    let mut frame = Frame::new(HELLO);
    let mut out = Writer(&mut frame.payload);
    out.u32(PROTOCOL);
    out.key(credential_key);
    send(stream, &frame).map_err(|_| LinkError::Gone)
}

/// The predecessor's credential key, once it has shown it speaks this protocol.
pub(crate) fn introduced(
    stream: &Stream,
    deadline: Instant,
) -> Result<Zeroizing<[u8; 32]>, LinkError> {
    let frame = recv(stream, deadline, &|| false)?;
    if frame.kind != HELLO || !frame.fds.is_empty() {
        return Err(LinkError::Unreadable);
    }
    let mut input = Reader(&frame.payload);
    if input.u32()? != PROTOCOL {
        return Err(LinkError::Unreadable);
    }
    let key = input.key()?;
    input.skip_later()?;
    Ok(key)
}

impl Message for FromSuccessor {
    fn encode(self) -> Frame {
        Frame::new(match self {
            FromSuccessor::Request => REQUEST,
            FromSuccessor::Reading => READING,
            FromSuccessor::Ready => READY,
        })
    }

    fn decode(frame: Frame) -> Result<Self, LinkError> {
        if !frame.fds.is_empty() {
            return Err(LinkError::Unreadable);
        }
        Reader(&frame.payload).skip_later()?;
        match frame.kind {
            REQUEST => Ok(FromSuccessor::Request),
            READING => Ok(FromSuccessor::Reading),
            READY => Ok(FromSuccessor::Ready),
            _ => Err(LinkError::Unreadable),
        }
    }
}

impl Message for FromPredecessor {
    fn encode(self) -> Frame {
        match self {
            FromPredecessor::Sockets(pool) => encode_sockets(pool),
            FromPredecessor::Released(carried) => encode_released(&carried),
        }
    }

    fn decode(frame: Frame) -> Result<Self, LinkError> {
        match frame.kind {
            SOCKETS => decode_sockets(frame).map(FromPredecessor::Sockets),
            RELEASED if frame.fds.is_empty() => {
                decode_released(&frame.payload).map(FromPredecessor::Released)
            }
            _ => Err(LinkError::Unreadable),
        }
    }
}

const UDP: u8 = 0;
const TCP: u8 = 1;

fn encode_sockets(pool: SocketPool) -> Frame {
    let mut frame = Frame::new(SOCKETS);
    let mut out = Writer(&mut frame.payload);
    out.u32(pool.entries.len() as u32);
    for (role, addr, socket) in pool.entries {
        out.u8(role.code());
        out.u8(match socket {
            ListeningSocket::Udp(_) => UDP,
            ListeningSocket::Tcp(_) => TCP,
        });
        out.addr(addr);
        frame.fds.push(match socket {
            ListeningSocket::Udp(socket) => socket.into(),
            ListeningSocket::Tcp(socket) => socket.into(),
        });
    }
    out.u32(pool.dnscrypt_keys.len() as u32);
    for (addr, key) in &pool.dnscrypt_keys {
        out.addr(*addr);
        out.key(key);
    }
    for key in pool.tickets.each() {
        out.optional_key(key.map(|key| &**key));
    }
    frame
}

fn decode_sockets(frame: Frame) -> Result<SocketPool, LinkError> {
    let mut input = Reader(&frame.payload);
    let count = input.u32()? as usize;
    if count != frame.fds.len() {
        return Err(LinkError::Unreadable);
    }
    let mut pool = SocketPool::default();
    for fd in frame.fds {
        let role = SocketRole::from_code(input.u8()?);
        let kind = input.u8()?;
        let addr = input.addr()?;
        let Some(role) = role else {
            continue;
        };
        let socket = match (kind, sys::socket_type(&fd)?) {
            (UDP, SocketType::Datagram) => ListeningSocket::Udp(fd.into()),
            (TCP, SocketType::Stream) => ListeningSocket::Tcp(fd.into()),
            _ => return Err(LinkError::Unreadable),
        };
        pool.put(role, addr, socket);
    }
    for _ in 0..input.u32()? {
        let addr = input.addr()?;
        pool.put_dnscrypt_key(addr, input.key()?);
    }
    pool.put_ticket_keys(TicketKeys::from_each([
        input.optional_key()?,
        input.optional_key()?,
        input.optional_key()?,
        input.optional_key()?,
    ]));
    input.skip_later()?;
    Ok(pool)
}

/// Bytes a release frame holding `carried` has left.
pub(super) fn room(carried: &Carried) -> usize {
    max_frame().saturating_sub(encode_released(carried).payload.len())
}

fn encode_released(carried: &Carried) -> Frame {
    let mut frame = Frame::new(RELEASED);
    let mut out = Writer(&mut frame.payload);
    out.optional_bytes(carried.stats.as_deref());
    out.optional_bytes(carried.upstreams.as_deref().map(str::as_bytes));
    out.optional_bytes(carried.sessions.as_deref());
    out.optional_bytes(carried.jobs.as_deref().map(str::as_bytes));
    out.optional_bytes(carried.guesses.as_deref());
    frame
}

/// One optional byte string per carried state, in a fixed order, and a release adds states at the
/// end. A reader takes the states its sender did not write as absent and skips those it does not
/// know, so an update between two releases carries what both know.
fn decode_released(payload: &[u8]) -> Result<Carried, LinkError> {
    let mut input = Reader(payload);
    let carried = Carried {
        stats: input.carried()?,
        upstreams: input.carried_text()?,
        sessions: input.carried()?,
        jobs: input.carried_text()?,
        guesses: input.carried()?,
    };
    input.skip_later()?;
    Ok(carried)
}

impl SocketRole {
    fn code(self) -> u8 {
        match self {
            SocketRole::Do53 => 0,
            SocketRole::Dot => 1,
            SocketRole::Doh => 2,
            SocketRole::Doq => 3,
            SocketRole::Doh3 => 4,
            SocketRole::Dnscrypt => 5,
            SocketRole::Control => 6,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0 => SocketRole::Do53,
            1 => SocketRole::Dot,
            2 => SocketRole::Doh,
            3 => SocketRole::Doq,
            4 => SocketRole::Doh3,
            5 => SocketRole::Dnscrypt,
            6 => SocketRole::Control,
            _ => return None,
        })
    }
}

/// Big-endian numbers; byte strings carry a u32 length.
pub(crate) struct Writer<'a>(pub(crate) &'a mut Vec<u8>);

impl Writer<'_> {
    pub(crate) fn u8(&mut self, value: u8) {
        self.0.push(value);
    }

    pub(crate) fn u32(&mut self, value: u32) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    pub(crate) fn bytes(&mut self, value: &[u8]) {
        self.u32(value.len() as u32);
        self.0.extend_from_slice(value);
    }

    fn key(&mut self, key: &[u8; 32]) {
        self.0.extend_from_slice(key);
    }

    fn optional_key(&mut self, key: Option<&[u8; 32]>) {
        match key {
            None => self.u8(0),
            Some(key) => {
                self.u8(1);
                self.key(key);
            }
        }
    }

    fn optional_bytes(&mut self, value: Option<&[u8]>) {
        match value {
            None => self.u8(0),
            Some(value) => {
                self.u8(1);
                self.bytes(value);
            }
        }
    }

    /// The scope and flow label of IPv6 addresses are kept: listeners match addresses exactly.
    fn addr(&mut self, addr: SocketAddr) {
        match addr {
            SocketAddr::V4(addr) => {
                self.u8(4);
                self.0.extend_from_slice(&addr.ip().octets());
                self.0.extend_from_slice(&addr.port().to_be_bytes());
            }
            SocketAddr::V6(addr) => {
                self.u8(6);
                self.0.extend_from_slice(&addr.ip().octets());
                self.0.extend_from_slice(&addr.port().to_be_bytes());
                self.u32(addr.flowinfo());
                self.u32(addr.scope_id());
            }
        }
    }
}

/// Fails on anything short, unknown, or left over.
pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], LinkError> {
        if self.0.len() < len {
            return Err(LinkError::Unreadable);
        }
        let (taken, rest) = self.0.split_at(len);
        self.0 = rest;
        Ok(taken)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, LinkError> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u32(&mut self) -> Result<u32, LinkError> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("four bytes"),
        ))
    }

    pub(crate) fn bytes(&mut self) -> Result<&'a [u8], LinkError> {
        let len = self.u32()? as usize;
        self.take(len)
    }

    fn key(&mut self) -> Result<Zeroizing<[u8; 32]>, LinkError> {
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(self.take(32)?);
        Ok(key)
    }

    fn present(&mut self) -> Result<bool, LinkError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(LinkError::Unreadable),
        }
    }

    fn optional_key(&mut self) -> Result<Option<Zeroizing<[u8; 32]>>, LinkError> {
        if self.present()? {
            self.key().map(Some)
        } else {
            Ok(None)
        }
    }

    fn optional_bytes(&mut self) -> Result<Option<Vec<u8>>, LinkError> {
        if self.present()? {
            self.bytes().map(|bytes| Some(bytes.to_vec()))
        } else {
            Ok(None)
        }
    }

    /// A carried state, absent once the input has ended.
    fn carried(&mut self) -> Result<Option<Vec<u8>>, LinkError> {
        if self.0.is_empty() {
            return Ok(None);
        }
        self.optional_bytes()
    }

    fn carried_text(&mut self) -> Result<Option<String>, LinkError> {
        match self.carried()? {
            None => Ok(None),
            Some(bytes) => String::from_utf8(bytes)
                .map(Some)
                .map_err(|_| LinkError::Unreadable),
        }
    }

    fn addr(&mut self) -> Result<SocketAddr, LinkError> {
        match self.u8()? {
            4 => {
                let ip: [u8; 4] = self.take(4)?.try_into().expect("four bytes");
                let port = u16::from_be_bytes(self.take(2)?.try_into().expect("two bytes"));
                Ok(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip), port)))
            }
            6 => {
                let ip: [u8; 16] = self.take(16)?.try_into().expect("sixteen bytes");
                let port = u16::from_be_bytes(self.take(2)?.try_into().expect("two bytes"));
                let flowinfo = self.u32()?;
                let scope_id = self.u32()?;
                Ok(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(ip),
                    port,
                    flowinfo,
                    scope_id,
                )))
            }
            _ => Err(LinkError::Unreadable),
        }
    }

    /// Reads past the values a later release adds at the end of a message, each an optional byte
    /// string.
    pub(crate) fn skip_later(mut self) -> Result<(), LinkError> {
        while !self.0.is_empty() {
            if self.present()? {
                self.bytes()?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/generation/handoff/wire.rs"]
mod tests;
