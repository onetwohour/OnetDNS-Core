//! A TCP connection to a server, with or without TLS on it, that never blocks: `drive` does what
//! the socket allows and `polled` says what to wait for next, so one thread can drive many.

use std::cell::RefCell;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use onetdns_core::poll::{AsSocket, Interest};
use onetdns_core::{tcp, upstream};
use onetdns_tls::{
    ClientConfig, RecordReader, TlsConnection, TlsError, TlsHandshake, MAX_FRAGMENT,
};

use crate::ForwardError;

/// Reads per `drive`, so a server that floods its connection cannot hold the thread; the poller
/// reports the socket again while more waits.
const READS_PER_DRIVE: usize = 64;

/// What takes the plaintext that arrives.
type Take<'a> = &'a mut dyn FnMut(&[u8]) -> Result<(), ForwardError>;

pub(crate) struct Stream {
    socket: upstream::Socket<TcpStream>,
    state: State,
    /// Bytes the socket has not taken yet.
    out: Vec<u8>,
    rtt: Duration,
}

enum State {
    Connecting {
        since: Instant,
        /// How to start TLS then, unless the connection stays plain.
        tls: Option<Box<ClientConfig>>,
    },
    Plain,
    Tls(Tls),
}

struct Tls {
    records: RecordReader,
    session: Session,
}

enum Session {
    Handshake(Box<TlsHandshake>),
    Up(Box<TlsConnection>),
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.end();
    }
}

impl Stream {
    /// Starts a connection to `server` that leaves from `bind`. TLS under `tls` follows once TCP
    /// has connected, so its keys are made only for a server that is there.
    pub(crate) fn connect(
        server: SocketAddr,
        bind: SocketAddr,
        tls: Option<ClientConfig>,
    ) -> Result<Self, ForwardError> {
        let socket = upstream::start_connect(server, bind)?;
        Ok(Stream {
            state: State::connecting(&socket, tls),
            socket,
            out: Vec::new(),
            rtt: Duration::ZERO,
        })
    }

    /// Ends the connection and starts another as `connect` does, in the place of its socket.
    pub(crate) fn reconnect(
        &mut self,
        server: SocketAddr,
        bind: SocketAddr,
        tls: Option<ClientConfig>,
    ) -> Result<(), ForwardError> {
        self.end();
        self.socket.reconnect(server, bind)?;
        self.state = State::connecting(&self.socket, tls);
        self.out.clear();
        self.rtt = Duration::ZERO;
        Ok(())
    }

    /// Without close_notify the server cannot tell the end from a cut. A connection that failed
    /// sends the alert that says why instead.
    fn end(&mut self) {
        if let Some(tls) = self.state.tls_mut() {
            let _ = tls.send_close_notify(&mut self.out);
        }
        if matches!(self.state, State::Tls(_)) {
            let _ = self.flush();
        }
    }

    pub(crate) fn socket(&self) -> &TcpStream {
        &self.socket
    }

    /// What to wait for. While bytes for the server wait nothing is read: what is read may need
    /// answering, and a server that does not read what this side sends could otherwise have it
    /// queue answers without end.
    pub(crate) fn polled(&self) -> (&dyn AsSocket, Interest) {
        let writes = matches!(self.state, State::Connecting { .. }) || !self.out.is_empty();
        let interest = if writes {
            Interest::Write
        } else {
            Interest::Read
        };
        (&*self.socket, interest)
    }

    /// Whether `send` may be called: TCP has connected, and TLS on it where there is any.
    pub(crate) fn is_up(&self) -> bool {
        matches!(self.state, State::Plain) || self.tls().is_some()
    }

    /// Some once the TLS handshake is over.
    pub(crate) fn tls(&self) -> Option<&TlsConnection> {
        match &self.state {
            State::Tls(tls) => match &tls.session {
                Session::Up(tls) => Some(tls),
                Session::Handshake(_) => None,
            },
            _ => None,
        }
    }

    pub(crate) fn tls_mut(&mut self) -> Option<&mut TlsConnection> {
        self.state.tls_mut()
    }

    /// How long TCP took to connect: about one round trip. Zero until it has.
    pub(crate) fn rtt(&self) -> Duration {
        self.rtt
    }

    /// Sends `plain` on a connection that is up. What the socket does not take now waits for
    /// `drive` to find room.
    pub(crate) fn send(&mut self, mut plain: &[u8]) -> Result<(), ForwardError> {
        if let Some(tls) = self.state.tls_mut() {
            tls.seal(plain, &mut self.out).map_err(broken)?;
        } else {
            if self.out.is_empty() {
                plain = &plain[write(&mut self.socket, plain)?..];
            }
            self.out.extend_from_slice(plain);
        }
        self.flush()
    }

    /// Connects, shakes hands, writes what waits and reads what arrived, as far as the socket goes
    /// now. Hands the plaintext that came to `take`, in pieces cut anywhere, and returns whether
    /// the server sent anything. What TLS answers waits for `send` or `flush`, so that the end of
    /// the handshake leaves in one packet with the query. A connection that failed can only be
    /// dropped.
    pub(crate) fn drive(&mut self, take: Take<'_>) -> Result<bool, ForwardError> {
        if let State::Connecting { since, tls } = &mut self.state {
            if tcp::connect_done(&self.socket)? {
                self.rtt = since.elapsed();
                self.state = State::connected(tls.take(), &mut self.out)?;
            }
            // A server says nothing before this side has.
            return Ok(false);
        }
        self.flush()?;
        if !self.out.is_empty() {
            return Ok(false);
        }
        self.read(take)
    }

    /// Gives back the memory a connection needs only while it is used. False when a message was cut
    /// short, so the connection cannot serve another query.
    pub(crate) fn rest(&mut self) -> bool {
        if !self.out.is_empty() {
            return false;
        }
        self.out = Vec::new();
        match &mut self.state {
            State::Connecting { .. } => false,
            State::Plain => true,
            State::Tls(tls) => tls.records.release(),
        }
    }

    /// Whether a connection at rest is still up; `rest` it again after. The server has nothing to
    /// say on one but that it ends, or in TLS a new ticket or key.
    pub(crate) fn still_open(&mut self) -> bool {
        self.drive(&mut |_| Err(ForwardError::BadResponse))
            .and_then(|_| self.flush())
            .is_ok()
    }

    /// Tells the server that a check outside TLS refused its certificate, as TLS would.
    pub(crate) fn reject_peer_certificate(&mut self) {
        if let Some(tls) = self.state.tls_mut() {
            tls.reject_peer_certificate(&mut self.out);
        }
    }

    /// Writes what waits, as far as the socket takes it.
    pub(crate) fn flush(&mut self) -> Result<(), ForwardError> {
        if !self.out.is_empty() {
            let written = write(&mut self.socket, &self.out)?;
            self.out.drain(..written);
        }
        Ok(())
    }

    fn read(&mut self, take: Take<'_>) -> Result<bool, ForwardError> {
        thread_local! {
            /// A record's worth, so one read mostly brings a whole one.
            static BUFFER: RefCell<Box<[u8]>> = RefCell::new(vec![0; MAX_FRAGMENT].into());
        }
        BUFFER.with_borrow_mut(|buffer| {
            let mut heard = false;
            for _ in 0..READS_PER_DRIVE {
                let n = match self.socket.read(buffer) {
                    Ok(0) => return Err(closed()),
                    Ok(n) => n,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error.into()),
                };
                heard = true;
                match &mut self.state {
                    State::Tls(tls) => tls.receive(&buffer[..n], &mut self.out, take)?,
                    _ => take(&buffer[..n])?,
                }
                // The socket held no more.
                if n < buffer.len() {
                    break;
                }
            }
            Ok(heard)
        })
    }
}

impl State {
    fn connecting(socket: &TcpStream, tls: Option<ClientConfig>) -> Self {
        if tls.is_some() {
            // Queries may share such a connection. With Nagle on, one written while the last is
            // unacknowledged waits for the server's delayed ACK.
            let _ = socket.set_nodelay(true);
        }
        State::Connecting {
            since: Instant::now(),
            tls: tls.map(Box::new),
        }
    }

    /// Where TCP leads once it connected. TLS leaves its first flight in `out`.
    fn connected(tls: Option<Box<ClientConfig>>, out: &mut Vec<u8>) -> Result<Self, ForwardError> {
        let Some(cfg) = tls else {
            return Ok(State::Plain);
        };
        let handshake = TlsHandshake::client(*cfg, out).map_err(refused)?;
        Ok(State::Tls(Tls {
            records: RecordReader::new(),
            session: Session::Handshake(Box::new(handshake)),
        }))
    }

    fn tls_mut(&mut self) -> Option<&mut TlsConnection> {
        match self {
            State::Tls(tls) => match &mut tls.session {
                Session::Up(tls) => Some(tls),
                Session::Handshake(_) => None,
            },
            _ => None,
        }
    }
}

impl Tls {
    /// Takes `data` from the server, and leaves in `out` what TLS answers.
    fn receive(
        &mut self,
        data: &[u8],
        out: &mut Vec<u8>,
        take: Take<'_>,
    ) -> Result<(), ForwardError> {
        self.records.feed(data);
        while let Some(record) = self.records.next_record().transpose() {
            match &mut self.session {
                Session::Handshake(handshake) => {
                    let read = match record {
                        Ok(record) => handshake.read(record, out),
                        Err(error) => {
                            handshake.fail(&error, out);
                            Err(error)
                        }
                    };
                    if let Some(tls) = read.map_err(refused)? {
                        self.session = Session::Up(Box::new(tls));
                    }
                }
                Session::Up(tls) => match record.and_then(|record| tls.open(record)) {
                    Ok(Some(data)) => take(data)?,
                    Ok(None) => {}
                    Err(error) => {
                        tls.fail(&error, out);
                        return Err(broken(error));
                    }
                },
            }
        }
        Ok(())
    }
}

/// How many of `bytes` the socket took.
fn write(socket: &mut impl Write, bytes: &[u8]) -> Result<usize, ForwardError> {
    let mut written = 0;
    while written < bytes.len() {
        match socket.write(&bytes[written..]) {
            Ok(0) => return Err(closed()),
            Ok(n) => written += n,
            Err(error) if error.kind() == ErrorKind::WouldBlock => break,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(written)
}

fn closed() -> ForwardError {
    ForwardError::Io("The server closed the connection".into())
}

fn refused(error: TlsError) -> ForwardError {
    ForwardError::Io(format!("TLS handshake failed: {error}"))
}

/// Keeps the detailed reason inside: if which check failed showed in the response, a peer could use
/// it as an oracle.
fn broken(_: TlsError) -> ForwardError {
    ForwardError::Io("I/O error on the TLS connection".into())
}

#[cfg(test)]
#[path = "../tests/unit/stream.rs"]
mod tests;
