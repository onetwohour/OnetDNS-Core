use std::cell::RefCell;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use onetdns_core::poll::{AsSocket, Interest};
use onetdns_core::{tcp, upstream};
use onetdns_tls::{
    ClientConfig, RecordReader, TlsConnection, TlsError, TlsHandshake, MAX_FRAGMENT,
};
use zeroize::Zeroize;

use crate::socks5::Tunnel;
use crate::ForwardError;

/// A server that floods its connection cannot hold the thread.
const READS_PER_DRIVE: usize = 64;

type Take<'a> = &'a mut dyn FnMut(&[u8]) -> Result<(), ForwardError>;

pub(crate) struct Stream {
    socket: upstream::Socket<TcpStream>,
    state: State,
    out: Vec<u8>,
    rtt: Duration,
}

enum State {
    Connecting {
        since: Instant,
        tunnel: Option<Box<Tunnel>>,
        tls: Option<Box<ClientConfig>>,
    },
    Tunneling {
        since: Instant,
        tunnel: Box<Tunnel>,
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
    /// TLS starts once TCP is up, so its keys are made only for a server that is there.
    pub(crate) fn connect(
        server: SocketAddr,
        bind: SocketAddr,
        tunnel: Option<Tunnel>,
        tls: Option<ClientConfig>,
        now: Instant,
    ) -> Result<Self, ForwardError> {
        let socket = upstream::start_connect(server, bind)?;
        Ok(Stream {
            state: State::connecting(&socket, tunnel, tls, now),
            socket,
            out: Vec::new(),
            rtt: Duration::ZERO,
        })
    }

    pub(crate) fn reconnect(
        &mut self,
        server: SocketAddr,
        bind: SocketAddr,
        tls: Option<ClientConfig>,
        now: Instant,
    ) -> Result<(), ForwardError> {
        self.end();
        self.socket.reconnect(server, bind)?;
        self.state = State::connecting(&self.socket, None, tls, now);
        self.out.clear();
        self.rtt = Duration::ZERO;
        Ok(())
    }

    /// Without close_notify the server cannot tell the end from a cut.
    fn end(&mut self) {
        if let Some(tls) = self.state.tls_mut() {
            let _ = tls.send_close_notify(&mut self.out);
        }
        match self.state {
            State::Tls(_) => drop(self.flush()),
            // It may hold the password for the proxy.
            State::Tunneling { .. } => self.out.zeroize(),
            State::Connecting { .. } | State::Plain => {}
        }
    }

    pub(crate) fn socket(&self) -> &TcpStream {
        &self.socket
    }

    /// Nothing is read while bytes wait, or a server could have answers queued without end.
    pub(crate) fn polled(&self) -> (&dyn AsSocket, Interest) {
        let writes = self.is_connecting() || !self.out.is_empty();
        let interest = if writes {
            Interest::Write
        } else {
            Interest::Read
        };
        (&*self.socket, interest)
    }

    pub(crate) fn is_connecting(&self) -> bool {
        matches!(self.state, State::Connecting { .. })
    }

    pub(crate) fn is_up(&self) -> bool {
        matches!(self.state, State::Plain) || self.tls().is_some()
    }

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

    pub(crate) fn rtt(&self) -> Duration {
        self.rtt
    }

    pub(crate) fn send(&mut self, mut plain: &[u8]) -> Result<(), ForwardError> {
        if let Some(tls) = self.state.tls_mut() {
            tls.seal(plain, &mut self.out).map_err(broken)?;
        } else {
            if self.out.is_empty() {
                plain = &plain[write(&self.socket, plain)?..];
            }
            self.out.extend_from_slice(plain);
        }
        self.flush()
    }

    /// What TLS answers waits, so the handshake's end leaves in one packet with the query.
    pub(crate) fn drive(&mut self, now: Instant, take: Take<'_>) -> Result<bool, ForwardError> {
        if let State::Connecting { since, tunnel, tls } = &mut self.state {
            if tcp::connect_done(&self.socket)? {
                let (since, tls) = (*since, tls.take());
                match tunnel.take() {
                    None => self.connected(now.saturating_duration_since(since), tls)?,
                    Some(tunnel) => {
                        tunnel.begin(&mut self.out);
                        self.state = State::Tunneling { since, tunnel, tls };
                    }
                }
            }
            // A server says nothing before this side has.
            return Ok(false);
        }
        self.flush()?;
        if !self.out.is_empty() {
            return Ok(false);
        }
        self.read(now, take)
    }

    fn connected(
        &mut self,
        rtt: Duration,
        tls: Option<Box<ClientConfig>>,
    ) -> Result<(), ForwardError> {
        self.rtt = rtt;
        self.state = State::connected(tls, &mut self.out)?;
        Ok(())
    }

    pub(crate) fn rest(&mut self) -> bool {
        if !self.out.is_empty() {
            return false;
        }
        self.out = Vec::new();
        match &mut self.state {
            State::Connecting { .. } | State::Tunneling { .. } => false,
            State::Plain => true,
            State::Tls(tls) => tls.records.release(),
        }
    }

    pub(crate) fn still_open(&mut self, now: Instant) -> bool {
        self.drive(now, &mut |_| Err(ForwardError::BadResponse))
            .and_then(|_| self.flush())
            .is_ok()
    }

    pub(crate) fn reject_peer_certificate(&mut self) {
        if let Some(tls) = self.state.tls_mut() {
            tls.reject_peer_certificate(&mut self.out);
        }
    }

    pub(crate) fn flush(&mut self) -> Result<(), ForwardError> {
        if !self.out.is_empty() {
            let written = write(&self.socket, &self.out)?;
            self.out.drain(..written);
        }
        Ok(())
    }

    fn read(&mut self, now: Instant, take: Take<'_>) -> Result<bool, ForwardError> {
        thread_local! {
            static BUFFER: RefCell<Box<[u8]>> = RefCell::new(vec![0; MAX_FRAGMENT].into());
        }
        BUFFER.with_borrow_mut(|buffer| {
            let mut heard = false;
            for _ in 0..READS_PER_DRIVE {
                let n = match self.socket.read(buffer) {
                    Ok(0) => return Err(self.state.closed()),
                    Ok(n) => n,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error.into()),
                };
                heard = true;
                match &mut self.state {
                    State::Tls(tls) => tls.receive(&buffer[..n], &mut self.out, take)?,
                    State::Tunneling { since, tunnel, tls } => {
                        if tunnel.receive(&buffer[..n], &mut self.out)? {
                            let (since, tls) = (*since, tls.take());
                            self.connected(now.saturating_duration_since(since), tls)?;
                        }
                    }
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
    fn connecting(
        socket: &TcpStream,
        tunnel: Option<Tunnel>,
        tls: Option<ClientConfig>,
        now: Instant,
    ) -> Self {
        // With Nagle on, a query sent while another is unacknowledged waits for a delayed ACK.
        let _ = socket.set_nodelay(true);
        State::Connecting {
            since: now,
            tunnel: tunnel.map(Box::new),
            tls: tls.map(Box::new),
        }
    }

    fn closed(&self) -> ForwardError {
        match self {
            State::Tunneling { tunnel, .. } => tunnel.closed(),
            _ => closed(),
        }
    }

    fn connected(tls: Option<Box<ClientConfig>>, out: &mut Vec<u8>) -> Result<Self, ForwardError> {
        let Some(cfg) = tls else {
            return Ok(State::Plain);
        };
        let handshake = TlsHandshake::client(*cfg, out).map_err(ForwardError::Tls)?;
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
                    if let Some(tls) = read.map_err(ForwardError::Tls)? {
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

fn write(mut socket: &TcpStream, bytes: &[u8]) -> Result<usize, ForwardError> {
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

/// Which check failed would be an oracle for the peer.
fn broken(_: TlsError) -> ForwardError {
    ForwardError::Io("I/O error on the TLS connection".into())
}

#[cfg(test)]
#[path = "../tests/unit/stream.rs"]
mod tests;
