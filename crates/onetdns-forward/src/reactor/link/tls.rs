//! The TLS side of a link: a DoT or DoH connection. A thread makes it as the blocking path does,
//! with the TLS handshake and the revocation check, either of which may wait on the network; the
//! reactor then seals and opens its records without waiting. DoT queries go out back to back and
//! each answer is matched to its query by DNS ID, as RFC 7766 allows; each DoH query takes an
//! HTTP/2 stream.

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::Uptime;
use onetdns_http2::{H2Connection, H2Error, H2Response};
use onetdns_tls::{RecordReader, TlsConnection, TlsSession, TrustStore, MAX_FRAGMENT};

use super::{LinkServer, Protocol, Reply};
use crate::connect::{Connected, TlsKey};
use crate::deadline::{bounded_first_try, deadline_after, tcp_idle_reuse_max};
use crate::dot::{self, tls_io};
use crate::forwarder::Forwarder;
use crate::quicdrive::READS_PER_PUMP;
use crate::trust::{RevocationCheck, TlsCacheScope};
use crate::upstream::Endpoint;
use crate::{doh, io_err, ForwardError};

pub(super) struct TlsConn {
    /// Where the connection goes, and the policy it was made under.
    key: TlsKey,
    app: App,
    state: State,
}

/// What runs over the connection.
enum App {
    /// DNS messages, each after its length.
    Dot {
        /// Where the search for the next query's ID starts. An ID only tells apart the queries on
        /// one connection, which no one off the path can answer, so it need not be random;
        /// counting keeps the ID of a query that left from going to another before the late
        /// answer comes.
        next_id: u16,
        /// Queries framed for the wire and not sealed yet.
        queued: Vec<u8>,
    },
    Doh(Box<H2Connection>),
}

enum State {
    /// A thread is making the connection. It hangs up its end of `hangup` once `opened` holds the
    /// outcome.
    Connecting {
        hangup: UnixStream,
        opened: Receiver<Result<Connected, ForwardError>>,
    },
    Up(Box<Up>),
}

struct Up {
    stream: onetdns_core::upstream::Socket<TcpStream>,
    tls: TlsConnection,
    /// About one round trip to the server: how long TCP took to connect.
    rtt: Duration,
    /// Sealed records the socket has not taken yet.
    out: Vec<u8>,
    records: RecordReader,
    /// Plaintext not taken yet: the start of a DNS message or of an HTTP/2 frame.
    plain: Vec<u8>,
    /// When bytes last arrived.
    heard: Instant,
    /// When an answer last arrived. Servers drop idle connections in real time, so this counts
    /// time spent suspended.
    answered: Uptime,
}

/// How a thread makes the connection, as the blocking path makes one.
type Connect = fn(
    &TlsKey,
    &TrustStore,
    &RevocationCheck,
    Option<TlsSession>,
    Instant,
) -> Result<Connected, ForwardError>;

impl Drop for TlsConn {
    /// Without close_notify the server cannot tell the end from a cut.
    fn drop(&mut self) {
        if let State::Up(up) = &mut self.state {
            let _ = up.tls.send_close_notify(&mut up.out);
            let _ = up.flush();
        }
    }
}

impl TlsConn {
    /// Starts the thread that makes the connection to `server`, a DoT or DoH upstream. It has as
    /// long as a query has across all its upstreams, and goes on whether or not a query still
    /// waits, so the next one can use the connection.
    pub(super) fn open(
        forwarder: &Arc<Forwarder>,
        server: LinkServer<'_>,
        scope: TlsCacheScope,
    ) -> Result<Self, ForwardError> {
        let key: TlsKey = (Endpoint::Direct(server.addr), server.name.into(), scope);
        let app = App::of(server.protocol);
        let (hangup, hung) = UnixStream::pair().map_err(io_err)?;
        let (outcome, opened) = mpsc::sync_channel(1);
        let (to, forwarder, connect) = (key.clone(), forwarder.clone(), app.connect());
        let (revocation, session) = (RevocationCheck::current(), app.kept_session(&key));
        let deadline = deadline_after(forwarder.timeout());
        std::thread::Builder::new()
            .name(format!("{}-connect", server.protocol.label()))
            .spawn(move || {
                let trust = forwarder.trust_store();
                let _ = outcome.send(connect(&to, trust, &revocation, session, deadline));
                drop(hung);
            })
            .map_err(|error| {
                let name = server.protocol.name();
                ForwardError::Io(format!(
                    "Could not start the {name} connect thread: {error}"
                ))
            })?;
        Ok(TlsConn {
            key,
            app,
            state: State::Connecting { hangup, opened },
        })
    }

    pub(super) fn is_up(&self) -> bool {
        matches!(self.state, State::Up(_))
    }

    pub(super) fn connecting(&self) -> bool {
        matches!(self.state, State::Connecting { .. })
    }

    /// False once the connection has been idle longer than a kept one stays usable, or its HTTP/2
    /// server is going away.
    pub(super) fn takes_queries(&self) -> bool {
        let fresh = match &self.state {
            State::Connecting { .. } => true,
            State::Up(up) => up.answered.elapsed() < tcp_idle_reuse_max(),
        };
        fresh && !matches!(&self.app, App::Doh(h2) if h2.is_going_away())
    }

    /// Whether a query of `len` bytes can go out now. HTTP/2 caps the requests in flight and the
    /// bytes sent ahead of the server's window.
    pub(super) fn has_room(&self, len: usize) -> bool {
        match &self.app {
            App::Dot { .. } => true,
            App::Doh(h2) => h2.can_send(len),
        }
    }

    /// Whether the server has sent anything since `since`.
    pub(super) fn heard_since(&self, since: Instant) -> bool {
        match &self.state {
            State::Connecting { .. } => true,
            State::Up(up) => up.heard > since,
        }
    }

    /// Readies the check of a connection kept from before: returns when the query sent next gives
    /// the connection up unless the server has sent something since, as on the blocking path. A DoH
    /// server is sent a PING ahead of the query, which it acknowledges before it works on the
    /// query, so it has a few round trips; a DoT server can only answer, so it has as long as a
    /// first try on a kept connection has.
    pub(super) fn probe(&mut self, deadline: Instant) -> Instant {
        match (&mut self.app, &self.state) {
            (App::Doh(h2), State::Up(up)) => {
                // The acknowledgement of a PING still unanswered comes after the query too.
                if !h2.awaits_ping() {
                    h2.ping();
                }
                doh::probe_deadline(up.rtt, deadline)
            }
            _ => bounded_first_try(deadline),
        }
    }

    /// The thread's end of the line while it connects, then the socket: polled for room to write
    /// while sealed records wait, and only then for what arrives.
    pub(super) fn polled(&self) -> (RawFd, i16) {
        match &self.state {
            State::Connecting { hangup, .. } => (hangup.as_raw_fd(), libc::POLLIN),
            State::Up(up) if up.out.is_empty() => (up.stream.as_raw_fd(), libc::POLLIN),
            State::Up(up) => (up.stream.as_raw_fd(), libc::POLLOUT),
        }
    }

    /// Queues `query` for `server` and returns the stream its answer will come on: over DoT the
    /// first DNS ID from the last one on that `in_flight` does not hold, over DoH the HTTP/2
    /// stream. [`TlsConn::flush`] sends it once the connection is up.
    pub(super) fn send(
        &mut self,
        query: &[u8],
        server: LinkServer<'_>,
        in_flight: impl Fn(u16) -> bool,
    ) -> Result<u64, ForwardError> {
        match &mut self.app {
            App::Dot { next_id, queued } => {
                let len = u16::try_from(query.len()).map_err(|_| ForwardError::BadResponse)?;
                let rest = query.get(2..).ok_or(ForwardError::BadResponse)?;
                let id = free_id(*next_id, in_flight).ok_or_else(|| {
                    ForwardError::Io("Every DNS ID is in use on the DoT connection".into())
                })?;
                *next_id = id.wrapping_add(1);
                queued.extend_from_slice(&len.to_be_bytes());
                queued.extend_from_slice(&id.to_be_bytes());
                queued.extend_from_slice(rest);
                Ok(u64::from(id))
            }
            App::Doh(h2) => {
                let stream = h2.query(server.name, server.path, query).map_err(|error| {
                    ForwardError::Io(match error {
                        H2Error::Protocol => "The DoH request headers do not fit one frame".into(),
                        _ => "The DoH connection takes no more requests".into(),
                    })
                })?;
                Ok(u64::from(stream))
            }
        }
    }

    /// Stops waiting on `stream`. A query not yet sealed never goes out. Over DoH a sent stream is
    /// reset, so the server stops on it; a sent DoT query cannot be called back, and its answer is
    /// dropped when it comes.
    pub(super) fn cancel(&mut self, stream: u64) {
        match &mut self.app {
            App::Dot { queued, .. } => {
                if let Ok(id) = u16::try_from(stream) {
                    unqueue(queued, id);
                }
            }
            App::Doh(h2) => {
                if let Ok(stream) = u32::try_from(stream) {
                    h2.cancel(stream);
                }
            }
        }
    }

    /// Seals what is queued and writes what the socket takes of it.
    pub(super) fn flush(&mut self) -> Result<(), ForwardError> {
        match &mut self.state {
            State::Connecting { .. } => Ok(()),
            State::Up(up) => up.seal(self.app.output()).and_then(|()| up.flush()),
        }
    }

    /// Takes the thread's outcome once it hangs up, then writes and reads what the socket allows.
    /// Hands each answer to `arrived` under the stream it came on. Nothing is read while sealed
    /// records wait: what is read may need answering, and a server that does not read what this
    /// side sends could otherwise have it queue answers without end.
    pub(super) fn drive(
        &mut self,
        now: Instant,
        mut arrived: impl FnMut(u64, Reply),
    ) -> Result<(), ForwardError> {
        if let State::Connecting { opened, .. } = &self.state {
            match opened.try_recv() {
                Ok(outcome) => self.connected(outcome?, now)?,
                Err(TryRecvError::Empty) => return Ok(()),
                Err(TryRecvError::Disconnected) => {
                    let name = self.app.protocol().name();
                    return Err(ForwardError::Io(format!(
                        "The {name} connect thread stopped"
                    )));
                }
            }
        }
        let State::Up(up) = &mut self.state else {
            return Ok(());
        };
        up.flush()?;
        let read = if up.out.is_empty() {
            up.read(now, &mut self.app, &mut arrived)
        } else {
            Ok(())
        };
        // Alerts, KeyUpdate answers, what the server's frames ask for, and the queries queued while
        // connecting go out too.
        let flushed = up.seal(self.app.output()).and_then(|()| up.flush());
        self.app.keep_session(&self.key, &mut up.tls);
        read.and(flushed)
    }

    /// Takes over the connection the thread made.
    fn connected(&mut self, (tcp, tls, rtt): Connected, now: Instant) -> Result<(), ForwardError> {
        let stream = tcp.into_inner();
        stream.set_nonblocking(true).map_err(io_err)?;
        self.state = State::Up(Box::new(Up {
            stream,
            tls,
            rtt,
            out: Vec::new(),
            records: RecordReader::new(),
            plain: Vec::new(),
            heard: now,
            answered: Uptime::now(),
        }));
        Ok(())
    }
}

impl App {
    /// `protocol` is DoT or DoH.
    fn of(protocol: Protocol) -> Self {
        if protocol == Protocol::Doh {
            App::Doh(Box::default())
        } else {
            App::Dot {
                next_id: 0,
                queued: Vec::new(),
            }
        }
    }

    fn protocol(&self) -> Protocol {
        match self {
            App::Dot { .. } => Protocol::Dot,
            App::Doh(_) => Protocol::Doh,
        }
    }

    fn connect(&self) -> Connect {
        match self {
            App::Dot { .. } => dot::connect,
            App::Doh(_) => doh::connect,
        }
    }

    fn kept_session(&self, key: &TlsKey) -> Option<TlsSession> {
        match self {
            App::Dot { .. } => dot::kept_session(key),
            App::Doh(_) => doh::kept_session(key),
        }
    }

    fn keep_session(&self, key: &TlsKey, tls: &mut TlsConnection) {
        match self {
            App::Dot { .. } => dot::keep_session(key, tls),
            App::Doh(_) => doh::keep_session(key, tls),
        }
    }

    /// The plaintext waiting to be sealed.
    fn output(&mut self) -> &mut Vec<u8> {
        match self {
            App::Dot { queued, .. } => queued,
            App::Doh(h2) => h2.output(),
        }
    }

    /// Hands each answer that is whole in `plain` to `arrived` under the stream it came on, and
    /// drops what it took. Whether any came.
    fn take(
        &mut self,
        plain: &mut Vec<u8>,
        arrived: &mut impl FnMut(u64, Reply),
    ) -> Result<bool, ForwardError> {
        match self {
            App::Dot { .. } => {
                let mut taken = 0;
                let mut found = Ok(());
                while let Some(&len) = plain.get(taken..).and_then(<[u8]>::first_chunk) {
                    let end = taken + 2 + usize::from(u16::from_be_bytes(len));
                    let Some(message) = plain.get(taken + 2..end) else {
                        break;
                    };
                    // Too short to carry an ID, so no query can take it.
                    let Some(&id) = message.first_chunk() else {
                        found = Err(ForwardError::BadResponse);
                        break;
                    };
                    arrived(
                        u64::from(u16::from_be_bytes(id)),
                        Reply::Dns {
                            message: message.to_vec(),
                            age: 0,
                        },
                    );
                    taken = end;
                }
                plain.drain(..taken);
                found.map(|()| taken > 0)
            }
            App::Doh(h2) => {
                let mut any = false;
                let received = h2.receive_bytes(plain, |stream, response| {
                    any = true;
                    arrived(u64::from(stream), reply(response));
                });
                received.map_err(|_| ForwardError::BadResponse)?;
                Ok(any)
            }
        }
    }
}

impl Up {
    /// Seals `plain` into records for the wire.
    fn seal(&mut self, plain: &mut Vec<u8>) -> Result<(), ForwardError> {
        if plain.is_empty() {
            return Ok(());
        }
        self.tls.write_app(&mut self.out, plain).map_err(tls_io)?;
        plain.clear();
        Ok(())
    }

    /// Writes what the socket takes now; the rest waits for the poll to find room.
    fn flush(&mut self) -> Result<(), ForwardError> {
        let mut written = 0;
        let flushed = loop {
            let Some(rest) = self.out.get(written..).filter(|rest| !rest.is_empty()) else {
                break Ok(());
            };
            match self.stream.write(rest) {
                Ok(0) => break Err(closed()),
                Ok(n) => written += n,
                Err(error) if error.kind() == ErrorKind::WouldBlock => break Ok(()),
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => break Err(io_err(error)),
            }
        };
        self.out.drain(..written);
        flushed
    }

    /// Reads what arrived and opens its records. Reads at most `READS_PER_PUMP` times, so a server
    /// that floods the connection cannot keep the thread from the other sockets; the poll reports
    /// the socket again while more waits.
    fn read(
        &mut self,
        now: Instant,
        app: &mut App,
        arrived: &mut impl FnMut(u64, Reply),
    ) -> Result<(), ForwardError> {
        // A record's worth, so one read mostly brings a whole one.
        let mut buf = [0u8; MAX_FRAGMENT];
        for _ in 0..READS_PER_PUMP {
            let n = match self.stream.read(&mut buf) {
                Ok(0) => return Err(closed()),
                Ok(n) => n,
                Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(io_err(error)),
            };
            self.heard = now;
            self.records.feed(&buf[..n]);
            self.open_records(app, arrived)?;
        }
        Ok(())
    }

    fn open_records(
        &mut self,
        app: &mut App,
        arrived: &mut impl FnMut(u64, Reply),
    ) -> Result<(), ForwardError> {
        loop {
            let record = match self.records.next_record() {
                Ok(Some(record)) => record,
                Ok(None) => return Ok(()),
                Err(error) => return Err(tls_io(self.tls.fail_read(&mut self.out, error))),
            };
            match self.tls.open_app_record(record, &mut self.out) {
                Ok(Some(data)) if self.plain.is_empty() => self.plain = data,
                Ok(Some(data)) => self.plain.extend_from_slice(&data),
                Ok(None) => {}
                Err(error) => return Err(tls_io(error)),
            }
            if app.take(&mut self.plain, arrived)? {
                self.answered = Uptime::now();
            }
        }
    }
}

fn reply(response: H2Response) -> Reply {
    match response {
        H2Response::Body { body, age } => Reply::Dns { message: body, age },
        H2Response::Status(status) => Reply::Status(status),
        H2Response::NoRoom => Reply::NoRoom,
        H2Response::Reset => Reply::Reset,
        H2Response::Refused => Reply::Refused,
    }
}

/// The first ID from `from` on, counting up and wrapping, that `in_flight` does not hold.
fn free_id(from: u16, in_flight: impl Fn(u16) -> bool) -> Option<u16> {
    (0..=u16::MAX)
        .map(|step| from.wrapping_add(step))
        .find(|&id| !in_flight(id))
}

/// Drops the DoT query with DNS ID `id` from `queued`, the queries framed and not yet sealed.
fn unqueue(queued: &mut Vec<u8>, id: u16) {
    let mut at = 0;
    while let Some(&[len_hi, len_lo, id_hi, id_lo]) = queued.get(at..at + 4) {
        let end = at + 2 + usize::from(u16::from_be_bytes([len_hi, len_lo]));
        if u16::from_be_bytes([id_hi, id_lo]) == id {
            queued.drain(at..end);
            return;
        }
        at = end;
    }
}

fn closed() -> ForwardError {
    ForwardError::Io("The server closed the TLS connection".into())
}

#[cfg(test)]
mod tests {
    use super::{free_id, unqueue};

    #[test]
    fn dot_ids_count_up_past_those_in_flight_and_wrap() {
        assert_eq!(free_id(7, |_| false), Some(7));
        assert_eq!(free_id(7, |id| id == 7 || id == 8), Some(9));
        assert_eq!(free_id(u16::MAX, |id| id == u16::MAX), Some(0));
    }

    #[test]
    fn a_dot_connection_with_every_id_in_flight_takes_no_more_queries() {
        assert_eq!(free_id(7, |_| true), None);
    }

    #[test]
    /// A DoT query given up while the connection is made is dropped whole, and the others stay.
    fn a_query_given_up_before_it_is_sealed_never_goes() {
        let framed = |id: u16, rest: &[u8]| {
            let len = u16::try_from(2 + rest.len()).unwrap();
            [&len.to_be_bytes()[..], &id.to_be_bytes()[..], rest].concat()
        };
        let mut queued = [framed(1, b"first"), framed(2, b"second"), framed(3, b"x")].concat();
        unqueue(&mut queued, 2);
        assert_eq!(queued, [framed(1, b"first"), framed(3, b"x")].concat());
        unqueue(&mut queued, 9);
        assert_eq!(queued, [framed(1, b"first"), framed(3, b"x")].concat());
    }
}
