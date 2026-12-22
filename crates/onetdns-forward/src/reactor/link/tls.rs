//! The TLS side of a link: a DoT connection. A thread makes it as the blocking path does, with the
//! TLS handshake and the revocation check, either of which may wait on the network; the reactor
//! then seals and opens its records without waiting. Queries go out back to back and each answer
//! is matched to its query by DNS ID, as RFC 7766 allows.

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::time::Instant;

use onetdns_core::Uptime;
use onetdns_tls::{RecordReader, TlsConnection, MAX_FRAGMENT};

use super::{LinkServer, Reply};
use crate::deadline::{deadline_after, tcp_idle_reuse_max};
use crate::dot::{self, tls_io, DotConn};
use crate::forwarder::Forwarder;
use crate::quicdrive::READS_PER_PUMP;
use crate::trust::{RevocationCheck, TlsCacheScope};
use crate::upstream::Endpoint;
use crate::{io_err, ForwardError};

pub(super) struct TlsConn {
    /// Where the connection goes, and the policy it was made under.
    key: dot::Key,
    /// Where the search for the next query's ID starts. An ID only tells apart the queries on one
    /// connection, which no one off the path can answer, so it need not be random; counting keeps
    /// the ID of a query that left from going to another before the late answer comes.
    next_id: u16,
    /// Queries framed for the wire and not sealed yet: those asked while the connection is made.
    queued: Vec<u8>,
    state: State,
}

enum State {
    /// A thread is making the connection. It hangs up its end of `hangup` once `opened` holds the
    /// outcome.
    Connecting {
        hangup: UnixStream,
        opened: Receiver<Result<DotConn, ForwardError>>,
    },
    Up(Box<Up>),
}

struct Up {
    stream: TcpStream,
    tls: TlsConnection,
    /// Sealed records the socket has not taken yet.
    out: Vec<u8>,
    records: RecordReader,
    /// Plaintext that does not make a whole DNS message yet.
    plain: Vec<u8>,
    /// When bytes last arrived.
    heard: Instant,
    /// When a message last arrived. Servers drop idle connections in real time, so this counts
    /// time spent suspended.
    answered: Uptime,
}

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
    /// Starts the thread that makes the connection. It has as long as a query has across all its
    /// upstreams, and goes on whether or not a query still waits, so the next one can use the
    /// connection.
    pub(super) fn open(
        forwarder: &Arc<Forwarder>,
        server: LinkServer<'_>,
        scope: TlsCacheScope,
    ) -> Result<Self, ForwardError> {
        let key: dot::Key = (Endpoint::Direct(server.addr), server.name.into(), scope);
        let (hangup, hung) = UnixStream::pair().map_err(io_err)?;
        let (outcome, opened) = mpsc::sync_channel(1);
        let (to, forwarder) = (key.clone(), forwarder.clone());
        let (revocation, session) = (RevocationCheck::current(), dot::kept_session(&key));
        let deadline = deadline_after(forwarder.timeout());
        std::thread::Builder::new()
            .name("dot-connect".into())
            .spawn(move || {
                let trust = forwarder.trust_store();
                let _ = outcome.send(dot::connect(&to, trust, &revocation, session, deadline));
                drop(hung);
            })
            .map_err(|error| {
                ForwardError::Io(format!("Could not start the DoT connect thread: {error}"))
            })?;
        Ok(TlsConn {
            key,
            next_id: 0,
            queued: Vec::new(),
            state: State::Connecting { hangup, opened },
        })
    }

    pub(super) fn is_up(&self) -> bool {
        matches!(self.state, State::Up(_))
    }

    pub(super) fn connecting(&self) -> bool {
        matches!(self.state, State::Connecting { .. })
    }

    /// False once the connection has been idle longer than a kept one stays usable.
    pub(super) fn takes_queries(&self) -> bool {
        match &self.state {
            State::Connecting { .. } => true,
            State::Up(up) => up.answered.elapsed() < tcp_idle_reuse_max(),
        }
    }

    /// Whether the server has sent anything since `since`.
    pub(super) fn heard_since(&self, since: Instant) -> bool {
        match &self.state {
            State::Connecting { .. } => true,
            State::Up(up) => up.heard > since,
        }
    }

    /// The thread's end of the line while it connects, then the socket, polled for room to write
    /// while sealed records wait.
    pub(super) fn polled(&self) -> (RawFd, i16) {
        match &self.state {
            State::Connecting { hangup, .. } => (hangup.as_raw_fd(), libc::POLLIN),
            State::Up(up) if up.out.is_empty() => (up.stream.as_raw_fd(), libc::POLLIN),
            State::Up(up) => (up.stream.as_raw_fd(), libc::POLLIN | libc::POLLOUT),
        }
    }

    /// Frames `query` under the next ID none of the queries `in_flight` holds went out with, and
    /// seals it, or queues it while the connection is made. Returns that ID, which the answer will
    /// carry.
    pub(super) fn send(
        &mut self,
        query: &[u8],
        in_flight: impl Fn(u16) -> bool,
    ) -> Result<u64, ForwardError> {
        let len = u16::try_from(query.len()).map_err(|_| ForwardError::BadResponse)?;
        let rest = query.get(2..).ok_or(ForwardError::BadResponse)?;
        let id = free_id(self.next_id, in_flight).ok_or_else(|| {
            ForwardError::Io("Every DNS ID is in use on the DoT connection".into())
        })?;
        self.next_id = id.wrapping_add(1);
        self.queued.extend_from_slice(&len.to_be_bytes());
        self.queued.extend_from_slice(&id.to_be_bytes());
        self.queued.extend_from_slice(rest);
        if let State::Up(up) = &mut self.state {
            up.seal(&mut self.queued)?;
        }
        Ok(u64::from(id))
    }

    /// Writes what the socket takes of the sealed records.
    pub(super) fn flush(&mut self) -> Result<(), ForwardError> {
        match &mut self.state {
            State::Connecting { .. } => Ok(()),
            State::Up(up) => up.flush(),
        }
    }

    /// Takes the thread's outcome once it hangs up, then reads and writes what the socket allows.
    /// Hands each answer to `arrived` under the ID it carries.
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
                    return Err(ForwardError::Io("The DoT connect thread stopped".into()));
                }
            }
        }
        let State::Up(up) = &mut self.state else {
            return Ok(());
        };
        let read = up.read(now, &mut arrived);
        // Alerts, KeyUpdate answers and the queries queued while connecting go out too.
        let flushed = up.flush();
        dot::keep_session(&self.key, &mut up.tls);
        read.and(flushed)
    }

    /// Takes over the connection the thread made, and seals the queries queued meanwhile.
    fn connected(&mut self, conn: DotConn, now: Instant) -> Result<(), ForwardError> {
        let (stream, tls) = conn.into_parts();
        stream.set_nonblocking(true).map_err(io_err)?;
        let mut up = Box::new(Up {
            stream,
            tls,
            out: Vec::new(),
            records: RecordReader::new(),
            plain: Vec::new(),
            heard: now,
            answered: Uptime::now(),
        });
        let sealed = if self.queued.is_empty() {
            Ok(())
        } else {
            up.seal(&mut self.queued)
        };
        self.state = State::Up(up);
        sealed
    }
}

impl Up {
    /// Seals `plain` into records for the wire.
    fn seal(&mut self, plain: &mut Vec<u8>) -> Result<(), ForwardError> {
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
            self.open_records(arrived)?;
        }
        Ok(())
    }

    fn open_records(&mut self, arrived: &mut impl FnMut(u64, Reply)) -> Result<(), ForwardError> {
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
            self.answers(arrived)?;
        }
    }

    /// Hands each whole DNS message in the plaintext to `arrived` under the ID it carries.
    fn answers(&mut self, arrived: &mut impl FnMut(u64, Reply)) -> Result<(), ForwardError> {
        let mut taken = 0;
        let mut found = Ok(());
        while let Some(&len) = self.plain.get(taken..).and_then(<[u8]>::first_chunk) {
            let end = taken + 2 + usize::from(u16::from_be_bytes(len));
            let Some(message) = self.plain.get(taken + 2..end) else {
                break;
            };
            // Too short to carry an ID, so no query can take it.
            let Some(&id) = message.first_chunk() else {
                found = Err(ForwardError::BadResponse);
                break;
            };
            arrived(
                u64::from(u16::from_be_bytes(id)),
                Reply::Dns(message.to_vec()),
            );
            taken = end;
        }
        if taken > 0 {
            self.plain.drain(..taken);
            self.answered = Uptime::now();
        }
        found
    }
}

/// The first ID from `from` on, counting up and wrapping, that `in_flight` does not hold.
fn free_id(from: u16, in_flight: impl Fn(u16) -> bool) -> Option<u16> {
    (0..=u16::MAX)
        .map(|step| from.wrapping_add(step))
        .find(|&id| !in_flight(id))
}

fn closed() -> ForwardError {
    ForwardError::Io("DoT server closed the connection".into())
}

#[cfg(test)]
mod tests {
    use super::free_id;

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
}
