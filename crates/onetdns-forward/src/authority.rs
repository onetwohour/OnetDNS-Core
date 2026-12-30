//! The recursive resolver's queries to authoritative servers over TCP, DoT, and DoQ. None blocks,
//! so one thread can drive many. Over UDP the resolver asks from its own sockets.

use std::net::SocketAddr;
use std::sync::mpsc::{sync_channel, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use onetdns_core::memory::Holder;
use onetdns_core::poll::{handle, pipe, AsSocket, Handle, Interest, Pipe, Poller, Watch};
use onetdns_core::workers::{self, Extra};
use onetdns_proto::Message;

use crate::opportunistic::{self, DoqExchange, EncryptedRoute, Encryption};
use crate::tcp_query::TcpExchange;
use crate::{with_query_wire, ForwardError};

/// The bytes each table about authoritative servers may hold. Delegations let an attacker pick the
/// servers, so four tables split the share: RFC 9539 statuses, resumption tickets, and the servers
/// whose connections are not reused, one table for TCP and one for encryption.
pub(crate) fn server_table_bytes() -> usize {
    Holder::AuthorityServers.bytes() / 4
}

/// One query over a connection. `advance` does what the socket allows and leaves the rest to the
/// poller; call it again once its socket is ready or `wake_by` comes. The request goes out with its
/// own ID.
pub struct AuthorityExchange {
    watch: Watch,
    connection: Connection,
}

enum Connection {
    Tcp(TcpExchange),
    Doq(DoqExchange),
    Dot(DotThread),
}

impl AuthorityExchange {
    pub fn tcp(
        server: SocketAddr,
        request: &Message,
        deadline: Instant,
    ) -> Result<Self, ForwardError> {
        let id = request.header.id;
        with_query_wire(request, |wire| {
            TcpExchange::start(server, wire, id, deadline)
        })?
        .map(|exchange| Self::over(Connection::Tcp(exchange)))
    }

    pub fn encrypted(
        route: EncryptedRoute,
        request: &Message,
        deadline: Instant,
    ) -> Result<Self, ForwardError> {
        let connection = match route.encryption {
            Encryption::Dot => Connection::Dot(DotThread::start(route, request.clone(), deadline)?),
            Encryption::Doq => Connection::Doq(with_query_wire(request, |wire| {
                let timeout = deadline.saturating_duration_since(Instant::now());
                DoqExchange::start(route.endpoint, wire, deadline, timeout)
            })??),
        };
        Ok(Self::over(connection))
    }

    fn over(connection: Connection) -> Self {
        Self {
            watch: Watch::default(),
            connection,
        }
    }

    pub fn waits_on(&self, socket: Handle) -> bool {
        handle(self.connection.watched().0) == socket
    }

    /// When `advance` next has something to do even if the socket stays quiet.
    pub fn wake_by(&self) -> Instant {
        match &self.connection {
            Connection::Tcp(exchange) => exchange.wake_by(),
            Connection::Doq(exchange) => exchange.wake_by(),
            Connection::Dot(thread) => thread.deadline,
        }
    }

    /// Some once the exchange is over; `close` it then. Until then `poller` watches its socket with
    /// `tag`.
    pub fn advance(
        &mut self,
        request: &Message,
        poller: &Poller,
        tag: u32,
    ) -> Option<Result<Message, ForwardError>> {
        let result = match &mut self.connection {
            Connection::Tcp(exchange) => exchange.advance(request),
            Connection::Doq(exchange) => exchange.advance(request),
            Connection::Dot(thread) => thread.advance(),
        };
        result.or_else(|| {
            let (socket, interest) = self.connection.watched();
            let followed = self.watch.follow(poller, socket, interest, tag);
            followed.err().map(|error| Err(error.into()))
        })
    }

    /// The round trip a TCP connection took to open. An encrypted one measures none.
    pub fn rtt(&self) -> Option<Duration> {
        match &self.connection {
            Connection::Tcp(exchange) => Some(exchange.rtt()),
            Connection::Doq(_) | Connection::Dot(_) => None,
        }
    }

    /// Keeps the connection for the next query when `result` is an answer. An exchange dropped
    /// instead says nothing about the server, which may still have answered.
    pub fn close(mut self, poller: &Poller, result: &Result<Message, ForwardError>) {
        // A connection the poller would not let go of would wake it for whoever uses it next.
        let kept = result.is_ok() && {
            let (socket, _) = self.connection.watched();
            self.watch.end(poller, socket).is_ok()
        };
        match self.connection {
            Connection::Tcp(exchange) if kept => exchange.keep(),
            Connection::Doq(exchange) => exchange.close(result, kept),
            _ => {}
        }
    }

    pub fn run(mut self, request: &Message) -> Result<Message, ForwardError> {
        let poller = Poller::new()?;
        let mut ready = Vec::new();
        loop {
            if let Some(result) = self.advance(request, &poller, 0) {
                self.close(&poller, &result);
                return result;
            }
            let left = self.wake_by().saturating_duration_since(Instant::now());
            poller.wait(&mut ready, Some(left))?;
        }
    }
}

impl Connection {
    fn watched(&self) -> (&dyn AsSocket, Interest) {
        match self {
            Connection::Tcp(exchange) => (exchange.stream(), exchange.interest()),
            Connection::Doq(exchange) => (exchange.socket(), Interest::Read),
            Connection::Dot(thread) => (&thread.done, Interest::Read),
        }
    }
}

/// A query over DoT, whose handshake blocks, on a thread of its own. A server that holds the
/// connection open keeps that thread until the deadline, so it takes a place the process shares.
struct DotThread {
    /// Readable once the thread is done with `answer`.
    done: Pipe,
    answer: Receiver<Result<Message, ForwardError>>,
    deadline: Instant,
}

impl DotThread {
    fn start(
        route: EncryptedRoute,
        request: Message,
        deadline: Instant,
    ) -> Result<Self, ForwardError> {
        Self::start_in(Extra::try_new(), route, request, deadline)
    }

    fn start_in(
        place: Option<Extra>,
        route: EncryptedRoute,
        request: Message,
        deadline: Instant,
    ) -> Result<Self, ForwardError> {
        let place = place.ok_or(ForwardError::Busy)?;
        let (done, ending) = pipe()?;
        let timeout = deadline.saturating_duration_since(Instant::now());
        let (answered, answer) = sync_channel(1);
        std::thread::Builder::new()
            .name("authority-dot".into())
            .stack_size(workers::STACK_BYTES)
            .spawn(move || {
                // Dropped last to first: with `done` ready, the answer is there or never comes.
                let _ending = ending;
                let _place = place;
                let answered = answered;
                // Fails once the query is given up.
                let _ = answered.send(opportunistic::exchange(route, &request, timeout));
            })
            .map_err(|_| ForwardError::Busy)?;
        Ok(Self {
            done,
            answer,
            deadline,
        })
    }

    fn advance(&self) -> Option<Result<Message, ForwardError>> {
        match self.answer.try_recv() {
            Ok(answer) => Some(answer),
            Err(TryRecvError::Disconnected) => Some(Err(ForwardError::BadResponse)),
            Err(TryRecvError::Empty) => {
                (Instant::now() >= self.deadline).then_some(Err(ForwardError::Timeout))
            }
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/authority.rs"]
mod tests;
