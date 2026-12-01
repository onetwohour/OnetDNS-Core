//! Authority exchanges that do not hold the calling thread, so one thread can wait on several and
//! drop the ones it no longer needs. UDP, TCP, and DoQ run on the caller's thread. A result from
//! another thread (DoT, or the same query another thread already sent) wakes the caller through a
//! loopback socket of its own.

use super::*;
use onetdns_core::poll::{AsSocket, Bell, Interest};
use opportunistic::DoqExchange;

/// Datagrams read per call, so forged answers flooding the socket cannot hold the caller.
const READS_PER_POLL: usize = 64;

/// How often a thread without a wake socket looks for results from other threads.
const WAKELESS_POLL: Duration = Duration::from_millis(10);

thread_local! {
    /// Rung by results from other threads; opened on first use and kept.
    static WAKE: RefCell<Option<Bell>> = const { RefCell::new(None) };
}

/// One query to an authoritative server. Dropping it cancels the exchange, unless other threads
/// joined it: then a thread of its own finishes it for them.
pub struct AuthorityQuery {
    request: Arc<Message>,
    server: SocketAddr,
    policy: CasePolicy,
    deadline: Instant,
    leg: Leg,
}

enum Leg {
    /// Sent from this thread; its socket is waited on.
    Udp(UdpLeg),

    /// Asked over TCP or DoQ, or over TCP again after a truncated answer; also on this thread.
    Conn(ConnLeg),

    /// Filled by another thread. `following`: counted among the flight's waiters.
    Shared {
        flight: Arc<AuthorityFlight>,
        following: bool,
    },

    Ready(Result<Message, ForwardError>),

    Done,
}

struct UdpLeg {
    socket: PooledUdpSocket,
    bind: SocketAddr,
    wire: Vec<u8>,
    wire_id: u16,
    exact_case: bool,
    saw_case_mismatch: bool,

    flight: Option<Led>,
}

struct ConnLeg {
    exchange: ConnExchange,
    flight: Option<Led>,
}

enum ConnExchange {
    Tcp(TcpExchange),
    Doq(DoqExchange),
}

/// The single-flight entry an exchange leads.
type Led = (Hashed<AuthorityQueryKey>, Arc<AuthorityFlight>);

enum Read {
    Answer(Message),
    Truncated,
    Failed(ForwardError),
}

impl AuthorityQuery {
    /// Sends the query from this thread, or hands it to a thread for DoT. Errors, including a
    /// failure to send, come from `poll`. `merge_case` as in `query_server_over`.
    pub fn start(
        server: SocketAddr,
        request: &Arc<Message>,
        timeout: Duration,
        transport: AuthorityTransport,
        merge_case: bool,
    ) -> Self {
        let policy = if merge_case {
            CasePolicy::MergedExact
        } else {
            CasePolicy::Normalized
        };
        let deadline = deadline_after(timeout);
        let leg = match transport {
            AuthorityTransport::Encrypted(Encryption::Dot) => start_on_thread(
                server,
                request,
                timeout,
                transport,
                merge_case,
                (&EXCHANGE_THREADS, MAX_EXCHANGE_THREADS),
            ),
            _ => start_here(server, request, policy, transport, deadline, timeout),
        };
        AuthorityQuery {
            request: request.clone(),
            server,
            policy,
            deadline,
            leg,
        }
    }

    /// When `poll` reports a timeout at the latest.
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Reads what has arrived, without waiting. Some once the exchange is over, and None from then.
    pub fn poll(&mut self) -> Option<Result<Message, ForwardError>> {
        let expired = Instant::now() >= self.deadline;
        let result = match &mut self.leg {
            Leg::Udp(leg) => match leg.read(&self.request, self.server) {
                Some(Read::Answer(answer)) => Ok(answer),
                Some(Read::Failed(error)) => Err(error),
                Some(Read::Truncated) => {
                    self.retry_over_tcp();
                    return self.poll();
                }
                None if expired => Err(leg.timeout_error()),
                None => return None,
            },
            Leg::Conn(leg) => match leg.exchange.advance(&self.request) {
                Some(result) => result,
                None if expired => Err(ForwardError::Timeout),
                None => return None,
            },
            Leg::Shared { flight, .. } => match flight.result() {
                Some(result) => result,
                None if expired => Err(ForwardError::Timeout),
                None => return None,
            },
            Leg::Ready(_) => {
                let Leg::Ready(result) = std::mem::replace(&mut self.leg, Leg::Done) else {
                    unreachable!()
                };
                result
            }
            Leg::Done => return None,
        };
        match std::mem::replace(&mut self.leg, Leg::Done) {
            Leg::Udp(leg) => leg.close(&result),
            Leg::Conn(leg) => leg.close(&result),
            Leg::Shared { flight, following } => leave(&flight, following),
            Leg::Ready(_) | Leg::Done => {}
        }
        Some(conform_authority_answer(&self.request, self.policy, result))
    }

    /// Asks again over TCP, still leading the same flight.
    fn retry_over_tcp(&mut self) {
        let Leg::Udp(leg) = std::mem::replace(&mut self.leg, Leg::Done) else {
            return;
        };
        let UdpLeg {
            socket,
            bind,
            wire,
            wire_id,
            flight,
            ..
        } = leg;
        // The exchange's answer has yet to come, so the socket is not reused.
        discard_pooled_udp_socket(bind, socket);
        self.leg = start_tcp(self.server, &wire, wire_id, self.deadline, flight);
    }
}

impl Drop for AuthorityQuery {
    fn drop(&mut self) {
        match std::mem::replace(&mut self.leg, Leg::Done) {
            Leg::Udp(leg) => leg.abandon(self.request.clone(), self.server, self.deadline),
            Leg::Conn(leg) => leg.abandon(self.request.clone()),
            Leg::Shared { flight, following } => leave(&flight, following),
            Leg::Ready(_) | Leg::Done => {}
        }
    }
}

/// Over UDP, TCP, or DoQ.
fn start_here(
    server: SocketAddr,
    request: &Message,
    policy: CasePolicy,
    transport: AuthorityTransport,
    deadline: Instant,
    timeout: Duration,
) -> Leg {
    let Ok(mut wire) = request.try_encode() else {
        return Leg::Ready(Err(ForwardError::BadResponse));
    };
    let normalize = policy != CasePolicy::Exact;
    let key = AuthorityQueryKey::for_flight(server, transport, &wire, request, normalize);
    let mut flight = None;
    if let Some(key) = key {
        let acquired = acquire_authority_flight(&mut authority_flights().lock_for(&key), &key);
        match acquired {
            Some((existing, false)) => {
                if wake_addr().is_some_and(|wake| existing.watch(wake)) {
                    return Leg::Shared {
                        flight: existing,
                        following: true,
                    };
                }
                existing.waiters.fetch_sub(1, Ordering::SeqCst);
            }
            Some((led, true)) => flight = Some((key, led)),
            None => {}
        }
    }

    let wire_id = next_id();
    wire[0..2].copy_from_slice(&wire_id.to_be_bytes());
    match transport {
        AuthorityTransport::Udp => {}
        AuthorityTransport::Tcp => return start_tcp(server, &wire, wire_id, deadline, flight),
        AuthorityTransport::Encrypted(_) => {
            return match DoqExchange::start(server, &wire, deadline, timeout) {
                Ok(exchange) => Leg::Conn(ConnLeg {
                    exchange: ConnExchange::Doq(exchange),
                    flight,
                }),
                Err(error) => failed(flight, error),
            };
        }
    }
    let bind = outgoing_bind(server);
    let socket = match take_pooled_udp_socket(bind, true) {
        Ok(socket) => socket,
        Err(error) => return failed(flight, io_err(error)),
    };
    if let Err(error) = socket.sock.send_to(&wire, server) {
        discard_pooled_udp_socket(bind, socket);
        return failed(flight, io_err(error));
    }
    Leg::Udp(UdpLeg {
        socket,
        bind,
        wire,
        wire_id,
        exact_case: policy != CasePolicy::Normalized,
        saw_case_mismatch: false,
        flight,
    })
}

fn start_tcp(
    server: SocketAddr,
    wire: &[u8],
    wire_id: u16,
    deadline: Instant,
    flight: Option<Led>,
) -> Leg {
    match TcpExchange::start(server, wire, wire_id, deadline) {
        Ok(exchange) => Leg::Conn(ConnLeg {
            exchange: ConnExchange::Tcp(exchange),
            flight,
        }),
        Err(error) => failed(flight, error),
    }
}

fn failed(flight: Option<Led>, error: ForwardError) -> Leg {
    let result = Err(error);
    if let Some((key, flight)) = flight {
        settle_authority_flight(&key, &flight, &result);
    }
    Leg::Ready(result)
}

/// Exchange threads alive at once. An authority that holds its connections open would otherwise
/// keep one thread per query until the timeout; past the cap, DoT is not asked and the query moves
/// on, rather than holding the caller.
static EXCHANGE_THREADS: AtomicUsize = AtomicUsize::new(0);
const MAX_EXCHANGE_THREADS: usize = 256;

/// False when `threads` is at `max` or no thread starts; `work` then does not run.
pub(super) fn spawn_exchange(
    threads: &'static AtomicUsize,
    max: usize,
    work: impl FnOnce() + Send + 'static,
) -> bool {
    struct Release(&'static AtomicUsize);
    impl Drop for Release {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Relaxed);
        }
    }
    if !reserve_within(threads, max) {
        return false;
    }
    let release = Release(threads);
    std::thread::Builder::new()
        .name("authority-exchange".into())
        .spawn(move || {
            let _release = release;
            work();
        })
        .is_ok()
}

/// `cap`: the thread count and its limit.
fn start_on_thread(
    server: SocketAddr,
    request: &Arc<Message>,
    timeout: Duration,
    transport: AuthorityTransport,
    merge_case: bool,
    cap: (&'static AtomicUsize, usize),
) -> Leg {
    let flight = Arc::new(AuthorityFlight::new());
    if let Some(wake) = wake_addr() {
        flight.watch(wake);
    }
    let exchange = {
        let flight = flight.clone();
        let request = request.clone();
        move || {
            flight.complete(query_server_over(
                server, &request, timeout, transport, merge_case,
            ))
        }
    };
    if !spawn_exchange(cap.0, cap.1, exchange) {
        return Leg::Ready(Err(ForwardError::Io(
            "Too many encrypted exchanges in flight".into(),
        )));
    }
    Leg::Shared {
        flight,
        following: false,
    }
}

impl UdpLeg {
    /// Drops datagrams whose source, ID, or question does not match, as the blocking exchange does,
    /// so a forged answer cannot take the real one's place.
    fn read(&mut self, request: &Message, server: SocketAddr) -> Option<Read> {
        UDP_RECV_BUFFER.with(|slot| {
            let mut buf = slot.borrow_mut();
            for _ in 0..READS_PER_POLL {
                let (len, from) = match self.socket.sock.recv_from(&mut buf) {
                    Ok(received) => received,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => return None,
                    Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                    Err(error) => return Some(Read::Failed(io_err(error))),
                };
                if from != server {
                    continue;
                }
                let Some(answer) = Message::parse_udp_reply(&buf[..len]) else {
                    continue;
                };
                if validate_response(request, &answer, Some(self.wire_id)).is_err() {
                    continue;
                }
                if self.exact_case && !questions_case_exact(&request.questions, &answer.questions) {
                    self.saw_case_mismatch = true;
                    continue;
                }
                if answer.header.truncated {
                    return Some(Read::Truncated);
                }
                return Some(Read::Answer(answer));
            }
            None
        })
    }

    fn timeout_error(&self) -> ForwardError {
        if self.saw_case_mismatch {
            ForwardError::BadResponse
        } else {
            ForwardError::Timeout
        }
    }

    /// Only a socket that ended in an answer goes back to the pool, as in the blocking exchange.
    fn close(self, result: &Result<Message, ForwardError>) {
        if result.is_ok() {
            return_pooled_udp_socket(self.bind, self.socket);
        } else {
            discard_pooled_udp_socket(self.bind, self.socket);
        }
        if let Some((key, flight)) = &self.flight {
            settle_authority_flight(key, flight, result);
        }
    }

    fn abandon(mut self, request: Arc<Message>, server: SocketAddr, deadline: Instant) {
        unpool_udp_socket(self.bind, &mut self.socket);
        let led = self.flight.take();
        hand_off(led, move || self.finish(&request, server, deadline));
    }

    /// Waits out the exchange on a thread of its own.
    fn finish(
        &mut self,
        request: &Message,
        server: SocketAddr,
        deadline: Instant,
    ) -> Result<Message, ForwardError> {
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(self.timeout_error());
            }
            if !onetdns_core::poll::readable(&self.socket.sock, remaining).map_err(io_err)? {
                continue;
            }
            match self.read(request, server) {
                Some(Read::Answer(answer)) => return Ok(answer),
                Some(Read::Failed(error)) => return Err(error),
                Some(Read::Truncated) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    return tcp_exchange(server, &self.wire, self.wire_id, request, remaining);
                }
                None => {}
            }
        }
    }
}

impl ConnLeg {
    fn close(self, result: &Result<Message, ForwardError>) {
        self.exchange.close(result);
        if let Some((key, flight)) = &self.flight {
            settle_authority_flight(key, flight, result);
        }
    }

    fn abandon(self, request: Arc<Message>) {
        let ConnLeg { exchange, flight } = self;
        hand_off(flight, move || exchange.run(&request));
    }
}

impl ConnExchange {
    fn advance(&mut self, request: &Message) -> Option<Result<Message, ForwardError>> {
        match self {
            ConnExchange::Tcp(exchange) => exchange.advance(request),
            ConnExchange::Doq(exchange) => exchange.advance(request),
        }
    }

    fn watched(&self) -> (&dyn AsSocket, Interest) {
        match self {
            ConnExchange::Tcp(exchange) => (exchange.stream(), exchange.interest()),
            ConnExchange::Doq(exchange) => (exchange.socket(), Interest::Read),
        }
    }

    fn wake_by(&self) -> Instant {
        match self {
            ConnExchange::Tcp(exchange) => exchange.wake_by(),
            ConnExchange::Doq(exchange) => exchange.wake_by(),
        }
    }

    fn close(self, result: &Result<Message, ForwardError>) {
        match self {
            ConnExchange::Tcp(exchange) => exchange.close(result),
            ConnExchange::Doq(exchange) => exchange.close(result),
        }
    }

    fn run(self, request: &Message) -> Result<Message, ForwardError> {
        match self {
            ConnExchange::Tcp(exchange) => exchange.run(request),
            ConnExchange::Doq(exchange) => exchange.run(request),
        }
    }
}

/// Stops later queries from joining `led`, and finishes the exchange on a thread for those that
/// already did.
fn hand_off(
    led: Option<Led>,
    finish: impl FnOnce() -> Result<Message, ForwardError> + Send + 'static,
) {
    let Some((key, flight)) = led else {
        return;
    };
    authority_flights().lock_for(&key).map.remove(&key);
    if flight.waiters.load(Ordering::SeqCst) == 0 {
        return;
    }
    let waiting = flight.clone();
    if !spawn_exchange(&EXCHANGE_THREADS, MAX_EXCHANGE_THREADS, move || {
        flight.complete(finish())
    }) {
        waiting.complete(Err(ForwardError::Timeout));
    }
}

fn leave(flight: &AuthorityFlight, following: bool) {
    if let Some(wake) = current_wake() {
        flight.unwatch(wake);
    }
    if following {
        flight.waiters.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Waits until one of `queries` may have moved on, or until `until`; `poll` each afterwards.
pub fn wait_any<'a>(queries: impl Iterator<Item = &'a AuthorityQuery> + Clone, until: Instant) {
    let mut shared = false;
    let mut until = until;
    for query in queries.clone() {
        match &query.leg {
            Leg::Udp(_) => {}
            Leg::Conn(leg) => until = until.min(leg.exchange.wake_by()),
            Leg::Shared { .. } => shared = true,
            Leg::Ready(_) | Leg::Done => return,
        }
    }
    let timeout = until.saturating_duration_since(Instant::now());
    if timeout.is_zero() {
        return;
    }
    WAKE.with(|wake| {
        let wake = wake.borrow();
        let bell = wake.as_ref().filter(|_| shared);
        let timeout = if shared && bell.is_none() {
            timeout.min(WAKELESS_POLL)
        } else {
            timeout
        };
        let sockets = queries
            .filter_map(|query| match &query.leg {
                Leg::Udp(leg) => Some((&leg.socket.sock as &dyn AsSocket, Interest::Read)),
                Leg::Conn(leg) => Some(leg.exchange.watched()),
                _ => None,
            })
            .chain(bell.map(|bell| (bell.socket() as &dyn AsSocket, Interest::Read)));
        if onetdns_core::poll::any_ready(sockets, timeout).is_err() {
            // Keeps a lasting poll failure from spinning until the deadline.
            std::thread::sleep(timeout.min(WAKELESS_POLL));
        }
        if let Some(bell) = bell {
            bell.drain();
        }
    });
}

/// This thread's wake socket, opened on first use.
fn wake_addr() -> Option<SocketAddr> {
    WAKE.with(|wake| {
        let mut wake = wake.borrow_mut();
        if wake.is_none() {
            *wake = Some(Bell::new().ok()?);
        }
        wake.as_ref().map(Bell::addr)
    })
}

fn current_wake() -> Option<SocketAddr> {
    WAKE.try_with(|wake| wake.borrow().as_ref().map(Bell::addr))
        .ok()
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    use onetdns_proto::{Name, RecordType};

    #[test]
    fn dot_past_the_thread_cap_fails_at_once_instead_of_holding_the_caller() {
        static FULL: AtomicUsize = AtomicUsize::new(0);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let request = Arc::new(Message::query(
            1,
            Name::from_str("capped.test").unwrap(),
            RecordType::A,
        ));
        let started = Instant::now();
        let leg = start_on_thread(
            listener.local_addr().unwrap(),
            &request,
            Duration::from_secs(5),
            AuthorityTransport::Encrypted(Encryption::Dot),
            false,
            (&FULL, 0),
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "스레드 상한에서 호출한 스레드가 교환을 기다렸습니다"
        );
        assert!(matches!(leg, Leg::Ready(Err(ForwardError::Io(_)))));
    }
}
