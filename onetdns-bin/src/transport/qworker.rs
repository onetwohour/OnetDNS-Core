//! Query worker pool, so one slow query does not hold up the fast ones behind it. The receiver only
//! queues; workers resolve and report completion. The queue takes every query: a connection has no
//! more in flight than the streams its memory share allows, and each query and answer is charged
//! to it. While every worker is busy, as when all wait on upstreams, the pool starts another.
//!
//! A panic fails only its own query: it is caught and turned into a minimal failure response, and
//! the worker moves on.

use std::collections::VecDeque;
use std::io;
use std::marker::PhantomData;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use onetdns_core::memory::{queue_entry_bytes, queue_room};
use onetdns_core::token::TokenIdentity;
use onetdns_core::workers::{self, Flow, Pool, Work};
use onetdns_proto::{Message, ResponseCode, Writer};
use onetdns_runtime::{Handler, RequestCtx, Transmit, Transport as RtTransport};

use super::observe;
use super::quic_listener::ConnKey;
use super::quic_memory::QueryCharge;
use crate::native::{core_transport, NativeServer};

pub struct QueryJob {
    pub conn_key: ConnKey,
    /// Tells late answers for a finished connection apart.
    pub epoch: u64,
    pub stream_id: u64,
    /// As received.
    pub query: Vec<u8>,
    pub peer: SocketAddr,
    pub transport: RtTransport,
    /// The identity the client's certificate proved, shared with the connection.
    pub auth_identity: Option<Arc<str>>,
    /// The identity of a DoH3 path token a client entry lists.
    pub token: Option<TokenIdentity>,
    /// Charges the job's bytes, and then its answer's, to the connection.
    pub charge: QueryCharge,
}

impl QueryJob {
    /// Its query, and the room it takes in the pool's queue.
    pub fn held(&self) -> usize {
        workers::waiting_bytes::<Self>() + self.query.capacity()
    }
}

pub struct QueryDone {
    pub conn_key: ConnKey,
    pub epoch: u64,
    pub stream_id: u64,
    pub outcome: Outcome,
    pub charge: QueryCharge,
}

/// What a worker made of a query.
pub enum Outcome {
    /// What the query's stream carries back.
    Answer(Vec<u8>),
    /// No answer was made, or the connection could not hold it.
    Unanswered,
    /// The query broke the transport's rules; the reason is what the peer is told.
    Refused(&'static str),
}

/// A query a transport refuses: the stage its error counts under, and what the peer is told.
pub(crate) struct Refusal {
    pub stage: &'static str,
    pub reason: &'static str,
}

/// How a transport carries a query and its answer on a stream. Workers read the query and frame
/// the answer, so the listener's thread only moves bytes.
pub(crate) trait Codec: 'static {
    /// The transport's own rules for a query that parsed as one.
    fn refusal(request: &Message) -> Option<Refusal>;

    /// Writes into `head` what goes before answer `dns` on its stream, and fixes in `dns` what the
    /// transport requires. False when no stream carries `dns`.
    fn frame(head: &mut Vec<u8>, dns: &mut [u8], max_age: u32) -> bool;
}

/// Writes the response into the worker's writer.
struct Reply<'w> {
    out: &'w mut Writer,
    /// The HTTP freshness lifetime of what went out, once something did.
    max_age: Option<u32>,
}

impl Transmit for Reply<'_> {
    fn send(&mut self, response: &Message) -> Option<&[u8]> {
        self.out.clear();
        response.try_encode_into(self.out).ok()?;
        self.max_age = Some(super::doh::http_freshness_secs(response));
        Some(&self.out.buf)
    }
}

/// What the workers run.
pub trait Resolve: Send + Sync + 'static {
    /// Writes the answer to `request` into the empty `out`. Returns its max-age; None sends none.
    fn resolve(&self, job: &QueryJob, request: &Message, out: &mut Writer) -> Option<u32>;

    /// RA of a response to a query with this opcode, for the SERVFAIL the pool sends when no
    /// worker answers.
    fn recursion_available(&self, opcode: u8) -> bool;
}

pub type DoneNotify = Arc<dyn Fn() + Send + Sync>;

const COMPLETION_WAKE: &[u8] = b"\0";

/// The listener sleeps in a socket receive, so completion is signaled by sending that socket a
/// packet. Also returns the sender's address, for `is_completion_wake`.
pub fn udp_completion_notifier(bound: SocketAddr) -> io::Result<(DoneNotify, SocketAddr)> {
    let bind_ip = match bound.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
        IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
        ip => ip,
    };
    let bind = SocketAddr::new(bind_ip, 0);
    let target = match bound {
        SocketAddr::V4(addr) if addr.ip().is_unspecified() => {
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), addr.port())
        }
        SocketAddr::V6(addr) if addr.ip().is_unspecified() => {
            SocketAddr::new(Ipv6Addr::LOCALHOST.into(), addr.port())
        }
        addr => addr,
    };
    let socket = onetdns_core::udp::bind(bind)?;
    socket.set_nonblocking(true)?;
    let source = socket.local_addr()?;
    let failures = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let notify: DoneNotify = Arc::new(move || {
        if let Err(e) = socket.send_to(COMPLETION_WAKE, target) {
            let count = failures.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            if count.is_power_of_two() {
                onetdns_core::warn!(event = "worker.wake_failed", target = %target, count = count, error = %e, "Could not send the completion notice; the finished response waits for the next packet or timer tick");
            }
        }
    });
    Ok((notify, source))
}

/// Both the source and the payload must match; otherwise a packet from outside could pass as a
/// wake.
pub fn is_completion_wake(source: SocketAddr, expected: SocketAddr, packet: &[u8]) -> bool {
    source == expected && packet == COMPLETION_WAKE
}

/// Resolves one listener's queries and keeps the answers until its receive loop takes them.
struct Queries<C> {
    resolver: Arc<dyn Resolve>,
    done: Mutex<VecDeque<QueryDone>>,
    done_notify: Option<DoneNotify>,
    codec: PhantomData<fn() -> C>,
}

/// What a worker keeps from one query to the next, so an answer allocates only the buffer it
/// leaves in. The writer keeps the room its largest answer grew it to.
pub(crate) struct Scratch {
    dns: Writer,
    head: Vec<u8>,
}

impl<C: Codec> Work for Queries<C> {
    type Job = QueryJob;
    type Local = Scratch;

    fn local(&self) -> Scratch {
        Scratch {
            dns: Writer::new(),
            head: Vec::new(),
        }
    }

    fn run(&self, scratch: &mut Scratch, job: QueryJob) {
        let mut outcome = self.answer(scratch, &job);
        let mut charge = job.charge;
        let answer = match &outcome {
            Outcome::Answer(answer) => answer.capacity(),
            Outcome::Unanswered | Outcome::Refused(_) => 0,
        };
        if !charge.set(queue_entry_bytes::<QueryDone>() + answer)
            && matches!(outcome, Outcome::Answer(_))
        {
            // Counted apart from queries the server chose not to answer.
            observe::record_error(
                core_transport(job.transport).name(),
                "answer_memory_budget",
                Some(job.peer),
                "The answer did not fit the connection's share of the memory budget",
            );
            outcome = Outcome::Unanswered;
        }
        let was_empty = {
            let mut done = self.done.lock().unwrap_or_else(|e| e.into_inner());
            let was_empty = done.is_empty();
            done.push_back(QueryDone {
                conn_key: job.conn_key,
                epoch: job.epoch,
                stream_id: job.stream_id,
                outcome,
                charge,
            });
            was_empty
        };
        if was_empty {
            if let Some(notify) = &self.done_notify {
                notify();
            }
        }
    }
}

impl<C: Codec> Queries<C> {
    fn answer(&self, scratch: &mut Scratch, job: &QueryJob) -> Outcome {
        let resolver = self.resolver.as_ref();
        let dns = &mut scratch.dns;
        dns.clear();
        // The pool would catch the panic as well, but the query would get no answer.
        let max_age = match onetdns_core::isolation::catch_request(|| {
            read_and_resolve::<C>(resolver, job, dns)
        }) {
            Ok(Ok(Some(max_age))) => max_age,
            Ok(Ok(None)) => return Outcome::Unanswered,
            Ok(Err(reason)) => return Outcome::Refused(reason),
            Err(_) => {
                let Some(servfail) = servfail_from_raw(&job.query, resolver) else {
                    return Outcome::Unanswered;
                };
                dns.clear();
                dns.buf.extend_from_slice(&servfail);
                0
            }
        };
        scratch.head.clear();
        if !C::frame(&mut scratch.head, &mut dns.buf, max_age) {
            observe::record_error(
                core_transport(job.transport).name(),
                "send_response",
                Some(job.peer),
                "The answer does not fit a stream",
            );
            return Outcome::Unanswered;
        }
        let mut answer = Vec::with_capacity(scratch.head.len() + dns.buf.len());
        answer.extend_from_slice(&scratch.head);
        answer.extend_from_slice(&dns.buf);
        Outcome::Answer(answer)
    }
}

/// Writes the answer to `job` into `out` and returns its freshness lifetime, or the reason the
/// query is refused.
fn read_and_resolve<C: Codec>(
    resolver: &dyn Resolve,
    job: &QueryJob,
    out: &mut Writer,
) -> Result<Option<u32>, &'static str> {
    let transport = core_transport(job.transport).name();
    let refusal = match Message::parse(&job.query) {
        Ok(request) if !request.header.response => match C::refusal(&request) {
            None => return Ok(resolver.resolve(job, &request, out)),
            Some(refusal) => refusal,
        },
        Ok(_) => Refusal {
            stage: "dns_response_as_query",
            reason: "unsolicited DNS response",
        },
        Err(error) => {
            observe::record_error(transport, "dns_parse", Some(job.peer), error);
            return Err("malformed DNS message");
        }
    };
    observe::record_error(transport, refusal.stage, Some(job.peer), refusal.reason);
    Err(refusal.reason)
}

pub struct WorkerPool<C: Codec>(Arc<Pool<Queries<C>>>);

impl<C: Codec> WorkerPool<C> {
    /// Starts `workers` base workers, at least one, so a query always has a worker to wait for.
    pub fn new(
        resolver: Arc<dyn Resolve>,
        workers: usize,
        done_notify: Option<DoneNotify>,
    ) -> io::Result<Self> {
        Self::build(Pool::taking_turns, resolver, workers, done_notify)
    }

    fn build(
        pool: fn(&'static str, Queries<C>, usize) -> Arc<Pool<Queries<C>>>,
        resolver: Arc<dyn Resolve>,
        workers: usize,
        done_notify: Option<DoneNotify>,
    ) -> io::Result<Self> {
        let work = Queries {
            resolver,
            done: Mutex::new(VecDeque::new()),
            done_notify,
            codec: PhantomData,
        };
        // Each connection bounds and pays for its own queries, so the pool bounds none.
        let pool = Self(pool("qworker", work, usize::MAX));
        pool.0.start(workers.max(1))?;
        Ok(pool)
    }

    /// `flow` is the connection's, so its queries take turns with other connections' queries. A
    /// stopped pool drops the job; the listener stops it only after it stops reading. Base workers
    /// stay until then, so nothing else refuses a job.
    pub fn submit(&self, job: QueryJob, flow: &mut Flow) {
        let _ = self.0.submit_in_turn(flow, size_of::<QueryJob>(), || job);
    }

    /// Moves the answers to the back of `out`. The listener's `out` is one it has emptied, so the
    /// two queues trade places and nothing is copied under the lock the workers share; the one the
    /// workers get gives back the room its last batch left.
    pub fn drain_done(&self, out: &mut VecDeque<QueryDone>) {
        let mut done = self.0.work().done.lock().unwrap_or_else(|e| e.into_inner());
        if out.is_empty() {
            std::mem::swap(&mut *done, out);
        } else {
            out.append(&mut done);
        }
        if let Some(room) = queue_room(done.len(), done.capacity()) {
            done.shrink_to(room);
        }
    }

    /// Drops the queued jobs, whose connections are closed, and waits for busy workers until
    /// `deadline`. A worker still resolving after that is left to finish on its own, and its
    /// answer is dropped.
    pub fn shutdown_by(self, deadline: Instant) {
        self.0.abandon(Some(deadline));
    }
}

impl<C: Codec> Drop for WorkerPool<C> {
    fn drop(&mut self) {
        self.0.abandon(Some(Instant::now()));
    }
}

impl Resolve for NativeServer {
    fn resolve(&self, job: &QueryJob, request: &Message, out: &mut Writer) -> Option<u32> {
        let ctx = RequestCtx {
            src: job.peer,
            transport: job.transport,
            raw: Some(job.query.as_slice()),
            auth_identity: super::doh::auth_identity(
                job.auth_identity.as_deref(),
                job.token.as_ref(),
            ),
        };
        let mut reply = Reply { out, max_age: None };
        self.respond(request, &ctx, Instant::now(), &mut reply);
        reply.max_age
    }

    fn recursion_available(&self, opcode: u8) -> bool {
        self.features.load().recursion_available(opcode)
    }
}

/// The panic may have come from parsing, and parsing again would panic at the same place, so only
/// the header is patched.
fn servfail_from_raw(query: &[u8], resolver: &dyn Resolve) -> Option<[u8; 12]> {
    if query.len() < 12 || query[2] & 0x80 != 0 {
        return None;
    }
    let request_flags = u16::from_be_bytes([query[2], query[3]]);
    let opcode = ((request_flags >> 11) & 0xF) as u8;
    let recursion_available = if resolver.recursion_available(opcode) {
        0x0080
    } else {
        0
    };
    let response_flags = 0x8000
        | (request_flags & (0x7800 | 0x0100 | 0x0010))
        | recursion_available
        | ResponseCode::ServFail.0;
    let mut wire = [0; 12];
    wire[..2].copy_from_slice(&query[..2]);
    wire[2..4].copy_from_slice(&response_flags.to_be_bytes());
    Some(wire)
}

/// Workers a listener starts with: `configured`, or one per core when that is 0. Each starts more
/// while all of its workers are busy, so waiting on upstreams needs none in advance. DNSCrypt and
/// QUIC listeners pass 0, since `workers` names plain DNS only.
pub(crate) fn base_workers(configured: usize) -> usize {
    if configured != 0 {
        return configured;
    }
    std::thread::available_parallelism().map_or(1, |count| count.get())
}

#[cfg(test)]
#[path = "../../tests/unit/transport/qworker.rs"]
mod tests;
