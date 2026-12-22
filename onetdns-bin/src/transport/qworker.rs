//! Query worker pool, so one slow query does not hold up the fast ones behind it. The receiver only
//! queues; workers resolve and report completion. The queue takes every query: a connection has no
//! more in flight than the streams it is allowed, and each query and answer is charged to it.
//!
//! A panic fails only its own query: it is caught and turned into a minimal failure response, and
//! the worker moves on.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;

use onetdns_config::BackendKind;
use onetdns_core::token::TokenIdentity;
use onetdns_proto::{Message, ResponseCode};
use onetdns_runtime::{Handler, RequestCtx, Transmit, Transport as RtTransport};

use super::quic_listener::ConnKey;
use super::quic_memory::QueryCharge;
use crate::native::NativeServer;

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
    pub fn held(&self) -> usize {
        std::mem::size_of::<Self>() + self.query.capacity()
    }
}

pub struct QueryDone {
    pub conn_key: ConnKey,
    pub epoch: u64,
    pub stream_id: u64,
    /// None when no answer could be made, or the connection could not hold it.
    pub wire: Option<Vec<u8>>,
    /// HTTP cache freshness lifetime; DoH3 uses it, DoQ ignores it.
    pub max_age: u32,
    pub charge: QueryCharge,
}

/// Only the code that built the response has the Message, so the lifetime, which only HTTP
/// transports use, travels with the bytes.
pub struct ResolvedAnswer {
    pub wire: Vec<u8>,
    pub max_age: u32,
}

/// Keeps the response for the transport that queued the query.
struct Reply(Option<ResolvedAnswer>);

impl Transmit for Reply {
    fn send(&mut self, response: &Message) -> Option<&[u8]> {
        let answer = self.0.insert(ResolvedAnswer {
            wire: response.try_encode().ok()?,
            max_age: super::doh::http_freshness_secs(response),
        });
        Some(&answer.wire)
    }
}

/// What the workers run.
pub trait Resolve: Send + Sync + 'static {
    /// None sends no answer.
    fn resolve(&self, job: &QueryJob) -> Option<ResolvedAnswer>;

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

struct Queue {
    jobs: VecDeque<QueryJob>,
    closed: bool,
    /// Workers that have not left their loop.
    live: usize,
}

struct Shared {
    resolver: Arc<dyn Resolve>,
    queue: Mutex<Queue>,
    not_empty: Condvar,
    exited: Condvar,
    done: Mutex<VecDeque<QueryDone>>,
    done_notify: Option<DoneNotify>,
}

pub struct WorkerPool {
    shared: Arc<Shared>,
    workers: Vec<JoinHandle<()>>,
}

impl WorkerPool {
    pub fn new(
        resolver: Arc<dyn Resolve>,
        workers: usize,
        done_notify: Option<DoneNotify>,
    ) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            resolver,
            queue: Mutex::new(Queue {
                jobs: VecDeque::new(),
                closed: false,
                live: 0,
            }),
            not_empty: Condvar::new(),
            exited: Condvar::new(),
            done: Mutex::new(VecDeque::new()),
            done_notify,
        });
        let mut handles: Vec<JoinHandle<()>> = Vec::new();
        for i in 0..workers.max(1) {
            let worker_shared = shared.clone();
            let handle = match std::thread::Builder::new()
                .name(format!("qworker-{i}"))
                .spawn(move || worker_loop(&worker_shared))
            {
                Ok(handle) => handle,
                Err(error) => {
                    let mut queue = shared.queue.lock().unwrap_or_else(|e| e.into_inner());
                    queue.closed = true;
                    drop(queue);
                    shared.not_empty.notify_all();
                    for handle in handles {
                        let _ = handle.join();
                    }
                    return Err(error);
                }
            };
            shared.queue.lock().unwrap_or_else(|e| e.into_inner()).live += 1;
            handles.push(handle);
        }
        Ok(WorkerPool {
            shared,
            workers: handles,
        })
    }

    /// A stopped pool drops the job; the listener stops it only after it stops reading.
    pub fn submit(&self, job: QueryJob) {
        let mut q = self.shared.queue.lock().unwrap_or_else(|e| e.into_inner());
        if q.closed {
            return;
        }
        q.jobs.push_back(job);
        drop(q);
        self.shared.not_empty.notify_one();
    }

    pub fn drain_done(&self, out: &mut Vec<QueryDone>) {
        let mut done = self.shared.done.lock().unwrap_or_else(|e| e.into_inner());
        out.extend(done.drain(..));
    }

    /// Drops the queued jobs and waits for busy workers until `deadline`. A worker still resolving
    /// after that is left to finish on its own, and its answer is dropped.
    fn stop(&mut self, deadline: Instant) {
        let mut q = self.shared.queue.lock().unwrap_or_else(|e| e.into_inner());
        q.closed = true;
        q.jobs.clear();
        self.shared.not_empty.notify_all();
        while q.live > 0 {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            q = self
                .shared
                .exited
                .wait_timeout(q, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        let all_left = q.live == 0;
        drop(q);
        for handle in self.workers.drain(..) {
            if all_left || handle.is_finished() {
                let _ = handle.join();
            }
        }
    }

    pub fn shutdown_by(mut self, deadline: Instant) {
        self.stop(deadline);
    }
}

impl Drop for WorkerPool {
    fn drop(&mut self) {
        self.stop(Instant::now());
    }
}

/// Catches panics: an uncaught one would kill the worker over a single query and shrink the pool.
fn worker_loop(shared: &Arc<Shared>) {
    let resolver = shared.resolver.as_ref();
    loop {
        let job = {
            let mut q = shared.queue.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if let Some(job) = q.jobs.pop_front() {
                    break job;
                }
                if q.closed {
                    q.live -= 1;
                    shared.exited.notify_all();
                    return;
                }
                q = shared.not_empty.wait(q).unwrap_or_else(|e| e.into_inner());
            }
        };
        let answer = match onetdns_core::isolation::catch_request(|| resolver.resolve(&job)) {
            Ok(answer) => answer,
            Err(_) => servfail_wire_from_raw(&job.query, resolver)
                .map(|wire| ResolvedAnswer { wire, max_age: 0 }),
        };
        let (mut wire, max_age) = match answer {
            Some(answer) => (Some(answer.wire), answer.max_age),
            None => (None, 0),
        };
        let mut charge = job.charge;
        let held = std::mem::size_of::<QueryDone>() + wire.as_ref().map_or(0, Vec::capacity);
        if !charge.set(held) {
            wire = None;
        }
        let should_notify = {
            let mut done = shared.done.lock().unwrap_or_else(|e| e.into_inner());
            let was_empty = done.is_empty();
            done.push_back(QueryDone {
                conn_key: job.conn_key,
                epoch: job.epoch,
                stream_id: job.stream_id,
                wire,
                max_age,
                charge,
            });
            was_empty
        };
        if should_notify {
            if let Some(notify) = &shared.done_notify {
                notify();
            }
        }
    }
}

impl Resolve for NativeServer {
    fn resolve(&self, job: &QueryJob) -> Option<ResolvedAnswer> {
        let req = Message::parse(&job.query).ok()?;
        if req.header.response {
            return None;
        }
        let ctx = RequestCtx {
            src: job.peer,
            transport: job.transport,
            raw: Some(job.query.as_slice()),
            auth_identity: super::doh::auth_identity(
                job.auth_identity.as_deref(),
                job.token.as_ref(),
            ),
        };
        let mut reply = Reply(None);
        self.respond(&req, &ctx, &mut reply);
        reply.0
    }

    fn recursion_available(&self, opcode: u8) -> bool {
        self.features.load().recursion_available(opcode)
    }
}

/// The panic may have come from parsing, and parsing again would panic at the same place, so only
/// the header is patched.
fn servfail_wire_from_raw(query: &[u8], resolver: &dyn Resolve) -> Option<Vec<u8>> {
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
    let mut wire = vec![0u8; 12];
    wire[..2].copy_from_slice(&query[..2]);
    wire[2..4].copy_from_slice(&response_flags.to_be_bytes());
    Some(wire)
}

const RECURSIVE_UDP_WORKERS_PER_CPU: usize = 5;
const FORWARD_UDP_WORKERS_PER_CPU: usize = 4;

/// UDP and TCP worker counts. Recursion waits longer for answers, so it gets more UDP workers. A
/// configured count was already held to `onetdns_runtime::MAX_WORKERS` when the config loaded.
pub(crate) fn plain_dns_worker_counts(
    configured: usize,
    backend: BackendKind,
    available_cpus: usize,
) -> (usize, usize) {
    use onetdns_runtime::MAX_WORKERS;

    if configured != 0 {
        return (configured, configured);
    }
    let cpus = available_cpus.clamp(1, MAX_WORKERS);
    let per_cpu = if matches!(backend, BackendKind::Recurse | BackendKind::Split) {
        RECURSIVE_UDP_WORKERS_PER_CPU
    } else {
        FORWARD_UDP_WORKERS_PER_CPU
    };
    let udp_workers = cpus.saturating_mul(per_cpu).min(MAX_WORKERS);
    (udp_workers, cpus)
}

/// Workers for each DNSCrypt and QUIC listener. They wait on upstreams as the plain DNS workers
/// do, so they are counted the same way; `workers` names plain DNS only and is not applied.
pub(crate) fn pool_workers(backend: BackendKind) -> usize {
    let cpus = std::thread::available_parallelism().map_or(1, |count| count.get());
    plain_dns_worker_counts(0, backend, cpus).0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::quic_memory::{QuicMemoryBudget, QuicMemoryLease};

    fn job(id: u8) -> QueryJob {
        let budget = Arc::new(QuicMemoryBudget::default());
        QueryJob {
            conn_key: [id; 8],
            epoch: 1,
            stream_id: id as u64,
            query: vec![id, id, id],
            peer: "127.0.0.1:0".parse().unwrap(),
            transport: RtTransport::DoQ,
            auth_identity: None,
            token: None,
            charge: QueryCharge::new(QuicMemoryLease::try_new(budget).unwrap()),
        }
    }

    /// Resolves with a closure, for a server that recurses when `recursion` is set.
    struct Fake<F> {
        resolve: F,
        recursion: bool,
    }

    impl<F: Fn(&QueryJob) -> Option<ResolvedAnswer> + Send + Sync + 'static> Resolve for Fake<F> {
        fn resolve(&self, job: &QueryJob) -> Option<ResolvedAnswer> {
            (self.resolve)(job)
        }

        fn recursion_available(&self, opcode: u8) -> bool {
            self.recursion && opcode == 0
        }
    }

    fn resolver(
        recursion: bool,
        resolve: impl Fn(&QueryJob) -> Option<ResolvedAnswer> + Send + Sync + 'static,
    ) -> Arc<dyn Resolve> {
        Arc::new(Fake { resolve, recursion })
    }

    fn collect_done(pool: &WorkerPool, expected: usize) -> Vec<QueryDone> {
        let mut out = Vec::new();
        for _ in 0..500 {
            pool.drain_done(&mut out);
            if out.len() >= expected {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        out
    }

    #[test]
    fn pool_resolves_and_returns_completions() {
        let resolve = resolver(false, |j: &QueryJob| {
            Some(ResolvedAnswer {
                wire: j.query.clone(),
                max_age: 0,
            })
        });
        let pool = WorkerPool::new(resolve, 3, None).unwrap();
        for i in 0..8 {
            pool.submit(job(i));
        }
        let done = collect_done(&pool, 8);
        assert_eq!(done.len(), 8);
        for d in &done {
            assert_eq!(d.wire.as_deref(), Some([d.conn_key[0]; 3].as_slice()));
        }
        pool.shutdown_by(Instant::now() + std::time::Duration::from_secs(5));
    }

    #[test]
    fn slow_job_does_not_stall_fast_jobs() {
        let resolve = resolver(false, |j: &QueryJob| {
            if j.conn_key == [0xFF; 8] {
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            Some(ResolvedAnswer {
                wire: j.query.clone(),
                max_age: 0,
            })
        });
        let pool = WorkerPool::new(resolve, 2, None).unwrap();
        pool.submit(QueryJob {
            conn_key: [0xFF; 8],
            ..job(1)
        });
        for i in 2..6 {
            pool.submit(job(i));
        }
        let start = std::time::Instant::now();
        let mut fast = 0;
        while fast < 4 && start.elapsed() < std::time::Duration::from_millis(150) {
            let mut out = Vec::new();
            pool.drain_done(&mut out);
            for d in out {
                if d.conn_key != [0xFF; 8] {
                    fast += 1;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert_eq!(
            fast, 4,
            "빠른 job은 느린 job(200ms)에 막히지 않고 150ms 내 완료되어야"
        );
        pool.shutdown_by(Instant::now() + std::time::Duration::from_secs(5));
    }

    #[test]
    /// The queue takes every query while the workers are busy, and each gets its answer once they
    /// are free.
    fn pool_queues_every_query_while_its_workers_are_busy() {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let g = gate.clone();
        let resolve = resolver(false, move |j: &QueryJob| {
            let (lock, cv) = &*g;
            let mut open = lock.lock().unwrap_or_else(|e| e.into_inner());
            while !*open {
                open = cv.wait(open).unwrap_or_else(|e| e.into_inner());
            }
            Some(ResolvedAnswer {
                wire: j.query.clone(),
                max_age: 0,
            })
        });
        let pool = WorkerPool::new(resolve, 1, None).unwrap();
        for i in 0..=u8::MAX {
            pool.submit(job(i));
        }
        {
            let (lock, cv) = &*gate;
            *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
            cv.notify_all();
        }
        assert_eq!(
            collect_done(&pool, 256).len(),
            256,
            "워커가 바쁜 동안 받은 질의마다 답이 나와야 한다"
        );
        pool.shutdown_by(Instant::now() + std::time::Duration::from_secs(5));
    }

    #[test]
    /// The listener then resets the answer's stream, as for any query left unanswered.
    fn an_answer_past_its_share_of_a_full_budget_is_dropped() {
        let base = crate::transport::quic_memory::QUIC_CONNECTION_BASE_CHARGE;
        let resolve = resolver(false, |j: &QueryJob| {
            Some(ResolvedAnswer {
                wire: vec![0; j.query.len()],
                max_age: 0,
            })
        });
        let pool = WorkerPool::new(resolve, 1, None).unwrap();
        let budget = Arc::new(QuicMemoryBudget::new(base + 4096));
        let lease = QuicMemoryLease::try_new(budget.clone()).unwrap();
        for (len, answered) in [(1024, true), (8192, false)] {
            pool.submit(QueryJob {
                query: vec![0; len],
                charge: QueryCharge::new(lease.clone()),
                ..job(1)
            });
            let done = collect_done(&pool, 1);
            assert_eq!(
                done[0].wire.is_some(),
                answered,
                "{len} 바이트 답을 연결의 몫에 맞게 다루지 않았다"
            );
        }
        assert_eq!(budget.used_bytes(), base, "답의 몫이 돌아오지 않았다");
        pool.shutdown_by(Instant::now() + std::time::Duration::from_secs(5));
    }

    #[test]
    fn shutdown_does_not_wait_past_its_deadline_for_a_query_still_resolving() {
        use std::time::{Duration, Instant};

        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let g = gate.clone();
        let resolve = resolver(false, move |_: &QueryJob| {
            let _ = started_tx.send(());
            let (lock, cv) = &*g;
            let open = lock.lock().unwrap_or_else(|e| e.into_inner());
            let _ = cv.wait_timeout_while(open, Duration::from_secs(3), |open| !*open);
            None
        });
        let pool = WorkerPool::new(resolve, 1, None).unwrap();
        pool.submit(job(1));
        started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("작업자가 질의를 맡아야 합니다");

        let begun = Instant::now();
        pool.shutdown_by(begun + Duration::from_millis(100));
        let elapsed = begun.elapsed();
        {
            let (lock, cv) = &*gate;
            *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
            cv.notify_all();
        }
        assert!(
            elapsed < Duration::from_secs(1),
            "해석 중인 작업자를 기한이 지나도록 기다렸습니다: {elapsed:?}"
        );
    }

    #[test]
    /// Reparsing would hit a parser panic again.
    fn raw_panic_fallback_never_reparses_and_emits_minimal_servfail() {
        let recursive = resolver(true, |_: &QueryJob| None);
        assert!(servfail_wire_from_raw(&[0; 11], recursive.as_ref()).is_none());
        let mut response = [0u8; 12];
        response[2] = 0x80;
        assert!(servfail_wire_from_raw(&response, recursive.as_ref()).is_none());

        let mut query = [0u8; 12];
        query[..2].copy_from_slice(&0xCAFEu16.to_be_bytes());
        query[2..4].copy_from_slice(&0x0110u16.to_be_bytes());
        for recursion in [false, true] {
            let wire = servfail_wire_from_raw(&query, resolver(recursion, |_| None).as_ref());
            let parsed = Message::parse(&wire.unwrap()).unwrap();
            assert_eq!(parsed.header.id, 0xCAFE);
            assert!(parsed.header.response);
            assert!(parsed.header.recursion_desired);
            assert!(parsed.header.checking_disabled);
            assert_eq!(parsed.header.recursion_available, recursion);
            assert_eq!(parsed.header.rcode, ResponseCode::ServFail.0);
            assert!(parsed.questions.is_empty());
        }
    }

    #[test]
    fn completion_notifier_wakes_udp_listener_once_work_is_ready() {
        let listener = onetdns_core::udp::bind((std::net::Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        listener
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        let (notify, wake_source) =
            udp_completion_notifier(listener.local_addr().unwrap()).unwrap();
        let resolve = resolver(false, |j: &QueryJob| {
            Some(ResolvedAnswer {
                wire: j.query.clone(),
                max_age: 0,
            })
        });
        let pool = WorkerPool::new(resolve, 1, Some(notify)).unwrap();
        pool.submit(job(7));

        let mut packet = [0u8; 8];
        let (n, source) = listener.recv_from(&mut packet).unwrap();
        assert!(is_completion_wake(source, wake_source, &packet[..n]));
        let mut done = Vec::new();
        pool.drain_done(&mut done);
        assert_eq!(done.len(), 1);
        pool.shutdown_by(Instant::now() + std::time::Duration::from_secs(5));
    }

    #[test]
    /// The SERVFAIL still says whether the server recurses.
    fn panicking_job_returns_servfail_and_worker_processes_next_job() {
        for recursion in [false, true] {
            let calls = std::sync::atomic::AtomicUsize::new(0);
            let resolve = resolver(recursion, move |job: &QueryJob| {
                if calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 {
                    panic!("simulated resolver panic");
                }
                Some(ResolvedAnswer {
                    wire: job.query.clone(),
                    max_age: 0,
                })
            });
            let pool = WorkerPool::new(resolve, 1, None).unwrap();
            let request1 = Message::query(
                0x1111,
                onetdns_proto::Name::from_str("panic.example").unwrap(),
                onetdns_proto::RecordType::A,
            );
            let request2 = Message::query(
                0x2222,
                onetdns_proto::Name::from_str("healthy.example").unwrap(),
                onetdns_proto::RecordType::A,
            );
            let mut first = job(1);
            first.query = request1.try_encode().unwrap();
            let mut second = job(2);
            second.query = request2.try_encode().unwrap();
            pool.submit(first);
            pool.submit(second);

            let done = collect_done(&pool, 2);
            assert_eq!(done.len(), 2);
            let failed = Message::parse(done[0].wire.as_deref().unwrap()).unwrap();
            assert_eq!(failed.header.id, 0x1111);
            assert_eq!(failed.header.rcode, ResponseCode::ServFail.0);
            assert_eq!(failed.header.recursion_available, recursion);
            let healthy = Message::parse(done[1].wire.as_deref().unwrap()).unwrap();
            assert_eq!(healthy.header.id, 0x2222);
            assert!(!healthy.header.response);
            pool.shutdown_by(Instant::now() + std::time::Duration::from_secs(5));
        }
    }

    #[test]
    fn automatic_plain_dns_workers_separate_recursive_udp_from_tcp() {
        assert_eq!(plain_dns_worker_counts(0, BackendKind::Forward, 1), (4, 1));
        assert_eq!(plain_dns_worker_counts(0, BackendKind::Forward, 4), (16, 4));
        assert_eq!(plain_dns_worker_counts(0, BackendKind::Recurse, 1), (5, 1));
        assert_eq!(plain_dns_worker_counts(0, BackendKind::Split, 4), (20, 4));
        assert_eq!(plain_dns_worker_counts(7, BackendKind::Recurse, 1), (7, 7));
        assert_eq!(
            plain_dns_worker_counts(0, BackendKind::Recurse, usize::MAX),
            (onetdns_runtime::MAX_WORKERS, onetdns_runtime::MAX_WORKERS)
        );
    }

    /// Answers only the client ID `vip`, and blocks `blocked.test`.
    fn vip_only_server() -> NativeServer {
        let only_vip = onetdns_security::IpAcl::new(vec![], vec![], false)
            .with_ids(vec!["vip".into()], vec![])
            .with_unlisted_drop(true);
        NativeServer::new(
            Arc::new(onetdns_filter::SharedFilter::from_pointee(
                onetdns_filter::build_from_str(
                    "||blocked.test^\n",
                    "",
                    onetdns_core::BlockResponse::NxDomain,
                ),
            )),
            Arc::new(only_vip),
            vec![],
            Arc::new(crate::native::NativeBackend::forward(
                onetdns_forward::Forwarder::new(
                    vec!["127.0.0.1:9".parse().unwrap()],
                    std::time::Duration::from_secs(1),
                ),
            )),
            60,
        )
    }

    #[test]
    /// The pool asks on every SERVFAIL, so a hot apply reaches it.
    fn the_native_server_tells_the_pool_whether_it_recurses() {
        let server = vip_only_server();
        for offered in [false, true] {
            let mut features = (*server.features.load()).clone();
            features.recursion_offered = offered;
            server.features.store(Arc::new(features));
            assert_eq!(server.recursion_available(0), offered);
            assert!(
                !server.recursion_available(5),
                "UPDATE 응답에는 RA 를 붙이지 않아야 합니다"
            );
        }
    }

    #[test]
    fn a_job_is_answered_as_the_identity_its_connection_proved() {
        let server = vip_only_server();
        let query = Message::query(
            7,
            onetdns_proto::Name::from_str("blocked.test").unwrap(),
            onetdns_proto::RecordType::A,
        )
        .try_encode()
        .unwrap();
        let verified = QueryJob {
            query,
            auth_identity: Some(Arc::from("vip")),
            ..job(1)
        };
        assert!(
            server.resolve(&verified).is_some(),
            "연결이 인증한 신원이 질의의 클라이언트 ID 가 되어야 합니다"
        );
        let both = QueryJob {
            token: TokenIdentity::of("000102030405060708090a0b0c0d0e0f"),
            ..verified
        };
        assert!(
            server.resolve(&both).is_some(),
            "인증서와 토큰이 함께 있으면 인증서가 클라이언트를 정해야 합니다"
        );
        let anonymous = QueryJob {
            auth_identity: None,
            token: None,
            ..both
        };
        assert!(
            server.resolve(&anonymous).is_none(),
            "대조군이 무효입니다: 신원이 없는 질의는 ID 로 허용한 클라이언트가 아니므로 버려야 합니다"
        );
    }
}
