use super::*;
use crate::transport::doq::Doq;
use crate::transport::quic_memory::{self, QuicMemoryLease};
use onetdns_core::memory::Budget;
use onetdns_proto::{Name, RecordType};
use std::sync::Condvar;

impl<C: Codec> WorkerPool<C> {
    /// `new` without extra workers, so the queries that find the base workers busy wait for them.
    pub(crate) fn without_extras(resolver: Arc<dyn Resolve>, workers: usize) -> io::Result<Self> {
        Self::build(Pool::without_extras, resolver, workers, None)
    }
}

/// A query whose ID is `id`.
fn query(id: u8) -> Vec<u8> {
    let name = Name::from_str("pool.test").unwrap();
    Message::query(u16::from(id), name, RecordType::A)
        .try_encode()
        .unwrap()
}

fn job(id: u8) -> QueryJob {
    let budget = quic_memory::budget();
    QueryJob {
        conn_key: [id; 8],
        epoch: 1,
        stream_id: id as u64,
        query: query(id),
        peer: "127.0.0.1:0".parse().unwrap(),
        transport: RtTransport::DoQ,
        auth_identity: None,
        token: None,
        charge: QueryCharge::new(QuicMemoryLease::try_new(budget, 0).unwrap()),
    }
}

/// Carries an answer as it is, with nothing before it.
struct Plain;

impl Codec for Plain {
    fn refusal(_: &Message) -> Option<Refusal> {
        None
    }

    fn frame(_: &mut Vec<u8>, _: &mut [u8], _: u32) -> bool {
        true
    }
}

/// Answers with what a closure gives, for a server that recurses when `recursion` is set.
struct Fake<F> {
    resolve: F,
    recursion: bool,
}

impl<F: Fn(&QueryJob) -> Option<Vec<u8>> + Send + Sync + 'static> Resolve for Fake<F> {
    fn resolve(&self, job: &QueryJob, _: &Message, out: &mut Writer) -> Option<u32> {
        out.buf.extend_from_slice(&(self.resolve)(job)?);
        Some(0)
    }

    fn recursion_available(&self, opcode: u8) -> bool {
        self.recursion && opcode == 0
    }
}

fn resolver(
    recursion: bool,
    resolve: impl Fn(&QueryJob) -> Option<Vec<u8>> + Send + Sync + 'static,
) -> Arc<dyn Resolve> {
    Arc::new(Fake { resolve, recursion })
}

fn answer(done: &QueryDone) -> Option<&[u8]> {
    match &done.outcome {
        Outcome::Answer(answer) => Some(answer),
        Outcome::Unanswered | Outcome::Refused(_) => None,
    }
}

fn collect_done<C: Codec>(pool: &WorkerPool<C>, expected: usize) -> VecDeque<QueryDone> {
    let mut out = VecDeque::new();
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
    let resolve = resolver(false, |j: &QueryJob| Some(j.query.clone()));
    let pool = WorkerPool::<Plain>::new(resolve, 3, None).unwrap();
    for i in 0..8 {
        pool.submit(job(i), &mut Flow::default());
    }
    let done = collect_done(&pool, 8);
    assert_eq!(done.len(), 8);
    for d in &done {
        assert_eq!(answer(d), Some(query(d.conn_key[0]).as_slice()));
    }
    pool.shutdown_by(Instant::now() + std::time::Duration::from_secs(5));
}

#[test]
/// The listener only moves bytes, so the worker refuses what is no query, and what breaks the
/// transport's rules, before anything resolves it.
fn workers_refuse_what_the_transport_does_not_carry() {
    let resolve = resolver(false, |j: &QueryJob| Some(j.query.clone()));
    let pool = WorkerPool::<Doq>::new(resolve, 1, None).unwrap();
    let mut response = query(0);
    response[2] |= 0x80;
    for (query, refused) in [
        (vec![0; 11], "malformed DNS message"),
        (response, "unsolicited DNS response"),
        (query(1), "DNS message ID over QUIC must be zero"),
    ] {
        pool.submit(QueryJob { query, ..job(0) }, &mut Flow::default());
        let done = collect_done(&pool, 1);
        assert!(
            matches!(done[0].outcome, Outcome::Refused(reason) if reason == refused),
            "{refused}: 거부하지 않았습니다"
        );
    }
    pool.submit(job(0), &mut Flow::default());
    let done = collect_done(&pool, 1);
    let mut framed = vec![0, query(0).len() as u8];
    framed.extend_from_slice(&query(0));
    assert_eq!(answer(&done[0]), Some(framed.as_slice()), "DoQ 답의 틀");
    pool.shutdown_by(Instant::now() + std::time::Duration::from_secs(5));
}

#[test]
/// The answer is encoded in the worker's writer and framed there, so beyond reading the query
/// it costs only the buffer it leaves in, sized to what it carries.
fn an_answer_allocates_only_the_buffer_it_leaves_in() {
    struct Echo;
    impl Resolve for Echo {
        fn resolve(&self, job: &QueryJob, _: &Message, out: &mut Writer) -> Option<u32> {
            out.buf.extend_from_slice(&job.query);
            Some(60)
        }
        fn recursion_available(&self, _: u8) -> bool {
            false
        }
    }
    let queries = Queries::<crate::transport::doh3::Doh3> {
        resolver: Arc::new(Echo),
        done: Mutex::new(VecDeque::new()),
        done_notify: None,
        codec: PhantomData,
    };
    let mut scratch = queries.local();
    let job = job(0);
    queries.answer(&mut scratch, &job);
    let before = crate::testing::allocations::on_this_thread();
    drop(Message::parse(&job.query));
    let reading = crate::testing::allocations::on_this_thread() - before;
    let before = crate::testing::allocations::on_this_thread();
    let outcome = queries.answer(&mut scratch, &job);
    let allocations = crate::testing::allocations::on_this_thread() - before;
    let Outcome::Answer(answer) = outcome else {
        panic!("답이 나오지 않았습니다");
    };
    let mut whole = Vec::new();
    onetdns_quic::h3::answer_head(&mut whole, job.query.len(), 60);
    whole.extend_from_slice(&job.query);
    assert_eq!(
        answer, whole,
        "해석기가 준 max-age 를 단 DoH3 머리 뒤의 DNS 답"
    );
    assert_eq!(allocations, reading + 1, "질의를 읽는 것 말고 답에 든 할당");
    assert_eq!(answer.capacity(), answer.len(), "답 버퍼에 남는 자리");
}

#[test]
/// One worker waits on the slow job, so the pool starts another for the rest.
fn slow_job_does_not_stall_fast_jobs() {
    let resolve = resolver(false, |j: &QueryJob| {
        if j.conn_key == [0xFF; 8] {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        Some(j.query.clone())
    });
    let pool = WorkerPool::<Plain>::new(resolve, 1, None).unwrap();
    pool.submit(
        QueryJob {
            conn_key: [0xFF; 8],
            ..job(1)
        },
        &mut Flow::default(),
    );
    for i in 2..6 {
        pool.submit(job(i), &mut Flow::default());
    }
    let start = std::time::Instant::now();
    let mut fast = 0;
    while fast < 4 && start.elapsed() < std::time::Duration::from_millis(150) {
        let mut out = VecDeque::new();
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
        Some(j.query.clone())
    });
    let pool = WorkerPool::<Plain>::without_extras(resolve, 1).unwrap();
    for i in 0..=u8::MAX {
        pool.submit(job(i), &mut Flow::default());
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
/// The listener hands back the queue it emptied, so the answers move without a copy, and the
/// workers keep only the room that queue's last batch left.
fn taking_answers_trades_queues_and_gives_back_room() {
    let resolve = resolver(false, |j: &QueryJob| Some(j.query.clone()));
    let pool = WorkerPool::<Plain>::new(resolve, 1, None).unwrap();
    pool.submit(job(1), &mut Flow::default());
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    while pool.0.work().done.lock().unwrap().is_empty() && Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let mut emptied = VecDeque::with_capacity(4096);
    pool.drain_done(&mut emptied);
    assert_eq!(emptied.len(), 1, "답을 가져오지 못했습니다");
    assert!(emptied.capacity() < 4096, "답을 옮기며 복사했습니다");
    let kept = pool.0.work().done.lock().unwrap().capacity();
    assert!(
        kept <= 8,
        "워커의 큐가 지난 묶음의 칸 {kept}개를 그대로 쥐었습니다"
    );
    pool.shutdown_by(Instant::now() + std::time::Duration::from_secs(5));
}

#[test]
/// The listener then resets the answer's stream, as for any query left unanswered, but the
/// drop is counted apart from those.
fn an_answer_past_its_share_of_a_full_budget_is_dropped() {
    let counted = || crate::transport::testing::error_count("doq", "answer_memory_budget");
    let before = counted();
    let opening = 4096;
    // Each answer is as long as its stream's ID.
    let resolve = resolver(false, |j: &QueryJob| Some(vec![0; j.stream_id as usize]));
    let pool = WorkerPool::<Plain>::new(resolve, 1, None).unwrap();
    let budget = Arc::new(Budget::new(opening + 4096));
    let lease = QuicMemoryLease::try_new(budget.clone(), opening).unwrap();
    for (len, answered) in [(1024, true), (8192, false)] {
        pool.submit(
            QueryJob {
                stream_id: len,
                charge: QueryCharge::new(lease.clone()),
                ..job(1)
            },
            &mut Flow::default(),
        );
        let done = collect_done(&pool, 1);
        assert_eq!(
            answer(&done[0]).is_some(),
            answered,
            "{len} 바이트 답을 연결의 몫에 맞게 다루지 않았다"
        );
    }
    assert_eq!(budget.used(), opening, "답의 몫이 돌아오지 않았다");
    assert!(
        counted() > before,
        "몫을 넘어 버린 답을 전송 오류로 세지 않았다"
    );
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
    let pool = WorkerPool::<Plain>::new(resolve, 1, None).unwrap();
    pool.submit(job(1), &mut Flow::default());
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
    assert!(servfail_from_raw(&[0; 11], recursive.as_ref()).is_none());
    let mut response = [0u8; 12];
    response[2] = 0x80;
    assert!(servfail_from_raw(&response, recursive.as_ref()).is_none());

    let mut query = [0u8; 12];
    query[..2].copy_from_slice(&0xCAFEu16.to_be_bytes());
    query[2..4].copy_from_slice(&0x0110u16.to_be_bytes());
    for recursion in [false, true] {
        let wire = servfail_from_raw(&query, resolver(recursion, |_| None).as_ref());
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
    let (notify, wake_source) = udp_completion_notifier(listener.local_addr().unwrap()).unwrap();
    let resolve = resolver(false, |j: &QueryJob| Some(j.query.clone()));
    let pool = WorkerPool::<Plain>::new(resolve, 1, Some(notify)).unwrap();
    pool.submit(job(7), &mut Flow::default());

    let mut packet = [0u8; 8];
    let (n, source) = listener.recv_from(&mut packet).unwrap();
    assert!(is_completion_wake(source, wake_source, &packet[..n]));
    let mut done = VecDeque::new();
    pool.drain_done(&mut done);
    assert_eq!(done.len(), 1);
    pool.shutdown_by(Instant::now() + std::time::Duration::from_secs(5));
}

#[test]
/// The SERVFAIL still says whether the server recurses. Either worker may take either job, so
/// the job itself decides whether it panics.
fn a_panicking_job_gets_servfail_and_the_pool_goes_on() {
    for recursion in [false, true] {
        let resolve = resolver(recursion, |job: &QueryJob| {
            if job.query[..2] == [0x11, 0x11] {
                panic!("simulated resolver panic");
            }
            Some(job.query.clone())
        });
        let pool = WorkerPool::<Plain>::new(resolve, 1, None).unwrap();
        for (n, id, name) in [(1, 0x1111, "panic.example"), (2, 0x2222, "healthy.example")] {
            let mut next = job(n);
            next.query = Message::query(id, Name::from_str(name).unwrap(), RecordType::A)
                .try_encode()
                .unwrap();
            pool.submit(next, &mut Flow::default());
        }

        let mut done: Vec<Message> = collect_done(&pool, 2)
            .iter()
            .map(|done| Message::parse(answer(done).unwrap()).unwrap())
            .collect();
        done.sort_by_key(|message| message.header.id);
        assert_eq!(done.len(), 2);
        let (failed, healthy) = (&done[0], &done[1]);
        assert_eq!(failed.header.id, 0x1111);
        assert_eq!(failed.header.rcode, ResponseCode::ServFail.0);
        assert_eq!(failed.header.recursion_available, recursion);
        assert_eq!(healthy.header.id, 0x2222);
        assert!(!healthy.header.response);
        pool.shutdown_by(Instant::now() + std::time::Duration::from_secs(5));
    }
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

/// The freshness lifetime of the answer `server` writes for `job`, if it writes one.
fn resolved(server: &NativeServer, job: &QueryJob) -> Option<u32> {
    let request = Message::parse(&job.query).unwrap();
    server.resolve(job, &request, &mut Writer::new())
}

#[test]
fn a_job_is_answered_as_the_identity_its_connection_proved() {
    let server = vip_only_server();
    let query = Message::query(7, Name::from_str("blocked.test").unwrap(), RecordType::A)
        .try_encode()
        .unwrap();
    let verified = QueryJob {
        query,
        auth_identity: Some(Arc::from("vip")),
        ..job(1)
    };
    assert!(
        resolved(&server, &verified).is_some(),
        "연결이 인증한 신원이 질의의 클라이언트 ID 가 되어야 합니다"
    );
    let both = QueryJob {
        token: TokenIdentity::of("000102030405060708090a0b0c0d0e0f"),
        ..verified
    };
    assert!(
        resolved(&server, &both).is_some(),
        "인증서와 토큰이 함께 있으면 인증서가 클라이언트를 정해야 합니다"
    );
    let anonymous = QueryJob {
        auth_identity: None,
        token: None,
        ..both
    };
    assert!(
        resolved(&server, &anonymous).is_none(),
        "대조군이 무효입니다: 신원이 없는 질의는 ID 로 허용한 클라이언트가 아니므로 버려야 합니다"
    );
}
