//! Queries the lane could not finish, which its fallback thread resolves through the sync chain.

use super::*;

fn spawn_truncating_authority() -> std::net::SocketAddr {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).expect("mock bind");
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let Ok(req) = Message::parse(&buf[..n]) else {
                continue;
            };
            let Some(q) = req.questions.first().cloned() else {
                continue;
            };
            let mut resp = base_response(&req);
            resp.header.authoritative = true;
            resp.header.truncated = true;
            resp.questions = vec![q.clone()];
            resp.answers.push(ApRecord::new(
                q.name.clone(),
                60,
                ApRData::A(Ipv4Addr::new(192, 0, 2, 7)),
            ));
            let _ = sock.send_to(&resp.try_encode().unwrap(), from);
        }
    });
    addr
}

struct SlowAnswer(std::time::Duration);

impl Resolver for SlowAnswer {
    fn resolve(&self, request: &Message) -> Option<Message> {
        std::thread::sleep(self.0);
        let mut response = base_response(request);
        let name = request.questions.first()?.name.clone();
        response.answers.push(ApRecord::new(
            name,
            60,
            ApRData::A(Ipv4Addr::new(9, 9, 9, 9)),
        ));
        Some(response)
    }
}

#[test]
#[ignore = "꼬리 지연 프로브: cargo test -p onetdns --release -- --ignored --nocapture"]
/// One retried query must not delay those behind it.
fn probe_lane_retry_fallback_head_of_line_delay() {
    use onetdns_runtime::ReactorDisposition;

    const FALLBACK: std::time::Duration = std::time::Duration::from_millis(400);
    let authority = spawn_mixed_truncating_authority();
    let recursor = Arc::new(
        onetdns_recurse::Recursor::new(vec![authority], std::time::Duration::from_millis(800))
            .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
    );
    let layer =
        crate::cache::CacheLayer::new(Arc::new(SlowAnswer(FALLBACK)), 64, 1, 0, 86_400, 0, 0);
    let cache = layer.handle();
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(layer),
        60,
    )
    .with_reactor_lane(recursor, cache);

    let names = ["tc0.", "ok1.", "ok2.", "ok3.", "ok4."];
    let start = std::time::Instant::now();
    for name in names {
        let packet = Message::query(0x60, ApName::from_str(name).unwrap(), ApRt::A)
            .try_encode()
            .unwrap();
        let mut w = onetdns_proto::Writer::with_limit(1232);
        assert_eq!(
            server.reactor_submit(&packet, &ctx(), &mut w, std::time::Instant::now()),
            ReactorDisposition::Submitted,
            "{name}: 레인이 받아야 프로브가 성립한다"
        );
    }

    let mut done: Vec<(std::time::Duration, usize)> = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while done.len() < names.len() && std::time::Instant::now() < deadline {
        let mut fds = Vec::new();
        let mut map = Vec::new();
        server.reactor_collect(&mut fds, &mut map);
        let mut out = Vec::new();
        if !fds.is_empty() {
            unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 50) };
        }
        let now = std::time::Instant::now();
        server.reactor_pump(&fds, 0, &map, now, &mut collect(&mut out));
        server.reactor_tick(now, &mut collect(&mut out));
        for (_, wire) in &out {
            let parsed = Message::parse(wire).expect("응답 파싱");
            let is_fallback = parsed
                .answers
                .iter()
                .any(|record| matches!(record.rdata, ApRData::A(ip) if ip.octets()[0] == 9));
            done.push((start.elapsed(), usize::from(is_fallback)));
        }
    }

    assert_eq!(done.len(), names.len(), "전원 완료해야 한다");
    let lane_max = done
        .iter()
        .filter(|(_, fallback)| *fallback == 0)
        .map(|(at, _)| *at)
        .max()
        .expect("레인 응답이 있어야 한다");
    println!(
        "PROBE 동기 폴백 {:?} 동안 레인 질의 최대 지연 {:?} (완료 {}건)",
        FALLBACK,
        lane_max,
        done.len()
    );
    println!(
        "PROBE 인질 여부: 레인 최대 지연이 폴백 시간의 {:.0}%",
        lane_max.as_secs_f64() / FALLBACK.as_secs_f64() * 100.0
    );
}

#[test]
/// Otherwise only that query would fail.
fn reactor_lane_retry_is_resolved_by_the_sync_chain_not_servfail() {
    use onetdns_runtime::ReactorDisposition;

    let authority = spawn_truncating_authority();
    let (backend, cache) = lane_backend_and_cache();
    let recursor = Arc::new(
        onetdns_recurse::Recursor::new(vec![authority], std::time::Duration::from_millis(500))
            .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
    );
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        backend,
        60,
    )
    .with_reactor_lane(recursor, cache);

    let packet = Message::query(0x21, ApName::from_str("tcexample.").unwrap(), ApRt::A)
        .try_encode()
        .unwrap();
    let mut w = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.reactor_submit(&packet, &ctx(), &mut w, std::time::Instant::now()),
        ReactorDisposition::Submitted
    );

    let mut out = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while out.is_empty() && std::time::Instant::now() < deadline {
        let mut fds = Vec::new();
        let mut map = Vec::new();
        server.reactor_collect(&mut fds, &mut map);

        if fds.is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(2));
        } else {
            unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 100) };
            server.reactor_pump(
                &fds,
                0,
                &map,
                std::time::Instant::now(),
                &mut collect(&mut out),
            );
        }
        server.reactor_tick(std::time::Instant::now(), &mut collect(&mut out));
    }

    assert_eq!(out.len(), 1, "레인이 응답을 냈다");
    let resp = Message::parse(&out[0].1).expect("응답 파싱");
    assert_eq!(
        resp.header.rcode,
        ResponseCode::NoError.0,
        "동기 체인이 풀어야 한다. SERVFAIL이면 레인이 절단 응답을 실패로 종결한 것"
    );
    assert!(
        resp.answers.iter().any(
            |record| matches!(record.rdata, ApRData::A(ip) if ip == Ipv4Addr::new(1, 2, 3, 4))
        ),
        "동기 체인의 답이 나와야 한다: {:?}",
        resp.answers
    );
}

#[test]
/// A retry waits for the fallback thread however many wait before it. Their clients count against
/// the lane's share, and a query resolved on the receive loop holds up every other query of the
/// socket.
fn a_retry_waits_for_the_fallback_thread_however_many_queue() {
    use crate::native::lane::{LaneState, LANE};
    use onetdns_runtime::ReactorDisposition;

    /// Holds the fallback thread until opened, and counts the queries resolved on the receive loop.
    struct Gate {
        receive_loop: std::thread::ThreadId,
        inline: AtomicUsize,
        open: std::sync::Mutex<bool>,
        opened: std::sync::Condvar,
    }
    impl Resolver for Gate {
        fn resolve(&self, request: &Message) -> Option<Message> {
            if std::thread::current().id() == self.receive_loop {
                self.inline.fetch_add(1, Ordering::Relaxed);
            } else {
                let open = self.open.lock().unwrap();
                drop(self.opened.wait_while(open, |open| !*open).unwrap());
            }
            FixedAnswer.resolve(request)
        }
    }

    let gate = Arc::new(Gate {
        receive_loop: std::thread::current().id(),
        inline: AtomicUsize::new(0),
        open: std::sync::Mutex::new(false),
        opened: std::sync::Condvar::new(),
    });
    let layer = crate::cache::CacheLayer::new(gate.clone(), 64, 1, 0, 86_400, 0, 86_400);
    let cache = layer.handle();
    let recursor = Arc::new(
        onetdns_recurse::Recursor::new(
            vec![spawn_truncating_authority()],
            Duration::from_millis(500),
        )
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
    );
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(BlockEngine::empty(
            BlockResponse::NxDomain,
        ))),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(layer),
        60,
    )
    .with_reactor_lane(recursor, cache);
    let drive = |out: &mut Vec<(SocketAddr, Vec<u8>)>| {
        let (mut fds, mut map) = (Vec::new(), Vec::new());
        server.reactor_collect(&mut fds, &mut map);
        // SAFETY: `fds` outlives the call and holds the number of entries passed.
        unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 100) };
        let now = Instant::now();
        server.reactor_pump(&fds, 0, &map, now, &mut collect(out));
        server.reactor_tick(now, &mut collect(out));
    };

    let retries: u16 = 512;
    let mut out = Vec::new();
    let mut w = onetdns_proto::Writer::with_limit(1232);
    for id in 0..retries {
        let name = ApName::from_str(&format!("tcqueue{id}.")).unwrap();
        let packet = Message::query(id, name, ApRt::A).try_encode().unwrap();
        assert_eq!(
            server.reactor_submit(&packet, &ctx(), &mut w, Instant::now()),
            ReactorDisposition::Submitted
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while LANE.with(|slot| slot.borrow().as_ref().map_or(0, LaneState::live)) > 0 {
            assert!(
                Instant::now() < deadline,
                "레인이 질의 {id}를 넘기지 않았다"
            );
            drive(&mut out);
        }
    }
    let waiting = LANE.with(|slot| slot.borrow().as_ref().map_or(0, |st| st.clients.len()));
    let inline = gate.inline.load(Ordering::Relaxed);
    *gate.open.lock().unwrap() = true;
    gate.opened.notify_all();
    let deadline = Instant::now() + Duration::from_secs(10);
    while out.len() < usize::from(retries) && Instant::now() < deadline {
        drive(&mut out);
    }
    assert_eq!(
        inline, 0,
        "fallback 스레드가 살아 있는데 수신 루프가 질의를 직접 풀었다"
    );
    assert_eq!(
        waiting,
        usize::from(retries),
        "넘긴 질의가 모두 fallback 스레드를 기다려야 한다"
    );
    assert_eq!(
        out.len(),
        usize::from(retries),
        "넘긴 질의마다 답이 나가야 한다"
    );
}

#[test]
/// The fallback thread rings the lane's bell, so a loop that waits without a deadline still wakes
/// for its answer; and a lane with nothing left says so, or a shutdown would wait out its whole
/// drain budget.
fn a_fallback_answer_wakes_a_poll_without_a_deadline() {
    use onetdns_runtime::ReactorDisposition;

    let authority = spawn_truncating_authority();
    let (backend, cache) = lane_backend_and_cache();
    let recursor = Arc::new(
        onetdns_recurse::Recursor::new(vec![authority], std::time::Duration::from_millis(500))
            .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
    );
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        backend,
        60,
    )
    .with_reactor_lane(recursor, cache);

    let packet = Message::query(0x22, ApName::from_str("tcwake.").unwrap(), ApRt::A)
        .try_encode()
        .unwrap();
    let mut w = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.reactor_submit(&packet, &ctx(), &mut w, Instant::now()),
        ReactorDisposition::Submitted
    );
    assert!(
        server.reactor_busy(),
        "답을 기다리는 레인이 일이 없다고 했다"
    );

    let mut out = Vec::new();
    while out.is_empty() {
        let (mut fds, mut map) = (Vec::new(), Vec::new());
        server.reactor_collect(&mut fds, &mut map);
        assert!(
            !fds.is_empty(),
            "답을 기다리는 레인은 기다릴 소켓을 내야 한다"
        );
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 10_000) };
        assert!(
            ready > 0,
            "답이 poll을 깨워야 한다. 0이면 시한까지 잠들었다"
        );
        let now = Instant::now();
        server.reactor_pump(&fds, 0, &map, now, &mut collect(&mut out));
        server.reactor_tick(now, &mut collect(&mut out));
    }
    assert_eq!(out.len(), 1, "질의 하나에 응답 하나");
    assert!(
        !server.reactor_busy(),
        "할 일이 없는 레인이 일이 남았다고 했다"
    );
}

#[test]
/// Folding the fallback result into None would make a permanent failure look like a transport
/// failure, and the client would get a false network error reason.
fn reactor_lane_fallback_failure_keeps_its_reason() {
    use onetdns_runtime::ReactorDisposition;

    struct PermanentFailure;
    impl Resolver for PermanentFailure {
        fn resolve(&self, _req: &Message) -> Option<Message> {
            None
        }
        fn resolve_outcome(&self, _req: &Message) -> ResolveOutcome {
            ResolveOutcome::Failure(ResolveFailure::Permanent(Some(
                onetdns_proto::ede_code::NO_REACHABLE_AUTHORITY,
            )))
        }
    }

    let authority = spawn_truncating_authority();
    let layer =
        crate::cache::CacheLayer::new(Arc::new(PermanentFailure), 64, 1, 0, 86_400, 0, 86_400);
    let cache = layer.handle();
    let recursor = Arc::new(
        onetdns_recurse::Recursor::new(vec![authority], std::time::Duration::from_millis(500))
            .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
    );
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(layer),
        60,
    )
    .with_reactor_lane(recursor, cache);

    let mut request = Message::query(0x22, ApName::from_str("tcfail.").unwrap(), ApRt::A);
    request
        .additionals
        .push(onetdns_proto::Edns::default().try_to_record().unwrap());
    let packet = request.try_encode().unwrap();
    let mut w = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.reactor_submit(&packet, &ctx(), &mut w, std::time::Instant::now()),
        ReactorDisposition::Submitted
    );

    let mut out = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while out.is_empty() && std::time::Instant::now() < deadline {
        let mut fds = Vec::new();
        let mut map = Vec::new();
        server.reactor_collect(&mut fds, &mut map);

        if fds.is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(2));
        } else {
            unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 100) };
            server.reactor_pump(
                &fds,
                0,
                &map,
                std::time::Instant::now(),
                &mut collect(&mut out),
            );
        }
        server.reactor_tick(std::time::Instant::now(), &mut collect(&mut out));
    }

    assert_eq!(out.len(), 1, "레인이 응답을 냈다");
    let resp = Message::parse(&out[0].1).expect("응답 파싱");
    assert_eq!(resp.header.rcode, ResponseCode::ServFail.0);
    let ede = resp
        .opt()
        .and_then(onetdns_proto::Edns::from_record)
        .and_then(|edns| edns.ede())
        .map(|(code, _)| code);
    assert_eq!(
        ede,
        Some(onetdns_proto::ede_code::NO_REACHABLE_AUTHORITY),
        "동기 체인이 알린 사유가 나가야 한다. 23이면 실패를 전송 실패로 뭉갠 것"
    );
}

#[test]
/// The fallback thread's cache hit reaches the query log, which the receive loop writes.
fn a_retried_query_the_chain_answers_from_its_cache_is_logged_as_a_hit() {
    struct CachedAnswer;
    impl Resolver for CachedAnswer {
        fn resolve(&self, request: &Message) -> Option<Message> {
            onetdns_forward::note_cache_hit();
            FixedAnswer.resolve(request)
        }
    }
    let recursor = Arc::new(
        onetdns_recurse::Recursor::new(vec![spawn_truncating_authority()], Duration::from_secs(1))
            .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
    );
    let (recorder, stats) = querylog_recorder();
    let filter = onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain);
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(filter)),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(CachedAnswer),
        60,
    )
    .with_reactor_lane(recursor, lane_backend_and_cache().1)
    .with_recorder(Some(recorder));
    let packet = Message::query(0x22, ApName::from_str("tccached.").unwrap(), ApRt::A);
    let mut w = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.reactor_submit(
            &packet.try_encode().unwrap(),
            &ctx(),
            &mut w,
            Instant::now()
        ),
        onetdns_runtime::ReactorDisposition::Submitted
    );
    assert_eq!(pump_lane_until_answered(&server).len(), 1);
    let events = drain_recent(&stats);
    assert_eq!(events.len(), 1);
    assert_ne!(
        events[0].flags & onetdns_control::flag::CACHE_HIT,
        0,
        "보조 스레드의 캐시 적중을 기록에서 빠뜨렸습니다"
    );
}
