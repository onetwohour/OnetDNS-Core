use super::*;

#[test]
fn no_transfer_starts_while_received_ones_wait_for_a_parser() {
    let (_listener, _udp, primary) = tcp_udp_pair();
    let mut refresh = refresh_for(
        vec![catalog_entry("catalog.test", primary)],
        onetdns_authority::ZoneStore::new(),
        Duration::from_secs(60),
    );
    refresh.cores = 1;
    let members = ["m0.test", "m1.test", "m2.test", "m3.test"];
    catalog_refreshed(&mut refresh, "catalog.test", 1, &members);
    let now = uptime().as_secs();
    while let Some(job) = refresh.schedule.pop_due(now) {
        refresh.wait_for_transfer(job, Some(1));
    }
    while refresh.prepared.len() < 3 {
        let (job, remote_serial) = refresh.schedule.pop_waiting(primary).unwrap();
        let query = build_axfr_query(&job.entry.name);
        refresh.prepared.push_back(PreparedSecondaryXfr {
            job,
            remote_serial,
            current: None,
            io: PreparedXfrIo {
                query,
                request_mac: None,
                messages: Vec::new(),
                share: budget::share(),
            },
        });
    }
    let load = |refresh: &Refresh| {
        (
            refresh.prepared.len(),
            refresh.transfers.len(),
            refresh.schedule.waiting(),
        )
    };

    refresh.start_parsers();
    refresh.start_transfers();
    assert_eq!(
        load(&refresh),
        (2, 0, 1),
        "받은 전송이 파서를 기다리는 동안 새 전송을 시작했습니다"
    );
    let deadline = Instant::now() + crate::testing::WAIT;
    while !refresh.prepared.is_empty() {
        assert!(Instant::now() < deadline, "파서가 끝나지 않았습니다");
        refresh.round(&native::NotifyKick::default());
    }
    assert_eq!(
        load(&refresh),
        (0, 1, 0),
        "파서가 받은 전송을 가져가면 같은 회차에 기다리던 전송을 시작합니다"
    );
}

#[test]
fn the_last_parser_is_left_to_the_priority_lane() {
    let (_listener, _udp, primary) = tcp_udp_pair();
    let mut refresh = refresh_for(
        vec![zone_entry("parsed.test", primary)],
        onetdns_authority::ZoneStore::new(),
        Duration::from_secs(60),
    );
    refresh.cores = 1;
    refresh.parsing = 1;
    let mut job = refresh.schedule.pop_due(uptime().as_secs()).unwrap();
    job.priority = false;
    let query = build_axfr_query(&job.entry.name);
    refresh.prepared.push_back(PreparedSecondaryXfr {
        job,
        remote_serial: Some(1),
        current: None,
        io: PreparedXfrIo {
            query,
            request_mac: None,
            messages: Vec::new(),
            share: budget::share(),
        },
    });
    refresh.start_parsers();
    assert_eq!((refresh.prepared.len(), refresh.parsing), (1, 1));
    refresh.prepared[0].job.priority = true;
    refresh.start_parsers();
    assert_eq!((refresh.prepared.len(), refresh.parsing), (0, 2));
}

/// Well under the longest wait, so a wait this short was ended by a wake.
const PROMPT: Duration = Duration::from_millis(250);

fn waited(refresh: &mut Refresh) -> Duration {
    let started = std::time::Instant::now();
    refresh.wait(&Signal::default());
    started.elapsed()
}

#[test]
fn an_idle_task_sleeps_until_notify_a_query_deadline_or_a_due_zone() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let quiet = silent.local_addr().unwrap();
    let mut refresh = refresh_for(
        vec![zone_entry("idle.test", quiet)],
        onetdns_authority::ZoneStore::new(),
        Duration::from_millis(100),
    );
    let job = take(&mut refresh, "idle.test");
    let kick = Arc::new(native::NotifyKick::default());
    assert!(kick.take(&refresh.waker).is_empty());
    let pusher = {
        let kick = kick.clone();
        std::thread::spawn(move || {
            std::thread::sleep(PROMPT);
            kick.push(&zone_name("idle.test"));
        })
    };
    let slept = waited(&mut refresh);
    assert!(
        slept >= PROMPT / 2 && slept < PROMPT * 2,
        "할 일이 없으면 NOTIFY 가 깨울 때까지 잠들어야 합니다: {slept:?}"
    );
    pusher.join().unwrap();

    refresh.prober.start(job);
    let mut done = Vec::new();
    refresh.collect_probes(&mut done);
    // A wait may end a little early, on a timer tick or a stray datagram.
    let started = std::time::Instant::now();
    for _ in 0..3 {
        refresh.wait(&Signal::default());
        refresh.collect_probes(&mut done);
        if !done.is_empty() {
            break;
        }
    }
    let slept = started.elapsed();
    assert!(
        slept >= Duration::from_millis(50) && slept < PROMPT,
        "답이 없으면 질의의 마감 시각에 깨어나야 합니다: {slept:?}"
    );
    assert_eq!(
        done.len(),
        1,
        "마감이 지난 질의는 마감 뒤의 회차에 실패로 끝나야 합니다"
    );

    refresh.schedule.add(
        Arc::new(zone_entry("due.test", quiet)),
        uptime().as_secs(),
        None,
    );
    assert!(
        waited(&mut refresh) < PROMPT,
        "때가 된 영역이 있으면 기다리지 않아야 합니다"
    );
}

#[test]
fn a_transfer_left_unanswered_ends_on_time() {
    let (_listener, _udp, silent) = tcp_udp_pair();
    let mut refresh = refresh_for(
        vec![zone_entry("unanswered.test", silent)],
        onetdns_authority::ZoneStore::new(),
        Duration::from_millis(100),
    );
    let job = take(&mut refresh, "unanswered.test");
    refresh.wait_for_transfer(job, None);
    refresh.start_transfers();
    let started = Instant::now();
    let mut done = Vec::new();
    while done.is_empty() {
        refresh.wait(&Signal::default());
        refresh.collect_transfers(&mut done);
        let slept = started.elapsed();
        assert!(slept < Duration::from_secs(5), "{slept:?}");
    }
}

#[test]
fn an_answer_a_connection_and_an_ended_parser_wake_the_task_at_once() {
    let (answering, soa_server) = soa_test_server(1, Duration::from_millis(50), None);
    let (primary, axfr_server) = axfr_test_server(true);
    let held = transferred(soa_zone("asked.test", 1, [86_400, 3_600, 604_800]));
    let mut refresh = refresh_for(
        vec![
            zone_entry("asked.test", answering),
            zone_entry("moved.test", primary),
        ],
        onetdns_authority::ZoneStore::from_iter([held]),
        Duration::from_secs(5),
    );
    let mut asked = take(&mut refresh, "asked.test");
    let moved = take(&mut refresh, "moved.test");

    refresh.sync(&mut asked, &refresh.store.load());
    refresh.prober.start(asked);
    let mut done = Vec::new();
    refresh.collect_probes(&mut done);
    let slept = waited(&mut refresh);
    assert!(
        slept < PROMPT,
        "SOA 답이 오면 바로 깨어나야 합니다: {slept:?}"
    );
    soa_server.join().unwrap();
    refresh.collect_probes(&mut done);
    assert!(
        matches!(done.as_slice(), [(_, Ok(SecondaryXferOutcome::UpToDate))]),
        "깨어난 회차에 답을 읽어야 합니다"
    );
    done.clear();

    refresh.wait_for_transfer(moved, Some(1));
    refresh.start_transfers();
    assert_eq!(refresh.transfers.len(), 1);
    let slept = waited(&mut refresh);
    assert!(
        slept < PROMPT,
        "전송 연결이 나아갈 수 있으면 바로 깨어나야 합니다: {slept:?}"
    );
    receive(&mut refresh, 1);
    axfr_server.join().unwrap();

    refresh.start_parsers();
    assert_eq!(refresh.parsing, 1);
    let slept = waited(&mut refresh);
    assert!(
        slept < PROMPT,
        "파서가 끝나면 작업을 바로 깨워야 합니다: {slept:?}"
    );
    assert_eq!(
        refresh.parsed.try_iter().count(),
        1,
        "깨어난 회차에 끝난 파서의 결과를 거둬야 합니다"
    );
}

#[test]
fn a_stop_wakes_the_running_task_at_once() {
    let (address, server) = soa_test_server(1, Duration::ZERO, None);
    let mut config = Config::default();
    config.secondary.push(onetdns_config::SecondaryZone {
        origin: "stopped.test".to_string(),
        file: None,
        primary: Some(address.ip()),
        primary_port: Some(address.port()),
        tsig_key: None,
    });
    let zones = onetdns_authority::ZoneStore::from_iter([transferred(soa_zone(
        "stopped.test",
        1,
        [86_400, 3_600, 604_800],
    ))]);
    let shutdown = Arc::<Signal>::default();
    let task = spawn_secondary_refresh_with_timeout(
        &config,
        Default::default(),
        &serving(zones),
        Arc::new(native::NotifyKick::default()),
        shutdown.clone(),
        Duration::from_secs(2),
    )
    .unwrap()
    .unwrap();
    server.join().unwrap();
    std::thread::sleep(Duration::from_millis(100));

    let stopping = std::time::Instant::now();
    shutdown.raise();
    crate::testing::wait_until(
        "작업이 멈추라는 신호에 깨지 않았습니다",
        || task.is_finished(),
    );
    assert!(
        stopping.elapsed() < PROMPT,
        "멈추라는 신호로 작업을 바로 깨워야 합니다: {:?}",
        stopping.elapsed()
    );
    task.join().unwrap();
}
