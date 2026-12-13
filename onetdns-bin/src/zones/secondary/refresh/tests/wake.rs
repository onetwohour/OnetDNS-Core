//! What a round starts, and what ends the wait after it: what the task waits on, a stop, and the
//! poll interval.

use super::*;

#[test]
/// Parsers start before connections, so the places parsers free by taking received transfers go
/// to waiting transfers in the same round, not after the next wake.
fn a_round_gives_waiting_transfers_the_places_its_parsers_free() {
    let (_listener, _udp, primary) = tcp_udp_test_listeners();
    let mut refresh = refresh_for(
        vec![catalog_entry("catalog.test", primary)],
        onetdns_authority::ZoneStore::new(),
        Duration::from_secs(60),
    );
    let members: Vec<String> = (0..=SECONDARY_XFR_ADMISSION_MAX_IN_FLIGHT)
        .map(|index| format!("m{index:02}.test"))
        .collect();
    let members: Vec<&str> = members.iter().map(String::as_str).collect();
    catalog_refreshed(&mut refresh, "catalog.test", 1, &members);
    let now = uptime().as_secs();
    while let Some(job) = refresh.schedule.pop_due(now) {
        refresh.schedule.wait(job, 1);
    }
    let budget = Arc::new(XfrBufferBudget::new(0));
    while refresh.prepared.len() < SECONDARY_XFR_ADMISSION_MAX_IN_FLIGHT {
        let (job, remote_serial) = refresh.schedule.pop_waiting(true).unwrap();
        let query = build_axfr_query(&job.entry.name);
        refresh.prepared.push_back(PreparedSecondaryXfr {
            job,
            remote_serial,
            current: None,
            io: PreparedXfrIo {
                query,
                request_mac: None,
                messages: Vec::new(),
            },
            reservation: budget.reservation(),
        });
    }
    assert_eq!(
        (refresh.admission.len(), refresh.schedule.waiting()),
        (0, 1)
    );

    refresh.round(&native::NotifyKick::default());
    assert_eq!(
        (refresh.admission.len(), refresh.schedule.waiting()),
        (1, 0),
        "파서가 전송을 가져가 비운 연결 자리는 같은 회차에 기다리던 전송이 써야 합니다"
    );
}

/// Well under the poll interval, so a wait this short was ended by a wake.
const PROMPT: Duration = Duration::from_millis(250);

fn waited(refresh: &mut Refresh) -> Duration {
    let started = std::time::Instant::now();
    refresh.wait();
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
    assert!(
        waited(&mut refresh) >= SHUTDOWN_POLL / 2,
        "할 일이 없으면 시계를 다시 보는 간격까지 잠들어야 합니다"
    );

    let kick = Arc::new(native::NotifyKick::default());
    assert!(kick.take(refresh.bell.addr()).is_empty());
    let pusher = {
        let kick = kick.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            kick.push(&zone_name("idle.test"));
        })
    };
    assert!(
        waited(&mut refresh) < PROMPT,
        "NOTIFY 가 들어오면 작업을 바로 깨워야 합니다"
    );
    pusher.join().unwrap();

    refresh.prober.start(job);
    let mut done = Vec::new();
    refresh.collect_probes(&mut done);
    // A wait may end a little early, on a timer tick or a stray datagram, and the task waits
    // again; one more wait for each still catches a task that wakes early over and over.
    let started = std::time::Instant::now();
    for _ in 0..3 {
        refresh.wait();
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
fn an_answer_a_connection_and_an_ended_parser_wake_the_task_at_once() {
    let (answering, soa_server) = soa_test_server(1, Duration::from_millis(50), None);
    let (primary, axfr_server) = axfr_test_server(true, false);
    // Held at the serial the SOA server answers, so its check ends there.
    let held = soa_zone("asked.test", 1, [86_400, 3_600, 604_800]);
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

    refresh.schedule.wait(moved, 1);
    refresh.admit_waiting();
    assert_eq!(refresh.admission.len(), 1);
    let slept = waited(&mut refresh);
    assert!(
        slept < PROMPT,
        "전송 연결이 나아갈 수 있으면 바로 깨어나야 합니다: {slept:?}"
    );
    receive(&mut refresh, 1);
    axfr_server.join().unwrap();

    refresh.start_parsers();
    assert_eq!(refresh.active.len(), 1);
    let slept = waited(&mut refresh);
    assert!(
        slept < PROMPT,
        "파서가 끝나면 작업을 바로 깨워야 합니다: {slept:?}"
    );
    refresh.reap_parsers(&mut done);
    assert!(
        refresh.active.is_empty() && done.len() == 1,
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
    let zones = onetdns_authority::ZoneStore::from_iter([soa_zone(
        "stopped.test",
        1,
        [86_400, 3_600, 604_800],
    )]);
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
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
    // The answer is in, so the task waits out its poll interval with nothing due for a day.
    std::thread::sleep(Duration::from_millis(100));

    let stopping = std::time::Instant::now();
    shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
    crate::threads::wake(&shutdown);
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
