//! A lane on its own: what it polls, and what it pumps.

use super::*;
use crate::native::lane::LaneState;

#[test]
/// A lane replaced between collecting and pumping leaves entries for slots the new lane does not
/// have.
fn a_lane_does_not_pump_entries_another_lane_collected() {
    let silent: std::net::SocketAddr = "127.0.0.1:5399".parse().unwrap();
    let recursor = Arc::new(
        onetdns_recurse::Recursor::new(vec![silent], std::time::Duration::from_millis(50))
            .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
    );
    let forwarder = Arc::new(Forwarder::new(
        vec![silent],
        std::time::Duration::from_millis(50),
    ));
    for resolver in [
        LaneResolver::Recurse(recursor),
        LaneResolver::Forward(forwarder),
    ] {
        let (backend, cache) = lane_backend_and_cache();
        let runtime = Arc::new(LaneRuntime {
            factory: None,
            cache,
            resolver: Some(resolver),
        });
        let now = Instant::now();
        let mut first = LaneState::new(backend.clone(), runtime.clone()).expect("레인 엔진");
        let request = Message::query(1, ApName::from_str("replaced.example.").unwrap(), ApRt::A);
        assert!(
            first.submit(&request, 0, now).is_some(),
            "레인이 질의를 받아야 한다"
        );
        let (mut fds, mut map) = (Vec::new(), Vec::new());
        first.collect_pollfds(&mut fds, &mut map);
        assert!(
            fds.len() > 1,
            "먼저 있던 레인의 슬롯이 poll 집합에 들어가야 한다"
        );
        for fd in &mut fds {
            fd.revents = libc::POLLIN;
        }

        let mut second = LaneState::new(backend, runtime).expect("레인 엔진");
        second.pump(&fds, 0, &map, now);
        assert!(
            second.done.is_empty(),
            "다른 레인이 모은 항목으로 완료를 냈다"
        );
    }
}

#[test]
/// A connection the lane keeps between queries stays in its poll set, so a server closing it, or
/// the connection coming up, is heard before the next query.
fn an_idle_lane_polls_the_connections_it_keeps() {
    // Takes the connection and never answers, so the DoT link is still being made when the plain
    // DNS upstream asked with it answers.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let upstreams = vec![
        onetdns_forward::Upstream::udp(spawn_parity_authority()),
        onetdns_forward::Upstream::dot(silent.local_addr().unwrap(), "dot.test"),
    ];
    let forwarder = Forwarder::with_upstreams(upstreams, Duration::from_secs(2))
        .with_strategy(onetdns_forward::Strategy::Parallel);
    let (backend, cache) = lane_backend_and_cache();
    let runtime = Arc::new(LaneRuntime {
        factory: None,
        cache,
        resolver: Some(LaneResolver::Forward(Arc::new(forwarder))),
    });
    let mut lane = LaneState::new(backend, runtime).expect("레인 엔진");
    let request = Message::query(1, ApName::from_str("idle.example.").unwrap(), ApRt::A);
    assert!(
        lane.submit(&request, 0, Instant::now()).is_some(),
        "레인이 질의를 받아야 한다"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while lane.busy() && Instant::now() < deadline {
        let (mut fds, mut map) = (Vec::new(), Vec::new());
        lane.collect_pollfds(&mut fds, &mut map);
        // SAFETY: `fds` holds `fds.len()` initialized entries for the call.
        unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 50) };
        let now = Instant::now();
        lane.pump(&fds, 0, &map, now);
        lane.on_tick(now);
    }
    assert!(
        !lane.busy(),
        "일반 DNS 상위 서버의 답으로 질의가 끝나야 한다"
    );

    let (mut fds, mut map) = (Vec::new(), Vec::new());
    lane.collect_pollfds(&mut fds, &mut map);
    assert!(
        fds.len() > 1,
        "쉬는 레인이 남겨 둔 DoT 연결을 poll하지 않는다"
    );
}
