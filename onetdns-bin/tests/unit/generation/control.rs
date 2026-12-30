use std::sync::atomic::Ordering;

use onetdns_core::test_sockets::woken;

use super::*;
use crate::testing::WAIT;

#[test]
fn retiring_a_dashboard_listener_wakes_it() {
    let jobs = JobGroup::default();
    let (waiting, started) = std::sync::mpsc::channel();
    let (report, stopped) = std::sync::mpsc::channel();
    open_control_listener(
        &jobs,
        &Arc::default(),
        ControlListener::Http,
        ([127, 0, 0, 1], 0).into(),
        1,
        move |_, stop, waker| {
            waiting.send(()).unwrap();
            let stopped = woken(waker, WAIT) && stop.load(Ordering::SeqCst);
            report.send(stopped).unwrap();
            Ok(std::thread::spawn(|| {}))
        },
    )
    .unwrap();
    started.recv().unwrap();
    jobs.retire_all();
    assert_eq!(stopped.recv(), Ok(true));
}

#[test]
/// Like every other listener, and as the listen address check assumes, `[::]` takes IPv4 too.
/// Windows opens IPv6 sockets IPv6-only unless told otherwise.
fn a_dashboard_on_the_unspecified_ipv6_address_accepts_ipv4() {
    if TcpListener::bind("[::1]:0").is_err() {
        return;
    }
    let jobs = JobGroup::default();
    let slot = Arc::new(Mutex::new(None));
    let any: SocketAddr = "[::]:0".parse().unwrap();
    open_control_listener(
        &jobs,
        &slot,
        ControlListener::Https,
        any,
        1,
        |listener, _, _| Ok(std::thread::spawn(move || drop(listener))),
    )
    .unwrap();
    let open = slot.lock_recover().as_ref().unwrap().local_addr().unwrap();
    assert!(
        std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, open.port())).is_ok(),
        "[::] 로 연 관리 API 가 IPv4 연결을 받지 않습니다"
    );
    jobs.retire_all();
}

#[test]
fn invalid_user_role_cannot_become_admin() {
    let mut cfg = Config::default();
    cfg.users.push(onetdns_config::UserConfig {
        name: "ops".to_string(),
        password_hash: "hash".into(),
        role: "administrator".to_string(),
    });
    assert!(build_user_creds(&cfg).is_err());
}
