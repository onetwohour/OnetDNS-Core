use super::Undo;
use std::cell::RefCell;

#[test]
fn failure_runs_every_undo_in_reverse() {
    let order = RefCell::new(Vec::new());
    let mut undo = Undo::default();
    undo.push(|| {
        order.borrow_mut().push("edge");
        Ok(())
    });
    undo.push(|| {
        order.borrow_mut().push("listeners");
        Err("port busy".to_string())
    });
    assert_eq!(undo.check(Ok::<_, String>(7)), Ok(7));
    assert!(order.borrow().is_empty());
    undo.push(|| {
        order.borrow_mut().push("cluster");
        Ok(())
    });

    let error = undo
        .check(Err::<(), _>("raft failed".to_string()))
        .unwrap_err();
    assert_eq!(*order.borrow(), ["cluster", "listeners", "edge"]);
    assert_eq!(
        error,
        "raft failed; restoring the previous configuration also failed: port busy"
    );
    assert!(undo.check(Err::<(), _>("again".to_string())).is_err());
    assert_eq!(order.borrow().len(), 3);
}

#[test]
fn ports_move_between_dns_raft_and_the_dashboard() {
    use super::Reopen;
    use onetdns_config::restart::RestartHook;
    use onetdns_config::Config;
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    type Bound = Arc<Mutex<Vec<(&'static str, SocketAddr)>>>;
    let bound: Bound = Arc::default();
    let hook = |owner: &'static str, ports: fn(&Config) -> Vec<SocketAddr>| {
        let bound = bound.clone();
        let hook: RestartHook = Arc::new(move |cfg: &Config| {
            let mut bound = bound.lock().unwrap();
            let wanted = ports(cfg);
            let taken = |(holder, held): &&(&str, SocketAddr)| {
                *holder != owner
                    && wanted
                        .iter()
                        .any(|port| onetdns_config::bind_overlap(*port, *held))
            };
            if let Some((holder, held)) = bound.iter().find(taken) {
                return Err(format!(
                    "{owner} could not bind {held}, which {holder} holds"
                ));
            }
            bound.retain(|(holder, _)| *holder != owner);
            bound.extend(wanted.into_iter().map(|port| (owner, port)));
            Ok(())
        });
        hook
    };
    let reopen = Reopen {
        listeners: Some(hook("dns", |cfg| {
            cfg.dns_listen_addrs()
                .0
                .into_iter()
                .map(|(addr, _)| addr)
                .collect()
        })),
        raft: Some(hook("raft", |cfg| cfg.raft_addr().into_iter().collect())),
        lease_sync: None,
        rebind: Some(hook("dashboard", |cfg| {
            cfg.dashboard_addrs().map(|(addr, _)| addr).collect()
        })),
    };
    let port = |port: u16| SocketAddr::from(([127, 0, 0, 1], port));
    let config = |dns: u16, raft: u16, dashboard: u16| Config {
        listen: vec![port(dns)],
        do_udp: false,
        cluster_raft: true,
        cluster_raft_listen: Some(port(raft).to_string()),
        control_listen: Some(port(dashboard)),
        ..Config::default()
    };
    let held = || {
        let mut held = bound.lock().unwrap().clone();
        held.sort();
        held
    };
    let holding = |dns: u16, raft: u16, dashboard: u16| {
        let mut holding = vec![
            ("dashboard", port(dashboard)),
            ("dns", port(dns)),
            ("raft", port(raft)),
        ];
        holding.sort();
        holding
    };

    let mut previous = config(1, 2, 3);
    for hook in [&reopen.listeners, &reopen.raft, &reopen.rebind] {
        hook.as_ref().unwrap()(&previous).unwrap();
    }
    for ((dns, raft, dashboard), why) in [
        ((2, 4, 3), "DNS 가 Raft 가 떠난 포트를 열지 못했습니다"),
        ((2, 3, 5), "Raft 가 관리 서버가 떠난 포트를 열지 못했습니다"),
        ((3, 2, 5), "DNS 와 Raft 가 포트를 맞바꾸지 못했습니다"),
        ((3, 5, 2), "Raft 와 관리 서버가 포트를 맞바꾸지 못했습니다"),
        ((2, 5, 3), "DNS 와 관리 서버가 포트를 맞바꾸지 못했습니다"),
    ] {
        let next = config(dns, raft, dashboard);
        let applied = reopen.run(&previous, &next, &mut super::Undo::default());
        assert_eq!(applied, Ok(()), "{why}");
        assert_eq!(held(), holding(dns, raft, dashboard), "{why}");
        previous = next;
    }

    bound.lock().unwrap().push(("outside", port(9)));
    let failed = reopen.run(&previous, &config(5, 9, 3), &mut super::Undo::default());
    assert_eq!(
        failed,
        Err("raft could not bind 127.0.0.1:9, which outside holds".to_string()),
        "다른 프로그램이 쥔 포트를 열었거나, 되돌리는 단계가 실패했습니다"
    );
    let mut before = holding(2, 5, 3);
    before.push(("outside", port(9)));
    before.sort();
    assert_eq!(held(), before, "실패한 변경이 포트를 되돌리지 않았습니다");
}

#[test]
fn the_query_log_directory_defaults_beside_the_config_file() {
    use std::path::{Path, PathBuf};

    let store = |dir: Option<&str>, config: Option<&str>| {
        let mut cfg = onetdns_config::Config::default();
        cfg.querylog_dir = dir.map(PathBuf::from);
        super::querylog_store(&cfg, config.map(Path::new)).map(|opts| (opts.dir, opts.optional))
    };
    let config = Some("/etc/onetdns/OnetDNS.toml");
    assert_eq!(
        store(None, config),
        Some((PathBuf::from("/etc/onetdns/querylog"), true))
    );
    assert_eq!(
        store(Some("/srv/log"), config),
        Some((PathBuf::from("/srv/log"), false))
    );
    assert_eq!(store(Some(""), config), None);
    assert_eq!(store(None, None), None, "설정 파일이 없는데 폴더를 정했다");
}

#[test]
fn the_store_stays_open_with_the_query_log_off() {
    let mut cfg = onetdns_config::Config::default();
    cfg.querylog = false;
    let config = std::path::Path::new("/etc/onetdns/OnetDNS.toml");
    assert!(super::querylog_store(&cfg, Some(config)).is_some());
}

#[test]
fn telemetry_is_collected_only_where_something_reads_it() {
    let mut cfg = onetdns_config::Config::default();
    cfg.control_listen = None;
    cfg.stats_file = None;
    assert!(
        !super::telemetry_consumed(&cfg, None),
        "볼 곳이 하나도 없는데 모으기로 했습니다"
    );

    cfg.control_listen = Some("127.0.0.1:8553".parse().unwrap());
    assert!(
        super::telemetry_consumed(&cfg, None),
        "관리 수신 주소가 있으면 모아야 합니다"
    );
    cfg.control_listen = None;
    cfg.control_listen_https = Some("127.0.0.1:8554".parse().unwrap());
    assert!(
        super::telemetry_consumed(&cfg, None),
        "HTTPS 관리 수신 주소만 있어도 모아야 합니다"
    );
    cfg.control_listen_https = None;

    cfg.stats_file = Some(std::path::PathBuf::from("/var/lib/onetdns/stats.json"));
    assert!(
        super::telemetry_consumed(&cfg, None),
        "통계 저장 파일이 있으면 모아야 합니다"
    );
    cfg.stats_file = None;

    let config = std::path::Path::new("/etc/onetdns/OnetDNS.toml");
    assert!(
        super::telemetry_consumed(&cfg, Some(config)),
        "설정 파일 옆의 질의 로그 폴더를 세지 않았습니다"
    );
    cfg.querylog = false;
    assert!(
        !super::telemetry_consumed(&cfg, Some(config)),
        "질의 로그가 꺼져 있는데 폴더 때문에 모으기로 했습니다"
    );
    cfg.querylog = true;
    cfg.querylog_dir = Some(std::path::PathBuf::new());
    assert!(
        !super::telemetry_consumed(&cfg, Some(config)),
        "질의 로그 폴더를 껐는데 모으기로 했습니다"
    );
}
