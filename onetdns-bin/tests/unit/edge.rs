use super::*;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_config::effects::{changed_keys, hot_group, ApplyGroup};
use onetdns_config::Config;
use onetdns_core::test_scratch::ScratchDir;
use testing::{lease_sync_pool, pool_saving_to};

use crate::testing::written;

#[test]
fn dhcp_range_excludes_server_and_router_addresses() {
    let base = Config {
        dhcp_server_ip: Some("192.168.1.1".into()),
        dhcp_range_start: Some("192.168.1.10".into()),
        dhcp_range_end: Some("192.168.1.20".into()),
        dhcp_subnet_mask: Some("255.255.255.0".into()),
        dhcp_router: Some("192.168.1.2".into()),
        ..Config::default()
    };
    assert!(build_dhcp_config(&base).is_ok());

    let mut server_in_range = base.clone();
    server_in_range.dhcp_server_ip = Some("192.168.1.15".into());
    assert!(build_dhcp_config(&server_in_range)
        .unwrap_err()
        .contains("dhcp_server_ip"));

    let mut router_in_range = base;
    router_in_range.dhcp_router = Some("192.168.1.15".into());
    assert!(build_dhcp_config(&router_in_range)
        .unwrap_err()
        .contains("dhcp_router"));
}

#[test]
fn dhcp_lease_lifetime_is_lossless_at_runtime_boundaries() {
    assert!(wire_dhcp_lease_secs(0).is_err());
    assert!(wire_dhcp_lease_secs(u64::from(u32::MAX) + 1).is_err());
    assert_eq!(wire_dhcp_lease_secs(u64::from(u32::MAX)), Ok(u32::MAX));
    assert_eq!(
        written(|out| write_lease_time(u64::MAX, 123, out)),
        "\"expires\":null,\"remaining\":null,\"infinite\":true"
    );
    assert_eq!(
        written(|out| write_lease_time(200, 123, out)),
        "\"expires\":200,\"remaining\":77,\"infinite\":false"
    );
}

#[test]
fn persisted_server_duid_uses_the_exact_wire_length_range() {
    let dir = ScratchDir::new();
    let lease_path = dir.join("dhcp6-duid");
    let duid_path = std::path::PathBuf::from(format!("{}.duid", lease_path.display()));

    std::fs::write(&duid_path, "123456").unwrap();
    assert_eq!(
        load_or_create_server_duid6(lease_path.to_str(), None).unwrap(),
        vec![0x12, 0x34, 0x56]
    );

    std::fs::write(&duid_path, "00".repeat(131)).unwrap();
    let regenerated = load_or_create_server_duid6(lease_path.to_str(), None).unwrap();
    assert!((3..=130).contains(&regenerated.len()));
    assert_ne!(regenerated.len(), 131);
}

#[test]
fn an_oversized_or_binary_duid_file_is_replaced() {
    let dir = ScratchDir::new();
    let lease_path = dir.join("dhcp6-duid");
    let duid_path = std::path::PathBuf::from(format!("{}.duid", lease_path.display()));
    let longest = "ab".repeat(dhcp6::MAX_DUID_LEN);

    std::fs::write(&duid_path, format!("{longest}\r\n")).unwrap();
    assert_eq!(
        load_or_create_server_duid6(lease_path.to_str(), None).unwrap(),
        vec![0xab; dhcp6::MAX_DUID_LEN]
    );
    for corrupted in [format!("{longest}\r\n ").into_bytes(), vec![0xff; 4]] {
        std::fs::write(&duid_path, corrupted).unwrap();
        let replaced = load_or_create_server_duid6(lease_path.to_str(), None).unwrap();
        assert!(dhcp6::valid_duid(&replaced));
        assert_ne!(replaced, vec![0xab; dhcp6::MAX_DUID_LEN]);
    }
}

#[test]
fn the_leases_say_which_families_run() {
    let vendor = mac::VendorDb::builtin();
    let running = |json: &str, key: &str| {
        onetdns_core::json::parse(json)
            .unwrap()
            .get(key)
            .and_then(onetdns_core::json::Json::as_bool)
    };
    let v4_only = written(|out| write_leases(Some(&lease_sync_pool()), None, &vendor, out));
    assert_eq!(running(&v4_only, "v4_running"), Some(true));
    assert_eq!(running(&v4_only, "v6_running"), Some(false));
    let none = written(|out| write_leases(None, None, &vendor, out));
    assert_eq!(running(&none, "v4_running"), Some(false));
}

#[test]
fn leases_and_reservations_are_listed_by_address() {
    let dir = ScratchDir::new();
    let forever = u64::MAX;
    let (v4_file, v6_file) = (dir.join("v4"), dir.join("v6"));
    let v4 = format!(
        "ONETDNS-DHCP4-LEASES-V3\nid:0a0b 020000000001 192.168.1.102 {forever} hostname=printer\n\
         mac:b827eb000001 b827eb000001 192.168.1.100 {forever}\n"
    );
    let v6 = format!(
        "ONETDNS-DHCP6-LEASES-V2\n000100 00000001 2001:db8::10 {forever}\n\
         000100 00000002 2001:db8::9 {forever}\n"
    );
    std::fs::write(&v4_file, v4).unwrap();
    std::fs::write(&v6_file, v6).unwrap();
    let v4 = pool_saving_to(Some(v4_file), None);
    let cfg = Config {
        dhcp6_enable: true,
        dhcp6_range_start: Some("2001:db8::1".to_string()),
        dhcp6_range_end: Some("2001:db8::ff".to_string()),
        dhcp6_lease_file: Some(v6_file.display().to_string()),
        ..Config::default()
    };
    let v6 = dhcp6::Lease6Pool::new(&build_dhcp6_config(&cfg, None).unwrap());
    let vendor = mac::VendorDb::builtin();
    let endless = r#""expires":null,"remaining":null,"infinite":true"#;
    let named = vendor.lookup([0xb8, 0x27, 0xeb, 0, 0, 1]).unwrap();
    assert_eq!(
        written(|out| write_leases(Some(&v4), Some(&Arc::new(Mutex::new(v6))), &vendor, out)),
        format!(
            r#"{{"v4_running":true,"v6_running":true,"v4":[{{"ip":"192.168.1.100","identity":"mac:b827eb000001","mac":"b8:27:eb:00:00:01","vendor":"{named}","random":false,"hostname":null,{endless}}},{{"ip":"192.168.1.102","identity":"id:0a0b","mac":"02:00:00:00:00:01","vendor":null,"random":true,"hostname":"printer",{endless}}}],"v6":[{{"ip":"2001:db8::9","duid":"000100","iaid":"00000002",{endless}}},{{"ip":"2001:db8::10","duid":"000100","iaid":"00000001",{endless}}}]}}"#
        )
    );

    for (identity, ip) in [("id:0c0d", 21), ("id:0a0b", 20)] {
        let body = format!(r#"{{"identity":"{identity}","ip":"192.168.1.{ip}"}}"#);
        apply_static_add(&v4, &body).unwrap();
    }
    assert_eq!(
        written(|out| write_static_reservations(Some(&v4), out)),
        r#"{"available":true,"reservations":[{"ip":"192.168.1.20","identity":"id:0a0b","hostname":null},{"ip":"192.168.1.21","identity":"id:0c0d","hostname":null}]}"#
    );
}

fn pool_saving_reservations_to(
    static_file: Option<std::path::PathBuf>,
) -> Arc<Mutex<dhcp::LeasePool>> {
    pool_saving_to(None, static_file)
}

#[test]
fn the_edge_part_lends_the_lease_file_of_a_stopped_pool_only() {
    let dir = ScratchDir::new();
    let kept = pool_saving_to(Some(dir.join("leases")), None);
    let successor = pool_saving_to(Some(dir.join("leases")), None);
    let identity = dhcp::ClientIdentity::from_text("id:0102").unwrap();
    let ip = u32::from(std::net::Ipv4Addr::new(192, 168, 1, 100));
    assert!(successor
        .lock_recover()
        .commit(&identity, [2, 0, 0, 0, 0, 1], ip, None));
    dhcp::save_unlocked(&successor);
    let cfg = Config {
        dhcp_enable: true,
        ..Config::default()
    };
    let services = JobGroup::default();
    let slot = Arc::new(Mutex::new(Some(kept.clone())));
    let start = || {
        let mac_cache = onetdns_edge::mac::MacCache::default();
        start_edge_services(&cfg, &services, &slot, &Arc::default(), &mac_cache)
    };
    let reads_again = || {
        assert!(kept.lock_recover().take_lease_file());
        !kept.lock_recover().by_address().is_empty()
    };

    services
        .lock()
        .register(edge_service_keys(&cfg).remove(0), Arc::default());
    assert!(start().is_ok());
    assert!(
        !reads_again(),
        "돌고 있는 서비스의 임대 파일을 다시 읽었습니다"
    );

    services.retire_all();
    assert!(
        start().is_err(),
        "대조군이 무효입니다: 주소가 없는 설정으로 서비스를 띄웠습니다"
    );
    assert!(
        reads_again(),
        "멈춘 풀이 후임이 저장한 임대를 다시 읽지 않습니다"
    );
}

#[test]
fn an_undone_change_that_turned_dhcp_off_puts_the_same_pool_back() {
    let pool = lease_sync_pool();
    let identity = dhcp::ClientIdentity::from_text("id:0102").unwrap();
    let ip = u32::from(std::net::Ipv4Addr::new(192, 168, 1, 100));
    assert!(pool
        .lock_recover()
        .commit(&identity, [2, 0, 0, 0, 0, 1], ip, None));
    let on = Config {
        dhcp_enable: true,
        ..Config::default()
    };
    let services = JobGroup::default();
    services
        .lock()
        .register(edge_service_keys(&on).remove(0), Arc::default());
    let slot = Arc::new(Mutex::new(Some(pool.clone())));
    let slot6: Arc<Mutex<Option<Arc<Mutex<dhcp6::Lease6Pool>>>>> = Arc::default();
    let mac_cache = onetdns_edge::mac::MacCache::default();

    let kept = EdgeRollback::keep(&slot, &slot6);
    let off = reconcile_edge_services(
        &Config::default(),
        &services,
        &slot,
        &slot6,
        &mac_cache,
        &Arc::default(),
    );
    assert!(off.is_ok() && slot.lock_recover().is_none());
    assert!(
        kept.undo(&on, &services, &slot, &slot6, &mac_cache)
            .is_err(),
        "대조군이 무효입니다: 주소가 없는 설정으로 서비스를 띄웠습니다"
    );
    let back = slot.lock_recover().clone();
    assert!(
        back.is_some_and(|back| Arc::ptr_eq(&back, &pool)),
        "되돌린 설정이 다른 풀을 만들었습니다"
    );
}

#[test]
fn a_reservation_change_that_cannot_be_saved_changes_nothing() {
    let dir = ScratchDir::new();
    let folder = dir.join("static");
    std::fs::create_dir(&folder).unwrap();
    let pool = pool_saving_reservations_to(Some(folder.join("static.txt")));
    let add = |last: u8| {
        let body = format!("{{\"identity\":\"id:0102\",\"ip\":\"192.168.1.{last}\"}}");
        apply_static_add(&pool, &body)
    };
    assert!(add(90).is_ok());
    std::fs::remove_dir_all(&folder).unwrap();

    assert!(
        matches!(add(91), Err(ChangeError::Failed(_))),
        "저장하지 못한 추가를 성공이나 거절로 답했습니다"
    );
    assert!(
        matches!(
            apply_static_remove(&pool, "id:0102"),
            Err(ChangeError::Failed(_))
        ),
        "저장하지 못한 삭제를 성공이나 거절로 답했습니다"
    );
    let listed = written(|out| write_static_reservations(Some(&pool), out));
    assert!(
        listed.contains("\"ip\":\"192.168.1.90\""),
        "저장하지 못한 변경이 할당을 바꿨습니다: {listed}"
    );
}

#[test]
fn an_unsaved_reservation_ends_no_lease() {
    let dir = ScratchDir::new();
    let reserve = |lease_file: &str, static_file: std::path::PathBuf| {
        let lease_file = dir.join(lease_file);
        let pool = pool_saving_to(Some(lease_file.clone()), Some(static_file));
        let holder = dhcp::ClientIdentity::from_text("id:0304").unwrap();
        let ip = u32::from(std::net::Ipv4Addr::new(192, 168, 1, 100));
        assert!(pool
            .lock_recover()
            .commit(&holder, [2, 0, 0, 0, 0, 3], ip, None));
        dhcp::save_unlocked(&pool);
        let body = "{\"identity\":\"id:0102\",\"ip\":\"192.168.1.100\"}";
        let saved = apply_static_add(&pool, body).is_ok();
        dhcp::save_unlocked(&pool);
        let restarted = pool_saving_to(Some(lease_file), None);
        let kept = !restarted.lock_recover().by_address().is_empty();
        (saved, kept)
    };
    assert_eq!(
        reserve("unsaved", dir.join("missing").join("static.txt")),
        (false, true),
        "저장하지 못한 예약이 다른 클라이언트의 임대를 끝냈습니다"
    );
    assert_eq!(
        reserve("saved", dir.join("static.txt")),
        (true, false),
        "대조군이 무효입니다: 저장한 예약이 그 주소의 임대를 끝내지 않았습니다"
    );
}

#[test]
fn static_reservation_api_uses_one_identity_model() {
    let pool = lease_sync_pool();
    assert!(apply_static_add(
        &pool,
        "{\"identity\":\"id:0102\",\"ip\":\"192.168.1.90\",\"hostname\":\"printer\"}"
    )
    .is_ok());
    let listed = written(|out| write_static_reservations(Some(&pool), out));
    assert!(listed.contains("\"available\":true"), "{listed}");
    assert!(listed.contains("\"identity\":\"id:0102\""), "{listed}");
    let absent = written(|out| write_static_reservations(None, out));
    assert!(absent.contains("\"available\":false"), "{absent}");
    assert!(!listed.contains("\"mac\""), "{listed}");
    assert!(apply_static_add(
        &pool,
        "{\"mac\":\"aa:bb:cc:dd:ee:ff\",\"ip\":\"192.168.1.91\"}"
    )
    .is_err());
    assert!(apply_static_add(
        &pool,
        "{\"identity\":\"id:0304\",\"ip\":\"192.168.1.91\",\"hostname\":\"bad name\"}"
    )
    .is_err());
    assert!(apply_static_remove(&pool, "id:0102").is_ok());
    assert!(matches!(
        apply_static_remove(&pool, "id:0102"),
        Err(ChangeError::Missing(_))
    ));
}

#[test]
fn a_service_that_cannot_start_leaves_the_others_to_start() {
    let services = JobGroup::default();
    let wanted = vec!["tftp:a".to_string(), "dhcp6:b".to_string()];
    let started = start_missing(&mut services.lock(), wanted.clone(), |kind, _| {
        if kind == "tftp" {
            return Err("TFTP failed".to_string());
        }
        Ok(Some(std::thread::spawn(|| {})))
    });
    assert_eq!(started, Err("TFTP failed".to_string()));
    assert!(services.lock().contains("dhcp6:b"));
    assert!(!services.lock().contains("tftp:a"));

    let retried = start_missing(&mut services.lock(), wanted, |kind, _| {
        assert_eq!(kind, "tftp", "이미 돌고 있는 서비스를 다시 시작합니다");
        Ok(Some(std::thread::spawn(|| {})))
    });
    assert_eq!(retried, Ok(()));
    services.retire_all();
}

#[cfg(unix)]
#[test]
fn a_stop_ends_the_tftp_server_waiting_for_a_request() {
    let root = ScratchDir::new();
    let cfg = Config {
        tftp_listen: ([127, 0, 0, 1], 0).into(),
        ..Config::default()
    };
    let stop = Arc::<Signal>::default();
    let server = start_tftp(&cfg, &root.display().to_string(), stop.clone()).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    stop.raise();
    onetdns_core::test_time::wait_until(
        "멈춤 신호가 TFTP 서버를 깨우지 않았습니다",
        || server.is_finished(),
    );
}

#[cfg(unix)]
fn first_block(server: std::net::SocketAddr) -> Vec<u8> {
    let client = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    client
        .set_read_timeout(Some(onetdns_core::test_time::WAIT))
        .unwrap();
    client.send_to(b"\0\x01boot.img\0octet\0", server).unwrap();
    let mut block = [0; 516];
    let (length, from) = client
        .recv_from(&mut block)
        .expect("TFTP 가 답하지 않았습니다");
    client.send_to(b"\0\x04\0\x01", from).unwrap();
    block[..length].to_vec()
}

#[cfg(unix)]
#[test]
fn a_service_stops_only_when_the_new_ones_can_be_built_and_frees_its_port_first() {
    let root = ScratchDir::new();
    std::fs::write(root.join("boot.img"), b"boot").unwrap();
    let (tcp, udp, addr) = onetdns_core::test_sockets::tcp_udp_pair();
    drop((tcp, udp));
    let on = Config {
        tftp_enable: true,
        tftp_root: Some(root.display().to_string()),
        tftp_listen: addr,
        ..Config::default()
    };
    let services = JobGroup::default();
    let (dhcp_slot, dhcp6_slot) = (Arc::default(), Arc::default());
    let mac_cache = onetdns_edge::mac::MacCache::default();
    let reconcile = |cfg: &Config| {
        reconcile_edge_services(
            cfg,
            &services,
            &dhcp_slot,
            &dhcp6_slot,
            &mac_cache,
            &Arc::default(),
        )
    };
    let runs = |cfg: &Config| {
        let keys = edge_service_keys(cfg);
        let running = services.lock();
        keys.iter().all(|key| running.contains(key))
    };
    reconcile(&on).unwrap();
    assert_eq!(first_block(addr), b"\0\x03\0\x01boot");

    let changed = Config {
        tftp_writable: true,
        ..on.clone()
    };
    let incomplete: [fn(&mut Config); 4] = [
        |cfg| cfg.dhcp_enable = true,
        |cfg| cfg.dhcp6_enable = true,
        |cfg| cfg.ra_enable = true,
        |cfg| cfg.tftp_root = None,
    ];
    for (number, leave_out) in incomplete.into_iter().enumerate() {
        let mut incomplete = changed.clone();
        leave_out(&mut incomplete);
        assert!(reconcile(&incomplete).is_err(), "{number}");
        assert!(
            runs(&on),
            "{number}: 새 설정을 만들지 못했는데 쓰던 서비스를 멈췄습니다"
        );
    }
    assert_eq!(first_block(addr), b"\0\x03\0\x01boot");

    reconcile(&changed).expect("같은 포트로 다시 열지 못했습니다");
    assert!(runs(&changed) && !runs(&on));
    assert_eq!(first_block(addr), b"\0\x03\0\x01boot");
    services.retire_all();
}

#[test]
fn a_service_has_ended_before_the_ones_that_replace_it_start() {
    let services = JobGroup::default();
    let (stop, ended) = (Arc::<Signal>::default(), Arc::<AtomicBool>::default());
    let thread = {
        let (stop, ended) = (stop.clone(), ended.clone());
        std::thread::spawn(move || {
            onetdns_core::signal::wait_any(&[&stop]);
            std::thread::sleep(Duration::from_millis(100));
            ended.store(true, Ordering::Release);
        })
    };
    let key = "tftp:retired".to_string();
    let mut running = services.lock();
    running.keep(&key, thread);
    running.register(key, stop);
    drop(running);
    let (dhcp_slot, dhcp6_slot) = (Arc::default(), Arc::default());
    let macs = onetdns_edge::mac::MacCache::default();
    let nothing = Config::default();
    let announce = Arc::default();
    reconcile_edge_services(
        &nothing,
        &services,
        &dhcp_slot,
        &dhcp6_slot,
        &macs,
        &announce,
    )
    .unwrap();
    assert!(ended.load(Ordering::Acquire));
}

#[test]
fn every_edge_service_key_changes_an_edge_service_identity() {
    let services = ["dhcp_enable", "dhcp6_enable", "tftp_enable", "ra_enable"];
    let config = |key: &str, value: &str| {
        let others = services.iter().filter(|service| **service != key);
        let others: String = others.map(|on| format!("{on} = true\n")).collect();
        Config::from_toml_str(&format!("{others}{key} = {value}\n"))
    };
    let previous = config("dhcp_enable", "true").unwrap();
    let values = [
        "true",
        "false",
        "1799",
        "\"192.0.2.7\"",
        "\"127.0.0.1:70\"",
        "\"2001:db8::\"",
        "\"2001:db8::/64\"",
        "[\"192.0.2.7\"]",
        "[\"2001:db8::7\"]",
        "[\"192.0.2.0/24\"]",
    ];
    let keys = onetdns_config::KEYS.iter().map(|key| key.name);
    let keys = keys.filter(|key| hot_group(key) == Some(ApplyGroup::EdgeServices));
    let mut checked = 0;
    for key in keys {
        let mut configs = values.iter().filter_map(|value| config(key, value).ok());
        let next = configs
            .find(|next| changed_keys(&previous, next).any(|changed| changed == key))
            .unwrap_or_else(|| panic!("{key} 를 바꿀 값이 없습니다"));
        assert_ne!(
            edge_service_keys(&previous),
            edge_service_keys(&next),
            "{key} 를 바꿔도 서비스가 다시 뜨지 않습니다"
        );
        checked += 1;
    }
    assert!(checked > services.len());
}

#[test]
fn dhcp6_lease_lifetime_changes_edge_service_identity() {
    let mut cfg = Config {
        dhcp6_enable: true,
        dhcp6_range_start: Some("2001:db8::100".to_string()),
        dhcp6_range_end: Some("2001:db8::1ff".to_string()),
        ..Config::default()
    };
    let before = edge_service_keys(&cfg);

    cfg.dhcp_lease_secs = cfg.dhcp_lease_secs.saturating_add(1);

    assert_ne!(before, edge_service_keys(&cfg));
}

#[test]
fn dhcp6_interface_changes_edge_service_identity() {
    let mut cfg = Config {
        dhcp6_enable: true,
        dhcp6_range_start: Some("2001:db8::100".to_string()),
        dhcp6_range_end: Some("2001:db8::1ff".to_string()),
        ..Config::default()
    };
    let before = edge_service_keys(&cfg);

    cfg.dhcp6_interface_index = 17;

    assert_ne!(before, edge_service_keys(&cfg));
}

const DHCP4: &str = "dhcp_enable = true\ndhcp_server_ip = \"192.168.1.1\"\n\
                     dhcp_range_start = \"192.168.1.100\"\n\
                     dhcp_range_end = \"192.168.1.199\"\n";

#[test]
fn dhcp_announces_the_ddr_endpoints_through_dnr() {
    let ddr = "ddr_name = \"dns.example\"\ntls_self_signed_host = \"dns.example\"\n\
               listen_doh = [\"192.168.1.1:443\"]\nlisten_dot = [\"127.0.0.1:853\"]\n";
    let cfg = Config::from_toml_str(&format!("{DHCP4}{ddr}")).unwrap();
    let dc = build_dhcp_config(&cfg).unwrap();
    let expected: Vec<Vec<u8>> = dnr::Source::new(&cfg)
        .unwrap()
        .instances(&[std::net::Ipv4Addr::new(192, 168, 1, 1)])
        .unwrap()
        .iter()
        .filter_map(Instance::dhcp4)
        .collect();
    assert_eq!(expected.len(), 1, "루프백의 DoT는 LAN에 알리지 않음");
    assert_eq!(dc.dnr, expected);

    let without_ddr = Config::from_toml_str(DHCP4).unwrap();
    assert!(build_dhcp_config(&without_ddr).unwrap().dnr.is_empty());
}

#[test]
fn dnr_inputs_change_the_dhcp_identity() {
    let keys = |extra: &str| {
        edge_service_keys(&Config::from_toml_str(&format!("{DHCP4}{extra}")).unwrap())
    };
    let ddr = "ddr_name = \"dns.example\"\ntls_self_signed_host = \"dns.example\"\n";
    let base = keys(&format!("{ddr}listen_doh = [\"0.0.0.0:443\"]\n"));
    assert_ne!(
        base,
        keys(&format!("{ddr}listen_doh = [\"192.168.1.1:443\"]\n"))
    );
    assert_ne!(
        base,
        keys(&format!(
            "{ddr}listen_doh = [\"0.0.0.0:443\"]\ndoh_path = \"/q\"\n"
        ))
    );
    let tls = "tls_self_signed_host = \"dns.example\"\n";
    assert_eq!(
        keys(&format!("{tls}listen_doh = [\"0.0.0.0:443\"]\n")),
        keys(&format!("{tls}listen_doh = [\"192.168.1.1:443\"]\n"))
    );
}

#[test]
fn a_running_dhcp6_server_keeps_its_identifier_where_the_lease_file_goes() {
    let dir = ScratchDir::new();
    let moved = dir.join("moved");
    let mut cfg = Config {
        dhcp6_enable: true,
        dhcp6_range_start: Some("2001:db8::100".to_string()),
        dhcp6_range_end: Some("2001:db8::1ff".to_string()),
        ..Config::default()
    };
    let before = build_dhcp6_config(&cfg, None).unwrap();
    let pool = Mutex::new(dhcp6::Lease6Pool::new(&before));
    let kept = before.server_duid;
    assert_eq!(
        build_dhcp6_config(&cfg, Some(&pool)).unwrap().server_duid,
        kept,
        "리스너를 다시 띄우며 식별자를 바꿉니다"
    );

    let file = format!("{}.duid", moved.display());
    let other = dhcp6::make_server_duid(&[9; 6]);
    std::fs::write(&file, onetdns_core::to_hex(&other)).unwrap();
    cfg.dhcp6_lease_file = Some(moved.display().to_string());
    assert_eq!(
        build_dhcp6_config(&cfg, Some(&pool)).unwrap().server_duid,
        kept,
        "임대 파일을 옮기며 식별자를 바꿉니다"
    );
    assert_eq!(
        load_or_create_server_duid6(moved.to_str(), None).unwrap(),
        kept,
        "다음 기동이 옮긴 식별자를 읽지 못합니다"
    );
}

#[test]
fn services_do_not_share_a_state_file() {
    let dir = ScratchDir::new();
    let name = |file: &str| Some(dir.join(file).display().to_string());
    let mut cfg = Config {
        dhcp_enable: true,
        dhcp6_enable: true,
        dhcp_lease_file: name("leases"),
        dhcp6_lease_file: name("leases6"),
        dhcp_static_file: name("static"),
        ..Config::default()
    };
    assert_eq!(distinct_state_files(&cfg), Ok(()));
    std::fs::create_dir(dir.join("sub")).unwrap();
    cfg.dhcp6_lease_file = Some(format!("{}/sub/../leases", dir.display()));
    let error = distinct_state_files(&cfg).unwrap_err();
    assert!(
        error.starts_with("dhcp_lease_file and dhcp6_lease_file"),
        "{error}"
    );
    cfg.dhcp6_lease_file = name("leases6");
    cfg.dhcp_static_file = name("leases.ended");
    let error = distinct_state_files(&cfg).unwrap_err();
    assert!(
        error.starts_with("dhcp_static_file and the .ended file"),
        "{error}"
    );
    cfg.dhcp_static_file = name("leases6.duid");
    let error = distinct_state_files(&cfg).unwrap_err();
    assert!(
        error.starts_with("dhcp_static_file and the .duid file"),
        "{error}"
    );
    cfg.dhcp6_enable = false;
    assert_eq!(
        distinct_state_files(&cfg),
        Ok(()),
        "꺼진 서비스의 파일과 겹친다고 거부합니다"
    );

    let mut cfg = Config::from_toml_str(DHCP4).unwrap();
    cfg.dhcp_lease_file = name("leases");
    cfg.dhcp_static_file = name("leases");
    let error = edge_service_preflight(&cfg).unwrap_err();
    assert!(
        error.starts_with("dhcp_lease_file and dhcp_static_file"),
        "{error}"
    );
}
