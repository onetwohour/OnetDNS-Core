use super::*;
use crate::edge::tests::{lease_sync_pool, pool_saving_to};
use onetdns_core::test_scratch::ScratchDir;

#[test]
fn lease_sync_accepts_batch_and_single() {
    let pool = lease_sync_pool();
    let expiry = onetdns_core::unix_now() + 3_600;

    let batch = format!(
        "[{{\"identity\":\"id:0102\",\"mac\":\"aa:bb:cc:dd:ee:01\",\"ip\":\"192.168.1.100\",\"expiry\":\"{expiry}\"}},\
          {{\"identity\":\"mac:aabbccddee02\",\"mac\":\"aa:bb:cc:dd:ee:02\",\"ip\":\"192.168.1.101\",\"expiry\":\"{expiry}\",\"hostname\":\"two\"}}]"
    );
    assert_eq!(
        apply_lease_sync(&pool, &batch).unwrap(),
        "{\"synced\":2}",
        "배열 스냅샷을 한 번에 반영해야"
    );
    assert_eq!(pool.lock_recover().snapshot().len(), 2);
    assert_eq!(
        pool.lock_recover().snapshot()[0].identity.to_text(),
        "id:0102"
    );

    let single = format!(
        "{{\"identity\":\"mac:aabbccddee03\",\"mac\":\"aa:bb:cc:dd:ee:03\",\"ip\":\"192.168.1.102\",\"expiry\":\"{expiry}\"}}"
    );
    assert_eq!(apply_lease_sync(&pool, &single).unwrap(), "{\"synced\":1}");
    assert_eq!(pool.lock_recover().snapshot().len(), 3);

    assert_eq!(apply_lease_sync(&pool, &batch).unwrap(), "{\"synced\":0}");
}

#[test]
/// Leases taken in before the lent file is read would give way to it once it is.
fn leases_sent_while_the_lent_file_cannot_be_read_are_refused() {
    let dir = ScratchDir::new();
    let path = dir.join("leases");
    let pool = pool_saving_to(Some(path.clone()), None);
    pool.lock_recover().lend_lease_file();
    std::fs::write(&path, "not a lease file\n").unwrap();
    let expiry = onetdns_core::unix_now() + 3_600;
    let body = format!(
        "{{\"identity\":\"id:0102\",\"mac\":\"aa:bb:cc:dd:ee:01\",\"ip\":\"192.168.1.100\",\"expiry\":\"{expiry}\"}}"
    );

    assert!(matches!(
        apply_lease_sync(&pool, &body),
        Err(ChangeError::Refused(_))
    ));
    assert!(pool.lock_recover().snapshot().is_empty());
    std::fs::remove_file(&path).unwrap();
    assert_eq!(apply_lease_sync(&pool, &body).unwrap(), "{\"synced\":1}");
}

#[test]
/// Peers hold copies of what a server sends even when it takes in nothing from them.
fn a_server_that_sends_bindings_records_the_leases_that_end_early() {
    let pool = lease_sync_pool();
    let jobs = Arc::new(JobGroup::default());
    let resolver: onetdns_http::HostResolver = Arc::new(|_, _| Ok(Vec::new()));
    let restart = lease_sync_restart(
        jobs.clone(),
        Arc::new(Mutex::new(Some(pool.clone()))),
        resolver,
    );
    let cfg = Config {
        cluster_peers: vec!["https://peer.invalid:8553".into()],
        control_token: "control-token-a".into(),
        ..Config::default()
    };
    restart(&cfg).unwrap();
    jobs.retire_all();

    let mut pool = pool.lock_recover();
    let identity = dhcp::ClientIdentity::from_text("id:0102").unwrap();
    let ip = u32::from(std::net::Ipv4Addr::new(192, 168, 1, 100));
    assert!(pool.commit(&identity, [2; 6], ip, None));
    pool.release(&identity, ip);
    assert_eq!(
        pool.peer_snapshot().len(),
        1,
        "보내기만 하는 서버가 반납을 피어에 알리지 못합니다"
    );
}

#[test]
/// A binding crosses with its change, and a lease given back crosses as given back.
fn bindings_reach_a_peer_whole() {
    let (here, peer) = (lease_sync_pool(), lease_sync_pool());
    let identity = |text| dhcp::ClientIdentity::from_text(text).unwrap();
    let ip = |last| u32::from(std::net::Ipv4Addr::new(192, 168, 1, last));
    {
        let mut here = here.lock_recover();
        here.share();
        assert!(here.commit(&identity("id:0102"), [2; 6], ip(100), Some("kept".into())));
        assert!(here.commit(&identity("id:0304"), [4; 6], ip(101), None));
        here.release(&identity("id:0304"), ip(101));
    }
    let sent: Vec<String> = here
        .lock_recover()
        .peer_snapshot()
        .iter()
        .map(binding_json)
        .collect();
    let body = format!("[{}]", sent.join(","));
    assert_eq!(apply_lease_sync(&peer, &body).unwrap(), "{\"synced\":2}");

    // Expiries cross on the wall clock and may move by a second each way.
    let held = |pool: &Arc<Mutex<dhcp::LeasePool>>| {
        let mut bindings: Vec<_> = pool
            .lock_recover()
            .peer_snapshot()
            .into_iter()
            .map(|binding| {
                let held = binding.held.map(|held| (held.mac, held.ip, held.hostname));
                (binding.identity.to_text(), binding.changed, held)
            })
            .collect();
        bindings.sort();
        bindings
    };
    let bindings = held(&peer);
    assert_eq!(
        bindings,
        held(&here),
        "받은 서버가 보낸 서버와 같은 바인딩을 가져야 합니다"
    );
    assert!(bindings.iter().all(|(_, changed, _)| *changed != 0));
    assert!(bindings.iter().any(|(_, _, held)| held.is_none()));
    assert_eq!(apply_lease_sync(&peer, &body).unwrap(), "{\"synced\":0}");
}

#[test]
fn lease_sync_preserves_infinite_expiry_exactly() {
    let pool = lease_sync_pool();
    let body = format!(
        "{{\"identity\":\"mac:aabbccddee01\",\"mac\":\"aa:bb:cc:dd:ee:01\",\"ip\":\"192.168.1.100\",\"expiry\":\"{}\"}}",
        u64::MAX
    );

    assert_eq!(apply_lease_sync(&pool, &body).unwrap(), "{\"synced\":1}");
    assert_eq!(pool.lock_recover().snapshot()[0].expiry_unix, u64::MAX);
}

#[test]
/// A half-applied batch would leave the lease records inconsistent.
fn lease_sync_rejects_whole_batch_on_any_bad_item() {
    let pool = lease_sync_pool();
    let expiry = onetdns_core::unix_now() + 3_600;

    let mixed = format!(
        "[{{\"identity\":\"mac:aabbccddee01\",\"mac\":\"aa:bb:cc:dd:ee:01\",\"ip\":\"192.168.1.100\",\"expiry\":\"{expiry}\"}},\
          {{\"identity\":\"mac:aabbccddee02\",\"mac\":\"nonsense\",\"ip\":\"192.168.1.101\",\"expiry\":\"{expiry}\"}}]"
    );
    assert!(apply_lease_sync(&pool, &mixed).is_err());
    assert!(
        pool.lock_recover().snapshot().is_empty(),
        "한 항목이라도 틀리면 앞 항목도 반영하지 않아야"
    );

    assert!(apply_lease_sync(&pool, "[{\"ip\":\"192.168.1.100\"}]").is_err());
    assert!(apply_lease_sync(
        &pool,
        &format!(
            "{{\"mac\":\"aa:bb:cc:dd:ee:01\",\"ip\":\"192.168.1.100\",\"expiry\":\"{expiry}\"}}"
        )
    )
    .is_err());
    assert!(apply_lease_sync(
        &pool,
        &format!("{{\"identity\":\"id:0102\",\"mac\":\"aa:bb:cc:dd:ee:01\",\"ip\":\"192.168.1.100\",\"expiry\":\"{expiry}\",\"hostname\":\"bad name\"}}")
    )
    .is_err());
    assert!(apply_lease_sync(
        &pool,
        &format!("{{\"identity\":\"id:0102\",\"ip\":\"192.168.1.100\",\"expiry\":\"{expiry}\",\"ended\":true}}")
    )
    .is_err());
    assert!(
        apply_lease_sync(
            &pool,
            &format!("{{\"identity\":\"id:0102\",\"mac\":\"aa:bb:cc:dd:ee:01\",\"ip\":\"192.168.1.100\",\"expiry\":\"{expiry}\",\"changed\":5}}")
        )
        .is_err(),
        "숫자로 온 바뀐 시각을 없는 값으로 읽으면 가장 오래된 판이 됩니다"
    );
    assert!(pool.lock_recover().snapshot().is_empty());
    assert!(apply_lease_sync(&pool, "not json").is_err());
    assert_eq!(apply_lease_sync(&pool, "[]").unwrap(), "{\"synced\":0}");
}

#[test]
fn lease_sync_rejects_duplicate_ip_batch_atomically() {
    let pool = lease_sync_pool();
    let expiry = onetdns_core::unix_now() + 3_600;
    let duplicate = format!(
        "[{{\"identity\":\"mac:aabbccddee01\",\"mac\":\"aa:bb:cc:dd:ee:01\",\"ip\":\"192.168.1.100\",\"expiry\":\"{expiry}\"}},\
          {{\"identity\":\"mac:aabbccddee02\",\"mac\":\"aa:bb:cc:dd:ee:02\",\"ip\":\"192.168.1.100\",\"expiry\":\"{expiry}\"}}]"
    );

    assert!(apply_lease_sync(&pool, &duplicate).is_err());
    assert!(
        pool.lock_recover().snapshot().is_empty(),
        "충돌 전 항목까지 반영하면 HA 노드의 임대 기록이 갈라집니다"
    );

    let duplicate_identity = format!(
        "[{{\"identity\":\"id:0102\",\"mac\":\"aa:bb:cc:dd:ee:01\",\"ip\":\"192.168.1.100\",\"expiry\":\"{expiry}\"}},\
          {{\"identity\":\"id:0102\",\"mac\":\"aa:bb:cc:dd:ee:02\",\"ip\":\"192.168.1.101\",\"expiry\":\"{expiry}\"}}]"
    );
    assert!(apply_lease_sync(&pool, &duplicate_identity).is_err());
    assert!(pool.lock_recover().snapshot().is_empty());
}

#[test]
/// The request budget bounds a batch, and the state budget what it leaves; no count does.
fn a_batch_larger_than_any_round_count_is_taken() {
    let dc = dhcp::DhcpConfig {
        server_ip: std::net::Ipv4Addr::new(10, 0, 0, 1),
        range_start: std::net::Ipv4Addr::new(10, 0, 0, 10),
        range_end: std::net::Ipv4Addr::new(10, 0, 255, 254),
        subnet_mask: std::net::Ipv4Addr::new(255, 255, 0, 0),
        router: std::net::Ipv4Addr::new(10, 0, 0, 1),
        dns: Vec::new(),
        lease_secs: 3600,
        tftp_server: None,
        boot_file: None,
        domain_name: None,
        dnr: Vec::new(),
        lease_file: None,
        static_file: None,
    };
    let pool = Arc::new(Mutex::new(dhcp::LeasePool::new(&dc)));
    let expiry = onetdns_core::unix_now() + 3_600;
    let count: u32 = 1 << 14 | 1;
    let items: Vec<String> = (0..count)
        .map(|index| {
            let [_, _, high, low] = (10 + index).to_be_bytes();
            format!(
                "{{\"identity\":\"id:{index:08x}\",\"mac\":\"02:00:00:00:{high:02x}:{low:02x}\",\"ip\":\"10.0.{high}.{low}\",\"expiry\":\"{expiry}\"}}"
            )
        })
        .collect();
    let body = format!("[{}]", items.join(","));
    assert_eq!(
        apply_lease_sync(&pool, &body).unwrap(),
        format!("{{\"synced\":{count}}}")
    );
}

#[test]
fn a_request_too_large_for_the_peer_goes_in_halves() {
    let items: Vec<String> = (0..5).map(|index| index.to_string()).collect();
    let mut taken = Vec::new();
    let mut post = |body: &str| {
        let batch: Vec<u32> = json::parse(body)
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_u64().unwrap() as u32)
            .collect();
        if batch.len() > 2 {
            return Ok(Answer::TooLarge);
        }
        taken.extend(batch);
        Ok(Answer::Took)
    };
    assert_eq!(deliver(&items, &mut post), Ok(3));
    assert_eq!(
        taken,
        [0, 1, 2, 3, 4],
        "나눠 보낸 요청이 모든 바인딩을 한 번씩 담아야 합니다"
    );

    let mut refuse = |_: &str| Ok(Answer::TooLarge);
    assert!(deliver(&items[..1], &mut refuse).is_err());
}

#[test]
/// A peer that refused the bindings must not read as one that took them.
fn only_a_2xx_answer_counts_as_taken() {
    assert_eq!(answer(200, b"{\"synced\":1}"), Ok(Answer::Took));
    assert_eq!(answer(413, b""), Ok(Answer::TooLarge));
    assert_eq!(
        answer(409, b"{\"error\":\"cannot be read yet\"}"),
        Err("HTTP 409: cannot be read yet".into())
    );
    assert_eq!(answer(500, b"not json"), Err("HTTP 500".into()));
}

#[test]
fn the_count_a_peer_answers_fits_the_smallest_request() {
    let peer = onetdns_core::test_sockets::answer_once(
        b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n{\"synced\":1}",
    );
    let resolver: onetdns_http::HostResolver = Arc::new(|_, _| Ok(Vec::new()));
    let body = "[{\"identity\":\"id:01\",\"mac\":\"aa:bb:cc:dd:ee:01\",\"ip\":\"192.0.2.1\",\"expiry\":\"0\"}]";
    assert_eq!(
        send(
            &format!("http://{peer}/v1/dhcp/leases"),
            "token",
            &resolver,
            body
        ),
        Ok(Answer::Took),
        "상대가 받은 바인딩 수를 끝까지 읽지 못했습니다"
    );
}
