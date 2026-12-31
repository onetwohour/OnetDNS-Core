use super::testing::{Behavior, FakeRedis};
use super::*;
use crate::testing::wait_until;
use std::net::TcpListener;

impl RedisClient {
    pub(crate) fn wait_until_connected(&self) {
        wait_until("공유 캐시에 연결하지 못했습니다", || {
            !self.shared.state.lock_recover().idle.is_empty()
        });
    }

    pub(crate) fn wait_for_writes(&self) {
        wait_until("공유 캐시에 다 쓰지 못했습니다", || {
            self.shared.queued.held() == 0
        });
    }

    pub(crate) fn patience(&self) -> Duration {
        self.shared.patience()
    }

    pub(crate) fn forget_resolving_time(&self) {
        self.shared.mean_resolve_nanos.store(0, Ordering::Relaxed);
    }

    fn failing(&self) -> bool {
        self.shared.state.lock_recover().reopen_at.is_some()
    }

    fn wait_until_failing(&self) {
        wait_until("실패를 알아차리지 못했습니다", || {
            self.failing()
        });
    }
}

fn plain(addr: SocketAddr) -> RedisOptions {
    RedisOptions {
        server: addr.into(),
        tls: None,
        auth: None,
    }
}

fn connected(fake: &FakeRedis) -> RedisClient {
    let client = RedisClient::start(plain(fake.addr)).unwrap();
    client.wait_until_connected();
    client
}

fn unused_address() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

fn store(key: &[u8], value: &[u8]) -> Store {
    Store {
        key: key.to_vec(),
        expires_at: u64::MAX,
        value: value.to_vec(),
    }
}

#[test]
fn an_unreachable_cache_costs_a_query_nothing() {
    let client = RedisClient::start(plain(unused_address())).unwrap();
    client.wait_until_failing();
    let started = Instant::now();
    assert!(client.get(b"missing").is_none());
    assert!(started.elapsed() < INITIAL_TIMEOUT / 10);
}

#[test]
fn a_cache_that_refuses_lookups_is_tried_again_after_a_pause() {
    let fake = FakeRedis::start(Behavior::default());
    fake.insert(b"k".to_vec(), b"v".to_vec());
    fake.refuse(true);
    let started = Instant::now();
    let client = RedisClient::start(plain(fake.addr)).unwrap();
    client.wait_until_failing();
    while started.elapsed() < INITIAL_TIMEOUT / 4 {
        assert!(client.get(b"k").is_none());
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(fake.connections.load(Ordering::Acquire), 1);

    fake.refuse(false);
    wait_until("다시 연결하지 않았습니다", || {
        client.get(b"k").is_some()
    });
    assert!(
        started.elapsed() >= INITIAL_TIMEOUT,
        "쉬지 않고 다시 연결했습니다"
    );
    assert!(!client.failing());
}

#[test]
fn a_query_without_an_idle_connection_goes_without_and_asks_for_one() {
    let fake = FakeRedis::start(Behavior::default());
    let client = connected(&fake);
    let busy = client.shared.idle().unwrap();
    let started = Instant::now();
    assert!(client.get(b"k").is_none());
    assert!(started.elapsed() < INITIAL_TIMEOUT / 10);
    client.wait_until_connected();
    assert_eq!(fake.connections.load(Ordering::Acquire), 2);
    client.shared.keep(busy);
    assert_eq!(client.shared.state.lock_recover().idle.len(), 2);
}

#[cfg(unix)]
#[test]
fn running_out_of_sockets_is_not_a_failure_of_the_cache() {
    crate::testing::run_alone("cache::redis::tests::connects_once_a_socket_is_free");
}

#[cfg(unix)]
#[test]
fn connects_once_a_socket_is_free() {
    if !crate::testing::in_child() {
        return;
    }
    crate::testing::lower_descriptor_limit();
    let fake = FakeRedis::start(Behavior::default());
    let any = (Ipv4Addr::UNSPECIFIED, 0).into();
    let held: Vec<_> = std::iter::from_fn(|| upstream::udp(any).ok()).collect();
    let refused = upstream::udp(any).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::QuotaExceeded);

    let client = RedisClient::start(plain(fake.addr)).unwrap();
    for _ in 0..3 {
        wait_until("연결을 시도하지 않았습니다", || {
            !client.shared.state.lock_recover().wanted
        });
        assert!(client.get(b"k").is_none());
    }
    assert!(!client.failing());
    assert_eq!(fake.connections.load(Ordering::Acquire), 0);

    drop(held);
    wait_until(
        "소켓이 생긴 뒤에도 연결하지 않았습니다",
        || {
            client.setex(b"k".to_vec(), 60, b"v".to_vec());
            client.get(b"k").is_some()
        },
    );
}

#[test]
fn idle_connections_are_reused() {
    let fake = FakeRedis::start(Behavior::default());
    let client = connected(&fake);
    client.setex(b"k".to_vec(), 60, b"v".to_vec());
    client.wait_for_writes();
    for _ in 0..5 {
        assert_eq!(client.get(b"k").as_deref(), Some(b"v".as_slice()));
    }
    assert_eq!(fake.connections.load(Ordering::Acquire), 1);
}

#[test]
fn a_connection_the_server_closed_is_replaced() {
    let fake = FakeRedis::start(Behavior::default());
    fake.insert(b"k".to_vec(), b"v".to_vec());
    let client = connected(&fake);

    fake.close_connections();
    assert!(client.get(b"k").is_none());
    client.wait_until_connected();
    assert_eq!(client.get(b"k").as_deref(), Some(b"v".as_slice()));

    fake.close_connections();
    client.setex(b"other".to_vec(), 60, b"w".to_vec());
    client.wait_for_writes();
    assert_eq!(fake.value(b"other").as_deref(), Some(b"w".as_slice()));
    assert_eq!(fake.connections.load(Ordering::Acquire), 3);
    assert!(!client.failing());
}

#[test]
fn a_lookup_waits_no_longer_than_resolving_takes() {
    const RESOLVING: Duration = Duration::from_millis(50);
    let fake = FakeRedis::start(Behavior::default());
    let client = connected(&fake);
    client.note_resolved(RESOLVING);
    fake.hold(true);
    let started = Instant::now();
    assert!(client.get(b"k").is_none());
    let waited = started.elapsed();
    assert!(
        waited >= RESOLVING && waited < INITIAL_TIMEOUT,
        "{waited:?}"
    );
    assert!(
        client.shared.idle().is_none(),
        "늦은 답이 다음 조회의 답으로 읽힙니다"
    );
    fake.hold(false);
}

#[test]
fn a_lookup_out_of_time_leaves_the_other_connections() {
    let fake = FakeRedis::start(Behavior::default());
    let client = connected(&fake);
    let first = client.shared.idle().unwrap();
    assert!(client.shared.idle_or_wanted().is_none());
    client.wait_until_connected();
    client.shared.keep(first);
    client.note_resolved(Duration::from_millis(50));
    fake.hold(true);
    assert!(client.get(b"k").is_none());
    assert_eq!(client.shared.state.lock_recover().idle.len(), 1);
    fake.hold(false);
}

#[test]
fn a_cache_slower_than_resolving_gets_no_lookups() {
    let fake = FakeRedis::start(Behavior {
        delay: INITIAL_TIMEOUT / 10,
        ..Behavior::default()
    });
    let client = connected(&fake);
    client.note_resolved(INITIAL_TIMEOUT / 50);
    assert!(client.get(b"k").is_none());
    assert!(client.get(b"k").is_none());
    client.wait_until_failing();
    assert!(client.shared.idle().is_none());
}

#[test]
fn the_wait_is_the_mean_time_resolving_took() {
    let fake = FakeRedis::start(Behavior::default());
    let client = RedisClient::start(plain(fake.addr)).unwrap();
    assert_eq!(client.shared.patience(), INITIAL_TIMEOUT);
    client.note_resolved(Duration::from_millis(80));
    assert_eq!(client.shared.patience(), Duration::from_millis(80));
    client.note_resolved(Duration::from_millis(160));
    assert_eq!(client.shared.patience(), Duration::from_millis(90));
}

#[test]
fn writes_do_not_wait_for_the_reply() {
    let fake = FakeRedis::start(Behavior::default());
    let client = connected(&fake);
    fake.hold(true);
    client.setex(b"k".to_vec(), 60, b"v".to_vec());
    client.setex(b"other".to_vec(), 60, b"w".to_vec());
    fake.hold(false);
    client.wait_for_writes();
    assert_eq!(fake.value(b"k").as_deref(), Some(b"v".as_slice()));
    assert_eq!(fake.commands.load(Ordering::Acquire), 2);
}

#[test]
fn writes_to_a_key_land_in_the_order_queued() {
    let fake = FakeRedis::start(Behavior::default());
    let client = connected(&fake);
    fake.hold(true);
    client.setex(b"kept".to_vec(), 60, b"first".to_vec());
    client.setex(b"kept".to_vec(), 60, b"middle".to_vec());
    client.setex(b"kept".to_vec(), 60, b"last".to_vec());
    fake.hold(false);
    client.wait_for_writes();
    assert_eq!(
        fake.value(b"kept").as_deref(),
        Some(b"last".as_slice()),
        "나중에 넣은 쓰기가 먼저 닿았습니다"
    );
}

#[test]
fn a_dropped_client_sends_what_was_queued_and_ends_its_thread() {
    let fake = FakeRedis::start(Behavior::default());
    let client = connected(&fake);
    let shared = Arc::downgrade(&client.shared);
    fake.hold(true);
    client.setex(b"a".to_vec(), 60, b"v".to_vec());
    client.setex(b"b".to_vec(), 60, b"v".to_vec());
    drop(client);
    fake.hold(false);
    wait_until("스레드가 끝나지 않았습니다", || {
        shared.upgrade().is_none()
    });
    assert_eq!(fake.keys().len(), 2);
}

#[test]
fn a_queued_store_keeps_its_expiry() {
    let store = Store {
        expires_at: onetdns_core::unix_now() - 5,
        ..store(b"k", b"v")
    };
    let mut request = Vec::new();
    store.append_to(&mut request);
    assert_eq!(
        request, b"*4\r\n$5\r\nSETEX\r\n$1\r\nk\r\n$1\r\n1\r\n$1\r\nv\r\n",
        "기다린 시간만큼 수명이 늘었습니다"
    );
}

#[test]
fn a_run_of_writes_goes_out_before_any_reply_is_read() {
    let fake = FakeRedis::start(Behavior {
        replies_after: 3,
        ..Behavior::default()
    });
    let client = connected(&fake);
    let run = [b"a", b"b", b"c"].map(|key| store(key, b"v"));
    {
        let mut state = client.shared.state.lock_recover();
        assert!(client
            .shared
            .queued
            .resize(0, run.iter().map(Store::held).sum()));
        state.stores.extend(run);
    }
    client.shared.changed.notify_one();
    client.wait_for_writes();
    assert_eq!(fake.keys().len(), 3, "몰아 보낸 쓰기가 다 닿지 않았습니다");
    assert_eq!(fake.connections.load(Ordering::Acquire), 1);
}

#[test]
fn a_queued_write_pays_for_its_request_too() {
    let store = Store {
        expires_at: onetdns_core::unix_now() + 86_400,
        ..store(&[b'k'; 64], &[b'v'; 512])
    };
    let (paid, queued) = (store.held(), size_of::<Store>() + 64 + 512);
    let mut request = Vec::new();
    store.append_to(&mut request);
    assert!(
        paid >= queued + request.len(),
        "{paid} < {queued} + {}",
        request.len()
    );
}

#[test]
fn the_write_queue_holds_no_more_than_its_share() {
    let fake = FakeRedis::start(Behavior::default());
    let share = store(b"a", b"").held() * 2;
    let budget = Arc::new(Budget::new(share));
    let client = RedisClient::within(plain(fake.addr), budget).unwrap();
    client.wait_until_connected();
    let dropped = || client.shared.dropped_writes.load(Ordering::Relaxed);
    fake.hold(true);
    client.setex(b"a".to_vec(), 60, Vec::new());
    client.setex(b"b".to_vec(), 60, Vec::new());
    assert_eq!(dropped(), 0);
    client.setex(b"c".to_vec(), 60, Vec::new());
    assert_eq!(dropped(), 1, "몫을 넘는 쓰기를 받았습니다");
    fake.hold(false);
    client.wait_for_writes();
    client.setex(b"d".to_vec(), 60, Vec::new());
    assert_eq!(dropped(), 1, "보낸 쓰기의 몫이 돌아오지 않았습니다");
    client.wait_for_writes();
    assert_eq!(fake.commands.load(Ordering::Acquire), 3);
}

#[test]
fn writes_are_not_queued_while_the_cache_cannot_be_reached() {
    let client = RedisClient::start(plain(unused_address())).unwrap();
    client.wait_until_failing();
    client.shared.state.lock_recover().reopen_at = Some(Instant::now() + SUSPECT_AFTER);
    client.setex(b"k".to_vec(), 60, b"v".to_vec());
    assert_eq!(client.shared.queued.held(), 0);
}

fn with_password(fake: &FakeRedis, username: Option<String>, password: &str) -> RedisClient {
    RedisClient::start(RedisOptions {
        auth: Some(RedisAuth {
            username,
            password: password.into(),
        }),
        ..plain(fake.addr)
    })
    .unwrap()
}

#[test]
fn every_new_connection_authenticates() {
    for username in [Some("dns".to_string()), None] {
        let fake = FakeRedis::start(Behavior {
            credentials: Some((username.clone(), "correct-password".into())),
            ..Behavior::default()
        });
        let client = with_password(&fake, username, "correct-password");
        client.wait_until_connected();
        client.setex(b"k".to_vec(), 60, b"v".to_vec());
        client.wait_for_writes();
        assert_eq!(client.get(b"k").as_deref(), Some(b"v".as_slice()));
    }
}

#[test]
fn rejected_credentials_keep_the_connection_from_queries() {
    let fake = FakeRedis::start(Behavior {
        credentials: Some((Some("dns".into()), "correct-password".into())),
        ..Behavior::default()
    });
    fake.insert(b"k".to_vec(), b"v".to_vec());
    let client = with_password(&fake, Some("dns".into()), "wrong-password");
    client.wait_until_failing();
    assert!(client.get(b"k").is_none());

    let unnamed = RedisClient::start(plain(fake.addr)).unwrap();
    unnamed.wait_until_failing();
    assert_eq!(fake.commands.load(Ordering::Acquire), 0);
}

#[test]
fn tls_connection_checks_the_certificate_name() {
    let made = onetdns_tls::SelfSigned::server("redis.test");
    let roots = Arc::new(TrustStore::from_ders([made.certificate()]));
    let server = Arc::new(onetdns_tls::ServerConfig::new(made.into_identity()));
    let fake = FakeRedis::start(Behavior {
        tls: Some(server),
        ..Behavior::default()
    });
    let tls_client = |server_name: &str| {
        RedisClient::start(RedisOptions {
            tls: Some(RedisTls {
                server_name: server_name.to_string(),
                roots: roots.clone(),
            }),
            ..plain(fake.addr)
        })
        .unwrap()
    };

    let client = tls_client("redis.test");
    client.wait_until_connected();
    client.setex(b"k".to_vec(), 60, b"v".to_vec());
    client.wait_for_writes();
    assert_eq!(client.get(b"k").as_deref(), Some(b"v".as_slice()));

    let impostor = tls_client("other.test");
    impostor.wait_until_failing();
    assert!(impostor.get(b"k").is_none());
}

#[test]
fn large_reply_keeps_the_pooled_connection_in_step() {
    let fake = FakeRedis::start(Behavior::default());
    let client = connected(&fake);
    let large: Vec<u8> = (0..=u8::MAX).cycle().take(LONGEST_SHARED_VALUE).collect();
    fake.insert(b"large".to_vec(), large.clone());
    fake.insert(b"small".to_vec(), b"v".to_vec());
    for _ in 0..3 {
        assert_eq!(client.get(b"large").as_deref(), Some(large.as_slice()));
        assert_eq!(client.get(b"small").as_deref(), Some(b"v".as_slice()));
        assert!(client.get(b"missing").is_none());
    }
    assert_eq!(fake.connections.load(Ordering::Acquire), 1);
}

#[test]
fn a_reply_no_command_asked_for_ends_the_connection() {
    let read = |reply: &[u8]| read_reply(&mut &reply[..]);
    for reply in [
        b"$wat\r\n".as_slice(),
        b"$\r\n",
        b"$-2\r\n",
        b"$3\r\nfoobar",
        b"*1\r\n$3\r\nfoo\r\n",
        b":1\r\n",
        b"\r\n",
        b"",
    ] {
        assert!(read(reply).is_err(), "{reply:?}");
    }
    let too_long = format!("${}\r\n", LONGEST_SHARED_VALUE + 1);
    assert!(read(too_long.as_bytes()).is_err());
    let endless = [b"-".as_slice(), &vec![b'e'; LONGEST_SHARED_VALUE], b"\r\n"].concat();
    assert!(read(&endless).is_err());

    assert!(matches!(read(b"$-1\r\n"), Ok(Reply::Missing)));
    assert!(matches!(read(b"$3\r\nfoo\r\n"), Ok(Reply::Value(value)) if value == b"foo"));
    assert!(matches!(read(b"-ERR no\r\n"), Ok(Reply::Error(text)) if text == "ERR no"));
}

#[test]
fn resp_reader_survives_mutated_replies() {
    use onetdns_core::fuzz::{havoc, Rng};
    let seeds: [&[u8]; 5] = [
        b"+OK\r\n",
        b"-ERR wrong\r\n",
        b":42\r\n",
        b"$5\r\nhello\r\n",
        b"*-1\r\n",
    ];
    let mut rng = Rng::new(0x5245_4449_535f_5245);
    for round in 0..20_000 {
        let input = if round % 3 == 0 {
            rng.rand_bytes(64)
        } else {
            havoc(&mut rng, seeds[round % seeds.len()])
        };
        let _ = read_reply(&mut input.as_slice());
    }
}

fn worker(server: RedisServer) -> Worker {
    let shared = Shared {
        server,
        state: Mutex::default(),
        changed: Condvar::new(),
        queued: Share::new(Arc::new(Budget::new(0))),
        mean_resolve_nanos: AtomicU64::new(0),
        rejected: AtomicU64::new(0),
        dropped_writes: AtomicU64::new(0),
    };
    Worker::new(Arc::new(shared), None, None)
}

#[test]
fn a_named_cache_is_looked_up_through_the_bootstrap_servers() {
    let named = |bootstrap| RedisServer::new("redis.test".into(), 6379, bootstrap);
    assert!(named(Vec::new()).is_err());
    let mut worker = worker(named(vec![IpAddr::from([192, 0, 2, 1])]).unwrap());
    let error = worker
        .locate(Instant::now() + Duration::from_millis(50))
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotFound);
}

#[test]
fn a_failed_cache_rests_before_the_next_connection() {
    let mut gone = worker(unused_address().into());
    let asks_for_a_connection = |shared: &Shared| {
        assert!(shared.idle_or_wanted().is_none());
        shared.state.lock_recover().wanted
    };
    assert!(gone.open().is_none());
    let rests_until = gone.shared.state.lock_recover().reopen_at;
    assert!(!asks_for_a_connection(&gone.shared));
    assert!(gone.open().is_none());
    assert_eq!(gone.shared.state.lock_recover().reopen_at, rests_until);
    gone.shared.state.lock_recover().reopen_at = Some(Instant::now());
    assert!(asks_for_a_connection(&gone.shared));
}

#[test]
fn writes_queued_before_the_client_closed_are_still_sent() {
    let worker = worker(unused_address().into());
    {
        let mut state = worker.shared.state.lock_recover();
        state.stores.push(store(b"k", b"v"));
        state.closed = true;
    }
    assert!(worker.shared.next_work().is_some());
    assert!(worker.shared.next_work().is_none());
}

#[test]
fn a_failure_forgets_where_a_name_was_found() {
    let gone = unused_address();
    let bootstrap = vec![IpAddr::from([192, 0, 2, 1])];
    let mut named = worker(RedisServer::new("redis.test".into(), 6379, bootstrap).unwrap());
    named.found = Some(gone);
    assert!(named.open().is_none());
    assert_eq!(named.found, None, "옛 주소로만 다시 연결합니다");

    let mut fixed = worker(gone.into());
    assert!(fixed.open().is_none());
    assert_eq!(fixed.found, Some(gone));
}
