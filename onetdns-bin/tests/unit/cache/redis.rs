use super::testing::{Behavior, FakeRedis};
use super::*;
use std::net::TcpListener;

impl RedisClient {
    pub(crate) fn wait_for_writes(&self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.pending_writes.load(Ordering::Acquire) > 0 {
            assert!(
                Instant::now() < deadline,
                "shared cache writes did not finish"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

fn plain_client(addr: SocketAddr) -> Arc<RedisClient> {
    Arc::new(RedisClient::new(RedisOptions {
        server: addr.into(),
        tls: None,
        auth: None,
    }))
}

#[test]
fn connection_failure_opens_fast_fail_circuit() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let client = plain_client(addr);

    assert!(client.get(b"missing").is_none());
    assert!(matches!(*client.circuit.lock_recover(), Circuit::Open(_)));

    let started = Instant::now();
    assert!(client.get(b"missing-again").is_none());
    assert!(started.elapsed() < Duration::from_millis(100));
}

#[test]
/// Sharing one connection under a lock would make each command wait for the previous round
/// trip, and since that is not a failure, the circuit would not open and every query would pay
/// the delay. Commands prefer idle connections, so had they waited for each other, the fake
/// would accept only one connection.
///
/// Not judged by elapsed time or circuit state: a brief stall of the test machine could push
/// concurrent commands past the round-trip deadline, open the circuit, and stretch the time.
fn slow_cache_does_not_serialize_concurrent_commands() {
    let fake = FakeRedis::start(Behavior {
        delay: ROUNDTRIP_TIMEOUT / 4,
        ..Behavior::default()
    });
    let client = plain_client(fake.addr);
    let workers: Vec<_> = (0..8)
        .map(|index| {
            let client = client.clone();
            std::thread::spawn(move || client.get(format!("key-{index}").as_bytes()))
        })
        .collect();
    for worker in workers {
        assert!(worker.join().unwrap().is_none());
    }
    let connections = fake.connections.load(Ordering::Acquire);
    assert!(
        connections > 1,
        "commands waited for each other: the cache accepted {connections} connection(s)"
    );
}

#[cfg(unix)]
#[test]
fn a_command_without_a_socket_is_skipped() {
    crate::testing::run_alone("cache::redis::tests::skips_without_a_socket");
}

#[cfg(unix)]
#[test]
/// Skips without waiting and does not count it as a failure. Runs only in the child process.
fn skips_without_a_socket() {
    if !crate::testing::in_child() {
        return;
    }
    crate::testing::lower_descriptor_limit();
    let fake = FakeRedis::start(Behavior::default());
    let client = plain_client(fake.addr);
    let any = (Ipv4Addr::UNSPECIFIED, 0).into();
    let held: Vec<_> = std::iter::from_fn(|| upstream::udp(any).ok()).collect();
    let refused = upstream::udp(any).unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::QuotaExceeded);

    let started = Instant::now();
    assert!(client.get(b"busy").is_none());
    assert!(started.elapsed() < Duration::from_millis(200));
    assert_eq!(*client.circuit.lock_recover(), Circuit::Closed);
    assert_eq!(fake.connections.load(Ordering::Acquire), 0);

    drop(held);
    client.setex(b"busy".to_vec(), 60, b"v".to_vec());
    client.wait_for_writes();
    assert_eq!(client.get(b"busy").as_deref(), Some(b"v".as_slice()));
}

#[test]
fn idle_connections_are_reused() {
    let fake = FakeRedis::start(Behavior::default());
    let client = plain_client(fake.addr);
    client.setex(b"k".to_vec(), 60, b"v".to_vec());
    client.wait_for_writes();
    for _ in 0..5 {
        assert_eq!(client.get(b"k").as_deref(), Some(b"v".as_slice()));
    }
    assert_eq!(fake.connections.load(Ordering::Acquire), 1);
}

#[test]
fn closed_idle_connection_is_replaced_without_opening_the_circuit() {
    let fake = FakeRedis::start(Behavior {
        close_after_reply: true,
        ..Behavior::default()
    });
    let client = plain_client(fake.addr);
    client.setex(b"k".to_vec(), 60, b"v".to_vec());
    client.wait_for_writes();
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(client.get(b"k").as_deref(), Some(b"v".as_slice()));
    assert_eq!(*client.circuit.lock_recover(), Circuit::Closed);
    assert_eq!(fake.connections.load(Ordering::Acquire), 2);
}

#[test]
/// Slowness within the command deadline alone would not count as failure, so the circuit would
/// not open and every query would wait that long.
fn slow_replies_open_the_circuit() {
    let fake = FakeRedis::start(Behavior {
        delay: ROUNDTRIP_TIMEOUT * 5,
        ..Behavior::default()
    });
    let client = plain_client(fake.addr);
    let started = Instant::now();
    assert!(client.get(b"k").is_none());
    let waited = started.elapsed();
    assert!(
        waited < ROUNDTRIP_TIMEOUT * 3,
        "the lookup waited for the slow reply: {waited:?}"
    );
    assert!(matches!(*client.circuit.lock_recover(), Circuit::Open(_)));

    let started = Instant::now();
    assert!(client.get(b"k").is_none());
    assert!(started.elapsed() < Duration::from_millis(100));
}

#[test]
/// The fake holds replies until the test releases them; a write waiting on the reply would hit
/// its deadline first, fail, and store nothing.
fn writes_do_not_wait_for_the_reply() {
    let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fake = FakeRedis::start(Behavior {
        hold: Some(release.clone()),
        ..Behavior::default()
    });
    let client = plain_client(fake.addr);
    client.setex(b"k".to_vec(), 60, b"v".to_vec());
    client.setex(b"other".to_vec(), 60, b"w".to_vec());
    release.store(true, Ordering::Release);
    client.wait_for_writes();
    assert_eq!(fake.value(b"k").as_deref(), Some(b"v".as_slice()));
    assert_eq!(*client.circuit.lock_recover(), Circuit::Closed);
    assert_eq!(fake.commands.load(Ordering::Acquire), 2);
}

#[test]
/// Held replies keep the writer busy with the first write while the rest wait in the queue.
fn writes_to_a_key_land_in_the_order_queued() {
    let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fake = FakeRedis::start(Behavior {
        hold: Some(release.clone()),
        ..Behavior::default()
    });
    let client = plain_client(fake.addr);
    client.setex(b"kept".to_vec(), 60, b"first".to_vec());
    client.setex(b"kept".to_vec(), 60, b"middle".to_vec());
    client.setex(b"kept".to_vec(), 60, b"last".to_vec());
    release.store(true, Ordering::Release);
    client.wait_for_writes();
    assert_eq!(
        fake.value(b"kept").as_deref(),
        Some(b"last".as_slice()),
        "나중에 넣은 쓰기가 먼저 닿았습니다"
    );
}

#[test]
/// The time a store waits in the queue counts against the life it was given.
fn a_queued_store_keeps_its_expiry() {
    let store = Store {
        key: b"k".to_vec(),
        expires_at: onetdns_core::unix_now() - 5,
        value: b"v".to_vec(),
    };
    let mut request = Vec::new();
    store.append_to(&mut request);
    assert_eq!(
        request, b"*4\r\n$5\r\nSETEX\r\n$1\r\nk\r\n$1\r\n1\r\n$1\r\nv\r\n",
        "기다린 시간만큼 수명이 늘었습니다"
    );
}

#[test]
/// The fake replies only once three commands have arrived, so a writer waiting for each reply
/// before sending the next command would time out on the first.
fn a_run_of_writes_goes_out_before_any_reply_is_read() {
    let fake = FakeRedis::start(Behavior {
        replies_after: 3,
        ..Behavior::default()
    });
    let client = plain_client(fake.addr);
    let store = |key: &[u8]| Store {
        key: key.to_vec(),
        expires_at: u64::MAX,
        value: b"v".to_vec(),
    };
    client.send_writes(vec![store(b"a"), store(b"b"), store(b"c")]);
    assert_eq!(*client.circuit.lock_recover(), Circuit::Closed);
    assert_eq!(fake.keys().len(), 3, "몰아 보낸 쓰기가 다 닿지 않았습니다");
}

#[test]
/// Writes waiting to be sent are held in memory, so past the share a write is refused until
/// the thread has sent the ones before it.
fn the_write_queue_holds_no_more_than_its_share() {
    let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fake = FakeRedis::start(Behavior {
        hold: Some(release.clone()),
        ..Behavior::default()
    });
    let client = plain_client(fake.addr);
    let store = |key: &[u8]| Store {
        key: key.to_vec(),
        expires_at: u64::MAX,
        value: Vec::new(),
    };
    let queue = WriteQueue::start(store(b"a").held() * 2).unwrap();
    assert!(queue.push(&client, store(b"a")));
    assert!(queue.push(&client, store(b"b")));
    assert!(
        !queue.push(&client, store(b"c")),
        "몫을 넘는 쓰기를 받았습니다"
    );
    release.store(true, Ordering::Release);
    client.wait_for_writes();
    assert!(
        queue.push(&client, store(b"d")),
        "보낸 쓰기의 몫이 돌아오지 않았습니다"
    );
    client.wait_for_writes();
    assert_eq!(fake.commands.load(Ordering::Acquire), 3);
}

#[test]
/// A probe vanishing without a result opens the circuit as a failure; otherwise it would stay
/// probing and never use the shared cache again.
fn only_one_command_probes_and_only_it_closes_the_circuit() {
    let client = plain_client(SocketAddr::from(([127, 0, 0, 1], 1)));
    *client.circuit.lock_recover() = Circuit::Open(Instant::now());

    assert_eq!(client.admit(), Some(Admission::Probe));
    assert_eq!(client.admit(), None, "a second command must not probe too");

    drop(Outcome {
        client: &client,
        admission: Admission::Probe,
        settled: false,
    });
    assert!(
        matches!(*client.circuit.lock_recover(), Circuit::Open(until) if until > Instant::now())
    );

    *client.circuit.lock_recover() = Circuit::Open(Instant::now());
    assert_eq!(client.admit(), Some(Admission::Probe));
    client.on_success(Admission::Normal, false);
    assert_eq!(*client.circuit.lock_recover(), Circuit::Probing);
    client.on_success(Admission::Probe, false);
    assert_eq!(*client.circuit.lock_recover(), Circuit::Closed);
    assert_eq!(client.admit(), Some(Admission::Normal));
}

#[test]
fn late_failure_of_an_earlier_command_leaves_the_open_circuit_alone() {
    let client = plain_client(SocketAddr::from(([127, 0, 0, 1], 1)));
    let error = std::io::Error::from(std::io::ErrorKind::TimedOut);
    client.on_failure(Admission::Normal, &error);
    let Circuit::Open(first) = *client.circuit.lock_recover() else {
        panic!("the first failure must open the circuit");
    };
    std::thread::sleep(Duration::from_millis(20));
    client.on_failure(Admission::Normal, &error);
    assert_eq!(*client.circuit.lock_recover(), Circuit::Open(first));
}

#[test]
/// Without a username, it authenticates as the default user.
fn every_new_connection_authenticates() {
    for username in [Some("dns".to_string()), None] {
        let fake = FakeRedis::start(Behavior {
            credentials: Some((username.clone(), "correct-password".into())),
            ..Behavior::default()
        });
        let client = Arc::new(RedisClient::new(RedisOptions {
            server: fake.addr.into(),
            tls: None,
            auth: Some(RedisAuth {
                username,
                password: "correct-password".into(),
            }),
        }));
        client.setex(b"k".to_vec(), 60, b"v".to_vec());
        client.wait_for_writes();
        assert_eq!(client.get(b"k").as_deref(), Some(b"v".as_slice()));
        assert_eq!(*client.circuit.lock_recover(), Circuit::Closed);
    }
}

#[test]
fn rejected_credentials_open_the_circuit_before_any_command() {
    let fake = FakeRedis::start(Behavior {
        credentials: Some((Some("dns".into()), "correct-password".into())),
        ..Behavior::default()
    });
    fake.insert(b"k".to_vec(), b"v".to_vec());
    let client = RedisClient::new(RedisOptions {
        server: fake.addr.into(),
        tls: None,
        auth: Some(RedisAuth {
            username: Some("dns".into()),
            password: "wrong-password".into(),
        }),
    });
    assert!(client.get(b"k").is_none());
    assert!(matches!(*client.circuit.lock_recover(), Circuit::Open(_)));
    assert_eq!(fake.commands.load(Ordering::Acquire), 0);
}

#[test]
fn tls_connection_checks_the_certificate_name() {
    let (certs, key) = onetdns_transport::self_signed_material("redis.test").unwrap();
    let roots = Arc::new(TrustStore::from_ders([certs[0].as_slice()]));
    let server = Arc::new(onetdns_tls::ServerConfig::from_pkcs8(certs[0].clone(), &key).unwrap());
    let fake = FakeRedis::start(Behavior {
        tls: Some(server),
        ..Behavior::default()
    });
    let tls_client = |server_name: &str| {
        Arc::new(RedisClient::new(RedisOptions {
            server: fake.addr.into(),
            tls: Some(RedisTls {
                server_name: server_name.to_string(),
                roots: roots.clone(),
            }),
            auth: None,
        }))
    };

    let client = tls_client("redis.test");
    client.setex(b"k".to_vec(), 60, b"v".to_vec());
    client.wait_for_writes();
    assert_eq!(client.get(b"k").as_deref(), Some(b"v".as_slice()));

    let impostor = tls_client("other.test");
    assert!(impostor.get(b"k").is_none());
    assert!(matches!(*impostor.circuit.lock_recover(), Circuit::Open(_)));
}

#[test]
/// A large value is read partly from the buffer and the rest straight from the socket; losing
/// or rereading bytes at that boundary would make the next command read the previous reply.
fn large_reply_keeps_the_pooled_connection_in_step() {
    let fake = FakeRedis::start(Behavior::default());
    let client = plain_client(fake.addr);
    let large: Vec<u8> = (0..=u8::MAX).cycle().take(MAX_BULK_REPLY).collect();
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
fn resp_numeric_fields_are_strict_and_arrays_cannot_desync_connection() {
    assert!(parse_i64(b"12").is_ok());
    assert!(parse_i64(b"").is_err());
    assert!(parse_i64(b"12x").is_err());

    let read = |reply: &[u8]| read_reply(&mut &reply[..]);
    assert!(read(b"$wat\r\n").is_err());
    assert!(read(b"$-2\r\n").is_err());
    assert!(read(b"*1\r\n$3\r\nfoo\r\n").is_err());
    assert!(matches!(read(b"$-1\r\n"), Ok(RespValue::Nil)));
    assert!(matches!(read(b"$3\r\nfoo\r\n"), Ok(RespValue::Bulk(value)) if value == b"foo"));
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

fn named_client(bootstrap: Vec<IpAddr>) -> Result<RedisClient, String> {
    let server = RedisServer::new("redis.test".into(), 6379, bootstrap)?;
    Ok(RedisClient::new(RedisOptions {
        server,
        tls: None,
        auth: None,
    }))
}

#[test]
/// A name that does not resolve yet is a cache not reachable yet, not a broken config: the
/// server starts without it, and one command alone resolves it later.
fn a_named_cache_is_resolved_by_one_command() {
    assert!(named_client(Vec::new()).is_err());
    let client = named_client(vec![IpAddr::from([192, 0, 2, 1])]).unwrap();
    assert_eq!(client.admit(), Some(Admission::Probe));
    assert_eq!(client.admit(), None, "이름을 여러 명령이 함께 풀었습니다");

    let error = client
        .locate(Instant::now() + Duration::from_millis(50))
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
}

#[test]
/// A failure forgets where a name was found, so a cache that moved is found again.
fn a_failure_forgets_where_a_name_was_found() {
    let client = named_client(vec![IpAddr::from([192, 0, 2, 1])]).unwrap();
    let moved = SocketAddr::from(([127, 0, 0, 1], 1));
    *client.found.lock_recover() = Some(moved);
    *client.circuit.lock_recover() = Circuit::Closed;
    let error = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
    client.on_failure(Admission::Normal, &error);
    assert_eq!(
        *client.found.lock_recover(),
        None,
        "옛 주소로만 다시 연결합니다"
    );

    let fixed = plain_client(moved);
    *fixed.circuit.lock_recover() = Circuit::Closed;
    fixed.on_failure(Admission::Normal, &error);
    assert_eq!(*fixed.found.lock_recover(), Some(moved));
}
