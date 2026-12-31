use super::*;
use std::io::Read;
use std::net::TcpListener;
use std::thread;

use onetdns_core::test_sockets::deadline_accept;

fn mock_server(response: &'static [u8]) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let _ = s.write_all(response);
        }
    });
    format!("http://{addr}/x")
}

#[test]
fn get_plain_content_length() {
    let url =
        mock_server(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
    let resp = get(&url, None).call().unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(*resp.into_text().unwrap(), "hello");
}

#[test]
fn an_unreachable_address_leaves_time_for_the_next() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    // TEST-NET-1 is never routed, so a connect there hangs or fails at once.
    let unreachable = SocketAddr::from(([192, 0, 2, 1], listener.local_addr().unwrap().port()));
    let addrs = [unreachable, listener.local_addr().unwrap()];
    let deadline = Instant::now() + Duration::from_secs(1);
    assert!(connect_first(&addrs, Some(deadline), &None).is_ok());
    deadline_accept(&listener);
}

#[test]
fn an_exchange_has_all_the_time_connecting_left() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addrs = [listener.local_addr().unwrap(); 4];
    let wait = Duration::from_millis(600);
    let started = Instant::now();
    let mut stream = connect_first(&addrs, Some(started + wait), &None).unwrap();
    let error = stream.read(&mut [0]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(
        started.elapsed() > wait / 2,
        "주소 하나의 몫만 받았습니다: {:?}",
        started.elapsed()
    );
}

fn redirect_chain(hops: usize) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for hop in 0..=hops {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request);
            let response = if hop < hops {
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: /{}\r\nContent-Length: 0\r\n\r\n",
                    hop + 1
                )
            } else {
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_string()
            };
            let _ = stream.write_all(response.as_bytes());
        }
    });
    format!("http://{addr}/0")
}

#[test]
fn redirects_are_followed_until_the_deadline() {
    let resp = get(&redirect_chain(16), Some(Duration::from_secs(5)))
        .call()
        .expect("리다이렉트 16번을 따라가지 못했습니다");
    assert_eq!(*resp.into_text().unwrap(), "ok");

    let (sender, receiver) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let url = redirect_chain(usize::MAX);
        let _ = sender.send(get(&url, Some(Duration::from_millis(200))).call().is_err());
    });
    assert_eq!(
        receiver.recv_timeout(Duration::from_secs(2)),
        Ok(true),
        "끝없는 리다이렉트가 기한에 끝나지 않았습니다"
    );
}

#[test]
fn slow_drip_response_cannot_reset_request_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        let mut request = [0u8; 1024];
        let _ = stream.read(&mut request);
        for byte in b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello" {
            if stream.write_all(&[*byte]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(30));
        }
    });

    let started = Instant::now();
    let url = format!("http://{addr}/slow");
    let result = get(&url, Some(Duration::from_millis(120))).call();
    assert!(
        matches!(result, Err(HttpError::Io(_))),
        "응답을 읽다가 기한에 끝나지 않았습니다: {:?}",
        result.err()
    );
    assert!(started.elapsed() < Duration::from_millis(500));
    server.join().unwrap();
}

#[test]
fn a_server_is_waited_for_until_it_falls_silent() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let limit = Duration::from_millis(600);
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let server = thread::spawn(move || {
        for sent in [&b"hello"[..], b"hel"] {
            let mut stream = deadline_accept(&listener);
            let _ = stream.read(&mut [0u8; 1024]);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n")
                .unwrap();
            for byte in sent {
                thread::sleep(limit / 4);
                stream.write_all(&[*byte]).unwrap();
            }
            if sent.len() < 5 {
                let _ = done_rx.recv();
            }
        }
    });
    let started = Instant::now();
    let fetch = || {
        get(&format!("http://{addr}/"), None)
            .silent_for(limit)
            .call()
            .and_then(Resp::into_text)
    };
    assert_eq!(*fetch().unwrap(), "hello");
    assert!(started.elapsed() > limit);
    assert!(matches!(fetch(), Err(HttpError::Io(_))));
    drop(done_tx);
    server.join().unwrap();
}

#[test]
fn a_stalled_download_ends_once_the_stop_is_raised() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let server = thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        let mut request = [0u8; 1024];
        let _ = stream.read(&mut request);
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nh");
        let _ = done_rx.recv();
    });
    let stop = Arc::new(Signal::default());
    let setter = {
        let stop = stop.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            stop.raise();
        })
    };

    let started = Instant::now();
    let url = format!("http://{addr}/stalled");
    let result = get(&url, Some(Duration::from_secs(60)))
        .stop_on(stop)
        .call();
    match result.unwrap().into_bytes() {
        Err(HttpError::Stopped) => {}
        Err(error) => panic!("중단 대신 다른 오류로 끝났습니다: {error}"),
        Ok(_) => panic!("멈춘 응답을 받았습니다"),
    }
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "멈추라는 신호가 온 뒤에도 기한까지 기다렸습니다"
    );
    let _ = done_tx.send(());
    setter.join().unwrap();
    server.join().unwrap();
}

#[test]
fn custom_resolver_bypasses_system_dns() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });
    let calls = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let calls_for_resolver = calls.clone();
    let resolver: HostResolver = Arc::new(move |host, within| {
        assert_eq!(within, SUSPECT_AFTER);
        assert_eq!(host, "updates.test");
        calls_for_resolver.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(vec!["127.0.0.1".parse().unwrap()])
    });
    let url = format!("http://updates.test:{}/list.txt", addr.port());
    let response = get(&url, None).resolver(resolver).call().unwrap();
    assert_eq!(*response.into_text().unwrap(), "ok");
    assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
}

#[test]
fn hostname_never_falls_back_to_system_dns() {
    let url = "http://unconfigured.invalid/";
    let error = match get(url, Some(Duration::from_millis(50))).call() {
        Err(error) => error.to_string(),
        Ok(_) => panic!("resolver 없는 hostname 요청은 실패해야 함"),
    };
    assert!(error.contains("separate DNS server"), "{error}");
}

#[test]
fn private_target_filter_normalizes_mapped_and_reserved_addresses() {
    for address in [
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "10.0.0.1",
        "169.254.1.1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "2001:db8::1",
    ] {
        assert!(blocked_target(address.parse().unwrap()), "{address}");
    }
    assert!(!blocked_target("1.1.1.1".parse().unwrap()));
    assert!(!blocked_target("2606:4700:4700::1111".parse().unwrap()));
}

#[test]
fn private_target_filter_rejects_localhost_before_connecting() {
    let result = get("http://localhost/", Some(Duration::from_millis(50)))
        .deny_private_targets()
        .call();
    let error = match result {
        Err(error) => error.to_string(),
        Ok(_) => panic!("private localhost target must be rejected"),
    };
    assert!(error.contains("private, loopback"), "{error}");
}

#[test]
fn get_chunked_decodes() {
    let url = mock_server(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n",
    );
    let resp = get(&url, Some(Duration::from_secs(5))).call().unwrap();
    assert_eq!(*resp.into_text().unwrap(), "Wikipedia");
}

#[test]
fn post_with_body_and_header() {
    let url = mock_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    let resp = post(&url, Some(Duration::from_secs(5)))
        .header("Content-Type", "application/json")
        .body_string("{\"domain\":\"x.test\"}")
        .call()
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(*resp.into_text().unwrap(), "ok");
}

#[test]
fn a_complete_response_does_not_wait_for_the_close() {
    for response in [
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".as_slice(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n".as_slice(),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let server = thread::spawn(move || {
            let mut stream = deadline_accept(&listener);
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request);
            stream.write_all(response).unwrap();
            let _ = done_rx.recv();
        });
        let result = get(&format!("http://{addr}/"), Some(Duration::from_secs(5))).call();
        let body = result.unwrap().into_text();
        let _ = done_tx.send(());
        server.join().unwrap();
        let body = body.expect("다 받은 응답에서 연결이 닫히기를 기다렸습니다");
        assert_eq!(*body, "ok");
    }
}

#[test]
fn a_redirect_is_the_response_when_redirects_are_off() {
    let url = mock_server(
        b"HTTP/1.1 307 Temporary Redirect\r\nLocation: http://192.0.2.1/\r\nContent-Length: 0\r\n\r\n",
    );
    let resp = post(&url, Some(Duration::from_secs(2)))
        .no_redirects()
        .call()
        .expect("리디렉트를 따라갔습니다");
    assert_eq!(resp.status, 307);
    assert_eq!(resp.header("location"), Some("http://192.0.2.1/"));
}

#[test]
#[ignore]
fn live_https_fetch() {
    let bootstrap = ["1.1.1.1".parse().unwrap()];
    let resolver: HostResolver = Arc::new(move |host, timeout| {
        onetdns_forward::resolve_via_bootstrap(host, &bootstrap, timeout)
            .map(|(ip, _ttl)| vec![ip])
            .ok_or_else(|| format!("bootstrap 해석 실패: {host}"))
    });
    let resp = get("https://example.com/", Some(Duration::from_secs(10)))
        .resolver(resolver)
        .call()
        .expect("HTTPS 요청");
    assert_eq!(resp.status, 200);
    let body = resp.into_text().unwrap();
    assert!(
        body.to_ascii_lowercase().contains("example domain"),
        "본문: {}",
        &body[..body.len().min(200)]
    );
}

#[test]
fn a_request_can_bring_its_own_budget() {
    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let budget = Arc::new(Budget::new(1));
    let refused = get(&mock_server(answer), None).budget(budget).call();
    assert!(matches!(refused, Err(HttpError::NoRoom)));
}

#[test]
fn rejects_request_header_injection_and_bad_ports() {
    assert!(parse_url("http://example.com:0/").is_err());
    let url = parse_url("https://example.com/").unwrap();
    let req = get("https://example.com/", None).header("X-Test", "ok\r\nInjected: yes");
    assert!(build_request(&req, &url).is_err());
    let req = get("https://example.com/", None).header("Content-Length", "3");
    assert!(build_request(&req, &url).is_err());
}
