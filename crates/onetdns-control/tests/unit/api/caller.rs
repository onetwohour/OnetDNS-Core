use super::*;
use std::sync::Arc;

use crate::api::testing::{exchange, proxied_policy, raw_control_request, test_state};

#[test]
fn control_authority_rejects_dns_rebinding_and_cross_origin_requests() {
    let host = |value: &str| control_authority(value, 8080).map(|a| (a.host, a.port));
    assert_eq!(host("localhost"), Some(("localhost".into(), None)));
    assert_eq!(
        host("LOCALHOST:8080"),
        Some(("localhost".into(), Some(8080)))
    );
    assert_eq!(
        host("127.0.0.1:8080"),
        Some(("127.0.0.1".into(), Some(8080)))
    );
    assert_eq!(host("[::1]:8080"), Some(("::1".into(), Some(8080))));
    for rejected in [
        "evil.example",
        "evil.example:8080",
        "localhost:8081",
        "localhost:",
        "0.0.0.0:8080",
        "127.0.0.1@evil.example",
    ] {
        assert!(control_authority(rejected, 8080).is_none(), "{rejected}");
    }

    let same = |host: &str, origin: &str| {
        same_loopback_origin(origin, &control_authority(host, 8553).unwrap())
    };
    assert!(same("localhost:8553", "http://localhost:8553"));
    assert!(same("127.0.0.1:8553", "http://127.0.0.1:8553"));
    assert!(same("[::1]:8553", "http://[::1]:8553"));
    assert!(same("localhost", "http://localhost"));
    assert!(same("localhost", "http://localhost:80"));
    for (host, origin) in [
        ("localhost:8553", "http://localhost"),
        ("127.0.0.1:8553", "http://127.0.0.1"),
        ("127.0.0.1:8553", "http://127.0.0.1:9000"),
        ("127.0.0.1:8553", "https://127.0.0.1:8553"),
        ("127.0.0.1:8553", "http://localhost:8553"),
        ("127.0.0.1:8553", "http://127.0.0.1:8553/"),
        ("localhost:8553", "https://evil.example"),
        ("localhost:8553", "null"),
    ] {
        assert!(!same(host, origin), "{host} {origin}");
    }

    let rebinding = raw_control_request(b"GET /v1/auth HTTP/1.1\r\nHost: evil.example\r\n\r\n");
    assert!(rebinding.starts_with("HTTP/1.1 421 Misdirected Request"));
    let duplicate =
        raw_control_request(b"GET /v1/auth HTTP/1.1\r\nHost: localhost\r\nHost: localhost\r\n\r\n");
    assert!(duplicate.starts_with("HTTP/1.1 400 Bad Request"));
    let cross_origin = raw_control_request(
        b"GET /v1/auth HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\n\r\n",
    );
    assert!(cross_origin.starts_with("HTTP/1.1 403 Forbidden"));
}

#[test]
fn a_public_origin_is_accepted_only_through_a_trusted_proxy() {
    let policy = proxied_policy();
    let proxy: SocketAddr = "127.0.0.1:40000".parse().unwrap();
    let other: SocketAddr = "127.0.0.2:40000".parse().unwrap();
    let host = "admin.example.com";
    let origin = Some("https://admin.example.com");

    let caller = control_caller(
        &policy,
        Some(proxy),
        8553,
        host,
        origin,
        "198.51.100.7",
        false,
    )
    .expect("프록시를 거친 공개 출처가 거절됨");
    assert!(matches!(caller.route, Route::Proxied { .. }));
    assert_eq!(caller.login_source(), "198.51.100.7");
    assert_eq!(caller.session_cookie(), SECURE_SESSION_COOKIE);

    assert_eq!(
        control_caller(&policy, Some(other), 8553, host, origin, "", false).err(),
        Some(HostRejection::Misdirected),
        "신뢰하지 않는 연결이 공개 출처로 들어옴"
    );
    assert_eq!(
        control_caller(
            &ProxyPolicy::default(),
            Some(proxy),
            8553,
            host,
            origin,
            "",
            false
        )
        .err(),
        Some(HostRejection::Misdirected),
        "설정이 없는데 공개 출처가 열림"
    );
    assert_eq!(
        control_caller(
            &policy,
            Some(proxy),
            8553,
            host,
            Some("https://evil.example"),
            "",
            false
        )
        .err(),
        Some(HostRejection::CrossOrigin)
    );
    assert_eq!(
        control_caller(
            &policy,
            Some(proxy),
            8553,
            host,
            Some("http://admin.example.com"),
            "",
            false
        )
        .err(),
        Some(HostRejection::CrossOrigin),
        "HTTPS가 아닌 출처를 받음"
    );

    let local = control_caller(
        &policy,
        Some(proxy),
        8553,
        "127.0.0.1:8553",
        None,
        "1.2.3.4",
        false,
    )
    .expect("루프백 Host가 거절됨");
    assert!(
        matches!(local.route, Route::Local),
        "루프백 Host 요청에서 X-Forwarded-For를 읽음"
    );
    assert_eq!(local.session_cookie(), SESSION_COOKIE);
}

#[test]
/// A listener on `[::]` sees an IPv4 proxy as `::ffff:a.b.c.d`, and a proxy listening the same
/// way may write its clients so; both must still match IPv4 networks.
fn mapped_ipv4_addresses_match_ipv4_networks() {
    let policy = ProxyPolicy {
        allow: vec!["198.51.100.0/24".parse().unwrap()],
        ..proxied_policy()
    };
    let caller = control_caller(
        &policy,
        Some("[::ffff:127.0.0.1]:40000".parse().unwrap()),
        8553,
        "admin.example.com",
        None,
        "::ffff:198.51.100.7, ::ffff:127.0.0.1",
        false,
    )
    .expect("IPv4 매핑 주소로 보인 신뢰 프록시를 거절했습니다");
    assert!(matches!(caller.route, Route::Proxied { .. }));
    assert_eq!(caller.login_source(), "198.51.100.7");
}

#[test]
fn control_allow_limits_remote_clients_only() {
    let policy = ProxyPolicy {
        allow: vec!["198.51.100.0/24".parse().unwrap()],
        ..proxied_policy()
    };
    let host = "admin.example.com";
    let call = |peer: &str, host: &str, forwarded_for: &str, https: bool| {
        control_caller(
            &policy,
            Some(peer.parse().unwrap()),
            8553,
            host,
            None,
            forwarded_for,
            https,
        )
        .err()
    };
    let denied = Some(HostRejection::NotAllowed);

    assert_eq!(call("198.51.100.7:50000", host, "", true), None);
    assert_eq!(call("[::ffff:198.51.100.7]:50000", host, "", true), None);
    assert_eq!(call("203.0.113.9:50000", host, "", true), denied);
    assert_eq!(
        call("127.0.0.1:50000", host, "", true),
        denied,
        "목록에 없는 루프백이 HTTPS로 들어옴"
    );

    assert_eq!(call("127.0.0.1:40000", host, "198.51.100.7", false), None);
    assert_eq!(call("127.0.0.1:40000", host, "203.0.113.1", false), denied);
    assert_eq!(
        call("127.0.0.1:40000", host, "", false),
        denied,
        "클라이언트를 모르는 프록시 요청을 받음"
    );

    let local = "127.0.0.1:8553";
    assert_eq!(
        call("127.0.0.1:40000", local, "203.0.113.1", false),
        denied,
        "프록시가 넘긴 루프백 Host로 목록을 피함"
    );
    assert_eq!(call("127.0.0.1:40000", local, "198.51.100.7", false), None);
    assert_eq!(call("127.0.0.1:40000", local, "", false), None);
    assert_eq!(
        call("127.0.0.2:40000", local, "203.0.113.1", false),
        None,
        "프록시가 아닌 로컬 연결을 막음"
    );
}

#[test]
fn a_client_outside_control_allow_gets_403_but_acme_still_answers() {
    let st = test_state("adm", "ro");
    st.proxy.store(Arc::new(ProxyPolicy {
        allow: vec!["198.51.100.0/24".parse().unwrap()],
        ..proxied_policy()
    }));
    let denied = exchange(
        &st,
        "GET /healthz HTTP/1.1\r\nHost: admin.example.com\r\n\
         X-Forwarded-For: 203.0.113.1\r\n\r\n",
    );
    assert!(denied.starts_with("HTTP/1.1 403"), "{denied}");
    let allowed = exchange(
        &st,
        "GET /healthz HTTP/1.1\r\nHost: admin.example.com\r\n\
         X-Forwarded-For: 198.51.100.7\r\n\r\n",
    );
    assert!(allowed.starts_with("HTTP/1.1 200"), "{allowed}");
    let acme = exchange(
        &st,
        "GET /.well-known/acme-challenge/token HTTP/1.1\r\nHost: a1.example\r\n\
         X-Forwarded-For: 203.0.113.1\r\n\r\n",
    );
    assert!(!acme.starts_with("HTTP/1.1 403"), "{acme}");
}

#[test]
fn the_forwarded_client_is_the_rightmost_untrusted_address() {
    let policy = proxied_policy();
    let client = |value: &str| policy.forwarded_client(value);
    assert_eq!(
        client("203.0.113.1, 198.51.100.7"),
        Some("198.51.100.7".parse().unwrap())
    );
    assert_eq!(
        client("198.51.100.7, 127.0.0.1"),
        Some("198.51.100.7".parse().unwrap())
    );
    assert_eq!(client("127.0.0.1"), None);
    assert_eq!(client(""), None);
    assert_eq!(client("203.0.113.1, garbage"), None);
}
