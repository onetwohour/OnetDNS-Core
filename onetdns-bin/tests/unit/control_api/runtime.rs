use super::*;

use onetdns_filter::SharedFilter;

/// Blocks `blocked.test` and has no upstream, so every answer comes from the handler itself.
fn probe_handler(acl: onetdns_security::IpAcl) -> native::NativeServer {
    let engine = onetdns_filter::build_from_str(
        "||blocked.test^\n",
        "",
        onetdns_core::BlockResponse::NxDomain,
    );
    native::NativeServer::new(
        Arc::new(SharedFilter::from_pointee(engine)),
        Arc::new(acl),
        vec![],
        Arc::new(native::NativeBackend::forward(
            onetdns_forward::Forwarder::new(vec![], Duration::from_secs(1)),
        )),
        60,
    )
}

fn probe_field(body: &str, key: &str) -> Option<String> {
    let json = onetdns_core::json::parse(body).ok()?;
    json.get(key).and_then(|v| v.as_str()).map(str::to_string)
}

#[test]
/// Nothing listens on the listen address, so only an answer that stays in the process passes.
fn resolve_probe_answers_without_a_network_round_trip() {
    let idle = onetdns_core::udp::bind(([127, 0, 0, 1], 0))
        .unwrap()
        .local_addr()
        .unwrap();
    let handler = probe_handler(onetdns_security::IpAcl::allow_all());
    let body = resolve_probe(&handler, &[idle], r#"{"qname":"blocked.test"}"#)
        .expect("확인 질의가 실패했습니다");
    assert_eq!(
        probe_field(&body, "rcode").as_deref(),
        Some("NXDOMAIN"),
        "{body}"
    );
    assert_eq!(
        probe_field(&body, "server"),
        Some(idle.to_string()),
        "{body}"
    );
    assert_eq!(probe_field(&body, "client").as_deref(), Some("127.0.0.1"));
    assert_eq!(probe_field(&body, "transport").as_deref(), Some("do53-tcp"));
}

#[test]
/// Encrypted-only servers have no plain listener; the query is then asked as from loopback.
fn resolve_probe_answers_without_a_plain_listener() {
    let handler = probe_handler(onetdns_security::IpAcl::allow_all());
    let body = resolve_probe(&handler, &[], r#"{"qname":"blocked.test"}"#)
        .expect("평문 수신 주소가 없어도 답해야 합니다");
    assert_eq!(
        probe_field(&body, "rcode").as_deref(),
        Some("NXDOMAIN"),
        "{body}"
    );
    assert_eq!(
        probe_field(&body, "server").as_deref(),
        Some("127.0.0.1:53")
    );
}

#[test]
fn resolve_probe_goes_through_access_control() {
    let idle = onetdns_core::udp::bind(([127, 0, 0, 1], 0))
        .unwrap()
        .local_addr()
        .unwrap();
    let refusing = probe_handler(onetdns_security::IpAcl::new(
        vec![],
        vec!["127.0.0.0/8".parse().unwrap()],
        true,
    ));
    let body = resolve_probe(&refusing, &[idle], r#"{"qname":"blocked.test"}"#)
        .expect("거부도 응답이어야 합니다");
    assert_eq!(
        probe_field(&body, "rcode").as_deref(),
        Some("REFUSED"),
        "{body}"
    );

    let dropping = probe_handler(
        onetdns_security::IpAcl::allow_all().with_drop(vec!["127.0.0.0/8".parse().unwrap()]),
    );
    assert!(
        resolve_probe(&dropping, &[idle], r#"{"qname":"blocked.test"}"#).is_err(),
        "버리는 주소에서 온 확인 질의가 답을 받았습니다"
    );
}
