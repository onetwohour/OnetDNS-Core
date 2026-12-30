use super::*;

fn session(obtained_at_ms: u64, lifetime_secs: u32) -> TlsSession {
    TlsSession {
        server_name: "dns.example".to_string(),
        suite: 0x1301,
        psk: vec![1; 32],
        ticket: vec![2; 32],
        lifetime_secs,
        age_add: 0,
        max_early_data: 0,
        alpn: Some(b"h3".to_vec()),
        server_transport_params: Vec::new(),
        obtained_at_ms,
    }
}

#[test]
/// Early data would carry queries without forward secrecy, open to replay. The value is pinned
/// here instead of relying on the default, since this one value keeps configured upstreams from
/// sending it.
fn forward_quic_client_never_offers_early_data() {
    let trust = Arc::new(TrustStore::empty());
    for alpn in [b"doq".as_slice(), b"h3".as_slice()] {
        let cfg = client_tls_config(
            "127.0.0.1:853".parse().expect("고정 주소"),
            "dns.example",
            alpn,
            &trust,
            crate::trust::tls_cache_scope(&trust),
        );
        assert!(
            !cfg.enable_early_data,
            "업스트림 {} 클라이언트가 0-RTT를 켰습니다",
            String::from_utf8_lossy(alpn)
        );
    }
}

#[test]
fn session_cache_drops_expired_tickets_and_keeps_every_upstream() {
    let mut map = HashMap::new();
    let scope = crate::trust::tls_cache_scope(&TrustStore::empty());
    map.insert(
        (
            SocketAddr::from(([127, 0, 0, 1], 1)),
            "expired".into(),
            b"h3".to_vec(),
            scope,
        ),
        session(0, 1),
    );

    let upstreams = 1_000u16;
    for port in 2..upstreams + 2 {
        cache_session(
            &mut map,
            (
                SocketAddr::from(([127, 0, 0, 1], port)),
                port.to_string(),
                b"h3".to_vec(),
                scope,
            ),
            session(u64::from(port), 3600),
            2_000,
        );
    }

    assert_eq!(
        map.len(),
        usize::from(upstreams),
        "업스트림마다 받은 티켓이 남아야 합니다"
    );
    assert!(
        !map.keys().any(|(_, name, _, _)| name == "expired"),
        "만료된 티켓이 남았습니다"
    );
}

#[test]
fn silence_lasts_three_ptos_however_short_or_long_the_path() {
    for pto_ms in [1, 26, 1_100, 10_000] {
        assert_eq!(
            silence_limit_ms(pto_ms),
            3 * pto_ms,
            "PTO {pto_ms}ms 인 경로의 침묵 한도가 PTO 의 세 배가 아닙니다"
        );
    }
}
