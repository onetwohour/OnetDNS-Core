//! Shared test fixtures: a state with fake controls, and helpers that send requests to it.

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onetdns_core::memory::{Budget, Buffer, Share};
use onetdns_core::test_sockets::{deadline_accept, deadline_connect};
use onetdns_core::{json, HttpsOrigin, MutexExt, SnapshotCell};

use crate::api::admission::SharedTcp;
use crate::api::audit::AuditLog;
use crate::api::auth::{Auth, Refusal, Role};
use crate::api::caller::{Caller, ProxyPolicy};
use crate::api::controls::{ChangeError, Controls, FilterApply, ListCounts, SavedConfig};
use crate::api::failures::CONTROL_ERROR_COUNTS;
use crate::api::http::handle_conn_inner;
use crate::api::route::{result_resp, route, status_code};
use crate::api::serve::{ConnectionEnd, CONTROL_READ_TIMEOUT_SECS};
use crate::api::AppState;
use crate::metrics::{channel, PersistOpts, RecorderOpts};

/// The path token the fake issues to `kid`, and its identity.
pub(super) const ISSUED_TOKEN: &str = "000102030405060708090a0b0c0d0e0f";
pub(super) const ISSUED_ID: &str =
    "token:be45cb2605bf36bebde684841a28f0fd43c69850a3dce5fedba69928ee3a8991";

pub(super) fn handle_conn(stream: TcpStream, st: &AppState) -> std::io::Result<()> {
    handle_conn_until(stream, st, &ConnectionEnd::default())
}

/// Serves the connection as the server would until `end` says it is stopping.
pub(super) fn handle_conn_until(
    stream: TcpStream,
    st: &AppState,
    end: &ConnectionEnd,
) -> std::io::Result<()> {
    handle_conn_inner(
        SharedTcp::new(stream),
        st,
        end,
        Instant::now() + Duration::from_secs(CONTROL_READ_TIMEOUT_SECS),
        Buffer::new(Share::new(st.requests.clone())),
    )
}

/// The memory one test's requests may hold together. The server's comes from the machine, and every
/// test would share it.
pub(super) const TEST_REQUEST_BYTES: usize = 1024 * 1024;

#[expect(clippy::too_many_lines)]
pub(super) fn test_state(admin: &str, readonly: &str) -> AppState {
    let (_rec, stats) = channel(8, 100, 0, RecorderOpts::default(), PersistOpts::default());
    let store: Arc<Mutex<(Vec<String>, Vec<String>)>> = Arc::new(Mutex::new((vec![], vec![])));
    let zones: Arc<Mutex<std::collections::HashMap<String, String>>> =
        Arc::new(Mutex::new(std::collections::HashMap::new()));
    let s1 = store.clone();
    let s2 = store.clone();
    let s3 = store.clone();
    let cnt = |st: &Mutex<(Vec<String>, Vec<String>)>| {
        let g = st.lock_recover();
        ListCounts {
            block: g.0.len(),
            allow: g.1.len(),
        }
    };
    let controls = Controls {
        reload: Box::new(move || Ok(cnt(&s1))),
        block_add: Box::new(move |d: &str| {
            s2.lock_recover().0.push(d.to_string());
            Ok(cnt(&s2))
        }),
        allow_add: Box::new(|_| Ok(ListCounts { block: 0, allow: 0 })),
        service_set: Box::new(|_, _, _| Ok(ListCounts { block: 0, allow: 0 })),
        safesearch_set: Box::new(|_| Ok(())),
        export: {
            let s = store.clone();
            Box::new(move || {
                let g = s.lock_recover();
                let arr = |v: &[String]| {
                    v.iter()
                        .map(|x| json::escape(x))
                        .collect::<Vec<_>>()
                        .join(",")
                };
                format!("{{\"block\":[{}],\"allow\":[{}]}}", arr(&g.0), arr(&g.1))
            })
        },
        import: Box::new(move |body: &str| {
            let j = json::parse(body)?;
            let b: Vec<String> = j
                .get("block")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let mut g = s3.lock_recover();
            g.0 = b;
            Ok(ListCounts {
                block: g.0.len(),
                allow: g.1.len(),
            })
        }),

        config_validate: Box::new(|t| {
            if t.contains("bad") {
                Err("입력 형식이 올바르지 않습니다".to_string())
            } else {
                Ok(())
            }
        }),
        config_diff: Box::new(|_| Ok("{\"added\":[],\"removed\":[],\"changed\":[]}".to_string())),
        config_apply: Box::new(|t| {
            if t.contains("bad") {
                Err("입력 형식이 올바르지 않습니다".to_string())
            } else {
                Ok("{\"applied\":true,\"restart_required\":true}".to_string())
            }
        }),
        config_parse_memory: |_| 0,
        config_set: Box::new(|b, _| {
            if b.contains("\"bad\"") {
                Err("알 수 없는 설정 키".to_string())
            } else {
                Ok("{\"applied\":true,\"reloading\":true}".to_string())
            }
        }),
        config_set_diff: Box::new(|_| {
            Ok("{\"added\":[],\"removed\":[],\"changed\":[]}".to_string())
        }),
        config_schema: Box::new(|| "{\"keys\":[\"prefetch\",\"cache_size\"]}".to_string()),
        upstream_test: Box::new(|b| {
            if b.contains("addr") {
                Ok("{\"ok\":true,\"latency_ms\":4}".to_string())
            } else {
                Err("`addr` 항목을 입력해야 합니다".to_string())
            }
        }),
        cache_flush: Box::new(|| "{\"flushed\":42}".to_string()),
        rewrites_list: Box::new(|| {
            "{\"rewrites\":[{\"domain\":\"router.lan\",\"answer\":\"192.168.1.1\"}]}".to_string()
        }),
        rewrite_add: Box::new(|b, _| {
            if b.contains("domain") {
                Ok("{\"added\":true}".to_string())
            } else {
                Err("`domain` 항목을 입력해야 합니다".to_string())
            }
        }),
        rewrite_delete: Box::new(|_, _| Ok("{\"removed\":1}".to_string())),
        services_catalog: Box::new(|| {
            "{\"count\":1,\"services\":[{\"id\":\"youtube\",\"name\":\"YouTube\",\"group\":\"streaming\",\"rule_count\":5,\"blocked\":false}]}".to_string()
        }),
        access_list: Box::new(|| {
            "{\"allowed\":[\"10.0.0.0/8\"],\"blocked\":[],\"dropped\":[],\"unlisted\":\"deny\",\"refused_domains\":[]}"
                .to_string()
        }),
        tls_status: Box::new(|| "{\"configured\":true,\"doh_listeners\":1}".to_string()),
        tls_validate: Box::new(|| Ok("{\"valid\":true,\"chain_len\":1}".to_string())),
        tls_configure: Box::new(|body| {
            if body.contains("private_key") || body.contains("key_path") {
                Ok("{\"configured\":true,\"reloading\":true}".to_string())
            } else {
                Err("인증서와 개인키를 모두 입력해야 합니다".to_string())
            }
        }),
        tls_revocation_check: Box::new(|body| {
            if body.contains("certificate_chain") {
                Ok("{\"ocsp\":\"good\",\"crl\":\"unavailable\",\"revoked\":false}".to_string())
            } else {
                Err("`certificate_chain` 항목을 입력해야 합니다".to_string())
            }
        }),
        client_stamps: Box::new(|_| Ok("{\"stamps\":[]}".to_string())),
        client_apple_profile: Box::new(|body| {
            if body.contains("signed.example") {
                Ok(vec![0x30, 0x80, 0xff, 0x00])
            } else if body.contains("\"doh\"") {
                Ok(b"<plist version=\"1.0\"></plist>".to_vec())
            } else {
                Err("`protocol` must be doh or dot".to_string())
            }
        }),
        acme_issue: Box::new(|body| {
            if body.contains("account_only") {
                Ok("{\"account\":\"https://acme/acct/1\",\"issued\":false}".to_string())
            } else {
                Err("ACME 디렉터리 주소를 입력해야 합니다".to_string())
            }
        }),
        tokens_list: Box::new(|| {
            "{\"tokens\":[{\"id\":\"ab12\",\"role\":\"admin\",\"masked\":\"abcdef…99\"}]}"
                .to_string()
        }),
        token_add: Box::new(|b| {
            if b.contains("role") || b == "{}" {
                Ok("{\"created\":true,\"role\":\"readonly\",\"token\":\"deadbeef\",\"id\":\"ab12\"}"
                    .to_string())
            } else {
                Err("JSON 요청 본문을 해석할 수 없습니다".to_string())
            }
        }),
        token_delete: Box::new(|b| {
            if b.contains("\"id\"") {
                Ok("{\"removed\":1}".to_string())
            } else {
                Err("`id` 항목을 입력해야 합니다".to_string())
            }
        }),
        config_rollback: Box::new(|| Ok("{\"rolled_back\":true}".to_string())),
        policy_simulate: Box::new(|_| "{\"action\":\"continue\"}".to_string()),
        zones_list: Box::new(|| "[]".to_string()),

        zone_get: {
            let z = zones.clone();
            Box::new(move |origin: &str| {
                z.lock()
                    .unwrap()
                    .get(origin)
                    .map(|t| format!("{{\"origin\":\"{origin}\",\"zone\":{}}}", json::escape(t)))
                    .ok_or_else(|| format!("DNS 영역을 찾을 수 없습니다: {origin}"))
            })
        },
        zone_put: {
            let z = zones.clone();
            Box::new(move |origin: &str, text: &str, only_new: bool| {
                if text.contains("bad") {
                    return Err("DNS 영역 데이터 형식이 올바르지 않습니다".into());
                }
                let mut zones = z.lock().unwrap();
                if only_new && zones.contains_key(origin) {
                    return Err(ChangeError::Exists(format!(
                        "이미 있는 DNS 영역입니다: {origin}"
                    )));
                }
                zones.insert(origin.to_string(), text.to_string());
                Ok(format!("{{\"origin\":\"{origin}\",\"persisted\":false}}"))
            })
        },
        zone_delete: {
            let z = zones.clone();
            Box::new(move |origin: &str| {
                if origin == "listed.test" {
                    return Err(ChangeError::Refused(format!(
                        "설정에 적힌 DNS 영역입니다: {origin}"
                    )));
                }
                z.lock()
                    .unwrap()
                    .remove(origin)
                    .map(|_| "{\"deleted\":true}".to_string())
                    .ok_or_else(|| {
                        ChangeError::Missing(format!("DNS 영역을 찾을 수 없습니다: {origin}"))
                    })
            })
        },
        zone_record_add: {
            let z = zones.clone();
            Box::new(move |origin: &str, body: &str| {
                if body.trim().is_empty() {
                    return Err("빈 본문".into());
                }
                z.lock()
                    .unwrap()
                    .entry(origin.to_string())
                    .or_default()
                    .push_str(body);
                Ok(format!("{{\"origin\":\"{origin}\",\"added\":true}}"))
            })
        },
        zone_record_delete: Box::new(|origin: &str, _: &str| {
            Ok(format!("{{\"origin\":\"{origin}\",\"deleted\":1}}"))
        }),
        zone_dnssec: Box::new(|origin: &str| {
            Ok(format!(
                "{{\"origin\":\"{origin}\",\"signed\":true,\"dnskeys\":[],\"ds\":null}}"
            ))
        }),
        config_desired: Box::new(|| SavedConfig {
            json: "{\"mode\":\"personal\"}".to_string(),
            etag: None,
        }),
        config_etag: Box::new(|| None),
        config_effective: Box::new(|| "{\"mode\":\"personal\"}".to_string()),
        config_status: Box::new(|| "{\"in_sync\":true,\"changed_keys\":[]}".to_string()),
        config_reload: Box::new(|| Ok("{\"accepted\":true}".to_string())),
        plugins_metrics: Box::new(|| "[]".to_string()),
        filter_report: Box::new(|| {
            "{\"rules_total\":3,\"rules_applied\":2,\"rules_skipped\":1}".to_string()
        }),
        filter_top_rules: Box::new(|| {
            concat!(
                "{\"enabled\":true,\"top\":[{\"rule\":\"ads.example.com\",",
                "\"kind\":\"block\",\"client\":null,\"hits\":3}]}"
            )
            .to_string()
        }),
        filter_sources: Box::new(|| {
            "{\"hits_enabled\":true,\"sources\":[{\"source\":\"listA\",\"rules\":1,\"hits\":2}]}"
                .to_string()
        }),
        subscriptions_list: Box::new(|| {
            "{\"urls\":[\"https://x/list.txt\"],\"count\":1,\"block_domains\":0}".to_string()
        }),
        subscription_add: Box::new(|url: &str| {
            if url.trim().is_empty() {
                result_resp(Err("URL을 입력해야 합니다".to_string()))
            } else {
                result_resp(Ok("{\"added\":true}".to_string()))
            }
        }),
        subscription_remove: Box::new(|_, _| Ok("{\"removed\":true}".to_string())),
        subscription_update: Box::new(|_, _| Ok("{\"updated\":true}".to_string())),
        subscription_refresh: Box::new(|_, _| result_resp(Ok("{\"id\":1}".to_string()))),
        filter_rules_list: Box::new(|| {
            "{\"block\":[],\"allow\":[],\"refused_domains\":[]}".to_string()
        }),
        filter_rule_mutate: Box::new(|_, _, apply| {
            Ok(format!(
                "{{\"updated\":true,\"background\":{}}}",
                apply == FilterApply::Background
            ))
        }),
        filter_apply_status: Box::new(|| "{\"pending\":true,\"error\":null}".to_string()),
        clients_list: Box::new(|| "[]".to_string()),
        upstreams_list: Box::new(|| "[]".to_string()),
        authority_encryption: Box::new(|| "[]".to_string()),
        jobs_list: Box::new(|| "[{\"id\":1,\"status\":\"done\"}]".to_string()),
        job_get: Box::new(|id| {
            if id == 1 {
                Ok("{\"id\":1,\"status\":\"done\"}".to_string())
            } else {
                Err("작업을 찾을 수 없습니다".to_string())
            }
        }),
        job_refresh: Box::new(|| result_resp(Ok("{\"id\":2,\"status\":\"running\"}".to_string()))),
        dhcp_leases: Box::new(|| {
            "{\"v4\":[{\"ip\":\"192.168.1.100\",\"identity\":\"id:0102\",\"mac\":\"aa:bb:cc:dd:ee:ff\",\"vendor\":null,\"hostname\":\"host1\",\"expires\":9999999999,\"remaining\":3600}],\"v6\":[]}".to_string()
        }),
        dhcp_lease_put: Box::new(|body| {
            if body.contains("\"identity\"") && body.contains("\"mac\"") && body.contains("\"ip\"")
            {
                Ok("{\"synced\":1}".to_string())
            } else {
                Err("`mac`과 `ip` 항목을 입력해야 합니다".into())
            }
        }),
        dhcp_static_list: Box::new(|| {
            "{\"available\":true,\"reservations\":[{\"identity\":\"mac:aabbccddeeff\",\"ip\":\"192.168.1.200\",\"hostname\":\"printer\"}]}".to_string()
        }),
        dhcp_static_add: Box::new(|body| {
            if body.contains("\"unsaved\"") {
                Err(ChangeError::Failed(
                    "파일에 저장하지 못했습니다".to_string(),
                ))
            } else if body.contains("\"identity\"") && body.contains("\"ip\"") {
                Ok("{\"added\":true}".to_string())
            } else {
                Err("`mac`과 `ip` 항목을 입력해야 합니다".into())
            }
        }),
        dhcp_static_remove: Box::new(|identity| {
            if identity == "mac:aabbccddeeff" {
                Ok("{\"removed\":true}".to_string())
            } else {
                Err(ChangeError::Missing(format!(
                    "고정 할당 항목을 찾을 수 없습니다: {identity}"
                )))
            }
        }),
        client_add: Box::new(|body, _| {
            if body.contains("\"name\"") {
                Ok("{\"added\":true,\"reloading\":true}".to_string())
            } else {
                Err("`name` 항목을 입력해야 합니다".to_string())
            }
        }),
        client_remove: Box::new(|name, _| {
            if name == "kid" {
                Ok("{\"removed\":true,\"reloading\":true}".to_string())
            } else {
                Err(format!("클라이언트를 찾을 수 없습니다: {name}"))
            }
        }),
        client_update: Box::new(|_, _| Ok("{\"updated\":true}".to_string())),
        client_token_issue: Box::new(|name, _| {
            if name == "kid" {
                Ok(format!(
                    "{{\"created\":true,\"name\":\"kid\",\"token\":\"{ISSUED_TOKEN}\",\"id\":\"{ISSUED_ID}\"}}"
                ))
            } else {
                Err("클라이언트를 찾을 수 없습니다".to_string())
            }
        }),
        client_token_revoke: Box::new(|id, _| {
            if id == ISSUED_ID {
                Ok("{\"removed\":1}".to_string())
            } else {
                Err("이 토큰을 나열한 클라이언트가 없습니다".to_string())
            }
        }),
        password_change: Box::new(|_, _| Ok("{\"changed\":true}".to_string())),
        user_create: Box::new(|_, _| Ok("{\"created\":true}".to_string())),
        upstream_add: Box::new(|u| {
            if u.is_empty() {
                Err("추가할 업스트림 DNS 서버 주소가 비어 있습니다".to_string())
            } else {
                Ok("{\"added\":true,\"reloading\":true}".to_string())
            }
        }),
        upstream_remove: Box::new(|_| Ok("{\"removed\":true,\"reloading\":true}".to_string())),
        explain: Box::new(|body| {
            if body.contains("\"qname\"") {
                "{\"decision\":\"block\",\"rcode\":\"NXDOMAIN\",\"filter_stage\":\"block\",\"backend\":\"forward\",\"dnssec\":false}".to_string()
            } else {
                "{\"error\":\"qname is required\"}".to_string()
            }
        }),
        cluster_status: Box::new(|| {
            crate::api::cluster_status_without_raft("standalone", "unknown", 0, None, "")
        }),
        cluster_propose: Box::new(|body| {
            if body.contains('{') {
                Ok("{\"proposed\":true,\"index\":1}".to_string())
            } else {
                Err("Raft 고가용성 기능이 설정되어 있지 않습니다".to_string())
            }
        }),
        cluster_write: Box::new(|_, _, _, dispatch| dispatch()),
        listeners_status: Box::new(|| "[]".to_string()),
        net_adapters: Box::new(|| Ok("{\"adapters\":[],\"platform\":\"test\"}".to_string())),
        firewall_set: Box::new(|_| Ok("{\"ok\":true}".to_string())),
        dns_client_set: Box::new(|_| Ok("{\"ok\":true}".to_string())),
        dns_client_restore: Box::new(|_| Ok("{\"ok\":true}".to_string())),
        // Mimics an unsupported OS, the same answer as the default callback.
        resolve_probe: Box::new(|_| Err("DNS 수신 주소가 없습니다".to_string())),
        boot_service_status: Box::new(|| {
            "{\"supported\":false,\"installed\":false,\"running\":false}".to_string()
        }),
        boot_service_set: Box::new(|_| Err("부팅 서비스 등록은 Windows에서만 됩니다".to_string())),
        update_status: Box::new(|| {
            "{\"participating\":true,\"result\":\"available\",\"new_version\":\"9.9.9\"}"
                .to_string()
        }),
        update_check: Box::new(|| Ok("{\"id\":1,\"status\":\"running\"}".to_string())),
        update_apply: Box::new(|version| {
            if version == "9.9.9" {
                Ok("{\"id\":2,\"status\":\"running\"}".to_string())
            } else {
                Err(format!("The last check found version 9.9.9, not {version}"))
            }
        }),
        update_rollback: Box::new(|| Err("There is no committed update to roll back".to_string())),
        metrics_extra: Box::new(|| {
            "onetdns_transport_errors_total{transport=\"doh\",stage=\"accept\"} 3\n".to_string()
        }),
    };
    AppState {
        stats,
        auth: Arc::new(Auth::new(
            vec![admin.to_string().into()],
            vec![readonly.to_string().into()],
        )),
        audit: AuditLog::new(100),
        controls: Arc::new(controls),
        readiness: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        proxy: Arc::new(SnapshotCell::from_pointee(ProxyPolicy::default())),
        requests: Arc::new(Budget::new(TEST_REQUEST_BYTES)),
    }
}

pub(super) fn raw_control_request(request: &[u8]) -> String {
    let st = test_state("adm", "ro");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        handle_conn(deadline_accept(&listener), &st).unwrap();
    });
    let mut client = deadline_connect(addr);
    client.write_all(request).unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let mut response = String::new();
    std::io::Read::read_to_string(&mut client, &mut response).unwrap();
    server.join().unwrap();
    response
}

pub(super) fn call(st: &AppState, m: &str, p: &str, tok: &str, body: &str) -> (u16, String) {
    let auth = if tok.is_empty() {
        String::new()
    } else {
        format!("Bearer {tok}")
    };
    let answer = route(m, p, &auth, "", body, &Caller::direct(None), st);
    (
        status_code(answer.status),
        String::from_utf8(answer.body.into_owned()).expect("텍스트 응답"),
    )
}

pub(super) fn test_certificate() -> Arc<onetdns_tls::ServerConfig> {
    let ck = rcgen::generate_simple_self_signed(vec!["admin.example.com".to_string()]).unwrap();
    Arc::new(
        onetdns_tls::ServerConfig::from_pkcs8(
            ck.cert.der().as_ref().to_vec(),
            &ck.key_pair.serialize_der(),
        )
        .unwrap(),
    )
}

pub(super) fn https_client() -> onetdns_tls::ClientConfig {
    onetdns_tls::ClientConfig {
        server_name: "admin.example.com".to_string(),
        verify_name: true,
        roots: None,
        insecure_verifier: Some(
            onetdns_tls::InsecureVerifier::dangerously_disable_certificate_verification(),
        ),
        ..Default::default()
    }
}

/// Trusts 127.0.0.1 as the proxy and serves https://admin.example.com.
pub(super) fn proxied_policy() -> ProxyPolicy {
    ProxyPolicy {
        trusted: vec!["127.0.0.1/32".parse().unwrap()],
        origins: vec![HttpsOrigin::parse("https://admin.example.com").unwrap()],
        allow: Vec::new(),
    }
}

/// Over a real connection from 127.0.0.1.
pub(super) fn exchange(st: &AppState, request: &str) -> String {
    String::from_utf8(exchange_bytes(st, request)).expect("텍스트 응답")
}

pub(super) fn exchange_bytes(st: &AppState, request: &str) -> Vec<u8> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::scope(|scope| {
        scope.spawn(|| handle_conn(deadline_accept(&listener), st).unwrap());
        let mut client = deadline_connect(addr);
        client.write_all(request.as_bytes()).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let mut response = Vec::new();
        std::io::Read::read_to_end(&mut client, &mut response).unwrap();
        response
    })
}

/// KDF slots are process-wide and shared with other tests that check passwords during the same
/// run, so a single attempt would measure contention, not the code under test.
pub(super) fn eventually<T>(mut attempt: impl FnMut() -> Result<T, Refusal>) -> Result<T, Refusal> {
    loop {
        match attempt() {
            Err(Refusal::Busy) => std::thread::yield_now(),
            result => return result,
        }
    }
}

/// From loopback, as the dashboard on this computer signs in.
pub(super) fn login_eventually(
    auth: &Auth,
    name: &str,
    password: &str,
) -> Result<(String, Role, String), Refusal> {
    eventually(|| auth.login("local", name, password))
}

pub(super) fn hash_eventually(password: &str) -> String {
    loop {
        match crate::password::hash_password(password) {
            Err(crate::password::PasswordError::Busy) => std::thread::yield_now(),
            result => return result.expect("A test password satisfies the length rule"),
        }
    }
}

/// Waits between tries, since each one leaves a local port in TIME_WAIT.
pub(super) fn exchange_eventually(st: &AppState, request: &str) -> String {
    loop {
        let response = exchange(st, request);
        if !response.starts_with("HTTP/1.1 503") {
            return response;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Every file of the api module, with LF line ends.
pub(super) fn production_source() -> String {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files: Vec<_> = std::fs::read_dir(src.join("api"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
        .collect();
    files.push(src.join("api.rs"));
    files.sort();
    files
        .iter()
        .map(|path| std::fs::read_to_string(path).unwrap().replace("\r\n", "\n"))
        .collect::<Vec<_>>()
        .join("\n")
}

pub(super) fn control_error_count(stage: &str) -> u64 {
    CONTROL_ERROR_COUNTS
        .get_or_init(Mutex::default)
        .lock_recover()
        .get(stage)
        .copied()
        .unwrap_or(0)
}
