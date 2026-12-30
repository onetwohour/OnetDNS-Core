use super::*;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use onetdns_core::test_sockets::deadline_accept;

/// The endpoint name is never looked up through the operating system, which may be this
/// server.
#[test]
fn hostname_requires_explicit_bootstrap_address() {
    let (_, ca_der) = self_signed("etcd.test");
    let error = EtcdZoneSource::with_default_prefix("https://etcd.test:2379")
        .with_tls(TrustStore::from_ders([ca_der.as_slice()]))
        .poll()
        .err()
        .expect("이름으로 적은 etcd 에 접속 주소 없이 연결했습니다");
    assert!(error.contains("separate DNS server"), "{error}");
}

/// Connects to the resolved address but keeps the name for the Host header and certificate
/// check. The name is resolved at each read, so a lookup that fails fails that read alone.
#[test]
fn bootstrap_address_preserves_hostname_authority() {
    let (server_config, ca_der) = self_signed("etcd.test");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        let mut conn = onetdns_tls::server_handshake(&mut stream, &server_config).unwrap();
        let request = conn.read_app(&mut stream).unwrap();
        let body = "{\"kvs\":[],\"count\":\"0\"}";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        conn.write_app(&mut stream, response.as_bytes()).unwrap();
        let _ = conn.send_close_notify(&mut stream);
        String::from_utf8(request).unwrap()
    });

    let lookups = Arc::new(AtomicU64::new(0));
    let mut source = EtcdZoneSource::with_default_prefix(format!("https://etcd.test:{port}"))
        .with_tls(TrustStore::from_ders([ca_der.as_slice()]))
        .with_resolver({
            let lookups = lookups.clone();
            Arc::new(move |_, _| match lookups.fetch_add(1, Ordering::SeqCst) {
                0 => Err("시험용 조회 실패".to_string()),
                _ => Ok(vec![Ipv4Addr::LOCALHOST.into()]),
            })
        });
    let failed = source.poll().err().expect("조회에 실패하고도 읽었습니다");
    assert!(failed.contains("시험용 조회 실패"), "{failed}");
    let store = source
        .poll()
        .expect("접속 주소로 연결하고 인증서는 이름으로 확인해야 합니다");
    assert_eq!(store.unwrap().len(), 0);
    let request = server.join().unwrap();
    assert!(
        request.contains(&format!("Host: etcd.test:{port}\r\n")),
        "{request}"
    );
}

#[test]
fn endpoint_parser_handles_ipv6_and_refuses_paths() {
    let https = endpoint_parts("https://[::1]:1234/").unwrap();
    assert_eq!(https.host, "::1");
    assert_eq!(https.authority, "[::1]:1234");
    assert!(https.https);

    let http = endpoint_parts("http://127.0.0.1").unwrap();
    assert_eq!(http.host, "127.0.0.1");
    assert!(!http.https);
    assert!(endpoint_parts("http://host:0").is_err());
    assert!(endpoint_parts("http://host/path").is_err());
}

/// What an etcd for range queries answers, and whether each query so far asked for keys alone.
#[derive(Default)]
struct FakeEtcd {
    /// Origin, value and the revision it was set at.
    zones: Vec<(&'static str, Vec<u8>, u64)>,
    asked: Vec<bool>,
}

impl FakeEtcd {
    fn answer(&mut self, keys_only: bool) -> String {
        self.asked.push(keys_only);
        let entries: Vec<String> = self
            .zones
            .iter()
            .map(|(origin, value, revision)| {
                let key = b64(format!("/onetdns/zones/{origin}").as_bytes());
                let value = if keys_only || value.is_empty() {
                    String::new()
                } else {
                    format!("\"value\":\"{}\",", b64(value))
                };
                format!("{{\"key\":\"{key}\",{value}\"mod_revision\":\"{revision}\"}}")
            })
            .collect();
        format!(
            "{{\"header\":{{\"cluster_id\":\"7\"}},\"kvs\":[{}],\"count\":\"{}\"}}",
            entries.join(","),
            entries.len()
        )
    }
}

fn fake_etcd(zones: Vec<(&'static str, Vec<u8>, u64)>) -> (String, Arc<Mutex<FakeEtcd>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let etcd = Arc::new(Mutex::new(FakeEtcd {
        zones,
        asked: Vec::new(),
    }));
    let served = etcd.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut buf = [0u8; 8192];
            let mut got = Vec::new();

            loop {
                match s.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        got.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&got);
                        if let Some((head, body)) = text.split_once("\r\n\r\n") {
                            let cl: usize = head
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse().ok())?
                                })
                                .unwrap_or(0);
                            if body.len() >= cl {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            let request = String::from_utf8_lossy(&got);
            let keys_only = request.contains("\"keys_only\":true");
            let body = served.lock().unwrap().answer(keys_only);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    (format!("http://{addr}"), etcd)
}

/// A server certificate for `name`, and the DER to trust it by.
fn self_signed(name: &str) -> (onetdns_tls::ServerConfig, Vec<u8>) {
    use p256::pkcs8::DecodePrivateKey;

    let ck = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    let cert_der = ck.cert.der().as_ref().to_vec();
    let key_der = ck.key_pair.serialize_der();
    let signing = p256::ecdsa::SigningKey::from(p256::SecretKey::from_pkcs8_der(&key_der).unwrap());
    let config = onetdns_tls::ServerConfig {
        cert_chain: vec![cert_der.clone()],
        sign_scheme: 0x0403,
        sign: std::sync::Arc::new(move |content: &[u8]| {
            use p256::ecdsa::{signature::Signer, Signature};
            let sig: Signature = signing.sign(content);
            sig.to_der().as_bytes().to_vec()
        }),
        alpn: vec![],
        client_ca: None,
        resumption: None,
        key_exchange: Default::default(),
    };
    (config, cert_der)
}

/// etcd over TLS requiring authentication: issues `tok-<generation>` and rejects requests
/// without the current token, so raising the returned generation expires the issued one. Also
/// returns the endpoint, the request heads it saw, and the DER to trust.
fn fake_etcd_auth(
    zones: Vec<(&'static str, String)>,
) -> (String, Arc<Mutex<Vec<String>>>, Vec<u8>, Arc<AtomicU64>) {
    let (server_config, ca_der) = self_signed("localhost");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let observed: Arc<Mutex<Vec<String>>> = Arc::default();
    let obs2 = observed.clone();
    let generation = Arc::new(AtomicU64::new(1));
    let current_generation = generation.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let Ok(mut conn) = onetdns_tls::server_handshake(&mut s, &server_config) else {
                continue;
            };
            let mut got = Vec::new();
            loop {
                match conn.read_app(&mut s) {
                    Ok(data) if !data.is_empty() => {
                        got.extend_from_slice(&data);
                        let text = String::from_utf8_lossy(&got);
                        if let Some((head, body)) = text.split_once("\r\n\r\n") {
                            let cl: usize = head
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse().ok())?
                                })
                                .unwrap_or(0);
                            if body.len() >= cl {
                                break;
                            }
                        }
                    }
                    _ => break,
                }
            }
            let req = String::from_utf8_lossy(&got).to_string();
            let head = req.split("\r\n\r\n").next().unwrap_or("").to_string();
            obs2.lock().unwrap().push(head.clone());
            let path = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("");
            let token = format!("tok-{}", current_generation.load(Ordering::SeqCst));
            let body = if path == AUTHENTICATE {
                format!("{{\"token\":\"{token}\"}}")
            } else if !head
                .lines()
                .any(|line| line == format!("Authorization: {token}"))
            {
                let b = "{\"error\":\"unauthenticated\"}";
                let resp = format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                    b.len()
                );
                let _ = conn.write_app(&mut s, resp.as_bytes());
                continue;
            } else {
                let keys_only = req.contains("\"keys_only\":true");
                let r = 1;
                let kvs: Vec<String> = zones
                    .iter()
                    .map(|(origin, text)| {
                        let key = b64(format!("/onetdns/zones/{origin}").as_bytes());
                        if keys_only {
                            format!("{{\"key\":\"{key}\",\"mod_revision\":\"{r}\"}}")
                        } else {
                            format!(
                                "{{\"key\":\"{key}\",\"value\":\"{}\",\"mod_revision\":\"{r}\"}}",
                                b64(text.as_bytes())
                            )
                        }
                    })
                    .collect();
                format!(
                    "{{\"kvs\":[{}],\"count\":\"{}\"}}",
                    kvs.join(","),
                    zones.len()
                )
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = conn.write_app(&mut s, resp.as_bytes());
        }
    });
    (
        format!("https://localhost:{port}"),
        observed,
        ca_der,
        generation,
    )
}

fn zone_text(origin: &str) -> String {
    format!(
        "$ORIGIN {origin}.\n$TTL 300\n@ IN SOA ns1 admin 3 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.1\n"
    )
}

#[test]
fn only_a_changed_revision_fetches_the_values_again() {
    let (a, b) = (zone_text("a.test"), zone_text("b.test"));
    let (endpoint, etcd) = fake_etcd(vec![
        ("a.test", a.into_bytes(), 1),
        ("b.test", b.clone().into_bytes(), 2),
    ]);
    let mut source = EtcdZoneSource::with_default_prefix(endpoint);
    let asked = || std::mem::take(&mut etcd.lock().unwrap().asked);
    let zone = |store: &ZoneStore, origin: &str| {
        let origin = crate::Name::from_str(origin).unwrap();
        store.zone_exact(&origin).cloned()
    };
    let first = source.poll().unwrap().unwrap();
    assert_eq!(first.len(), 2);
    assert_eq!(asked(), [false]);
    assert!(source.poll().unwrap().is_none());
    assert_eq!(asked(), [true], "바뀐 키가 없는데 값을 다시 받았습니다");

    let edited = b.replace("10.0.0.1", "10.0.0.2").into_bytes();
    etcd.lock().unwrap().zones[1] = ("b.test", edited, 3);
    let second = source.poll().unwrap().expect("바뀐 값을 놓쳤습니다");
    assert_eq!(asked(), [true, false]);
    let (old, new) = (zone(&first, "a.test"), zone(&second, "a.test"));
    assert!(
        old.unwrap().same_build(&new.unwrap()),
        "값이 그대로인 영역을 다시 파싱했습니다"
    );

    etcd.lock().unwrap().zones.remove(0);
    let third = source.poll().unwrap().expect("지운 키를 놓쳤습니다");
    assert!(zone(&third, "a.test").is_none() && third.len() == 1);
}

#[test]
/// Left out, a zone whose value cannot be read would seem to have been deleted.
fn a_value_that_cannot_be_read_fails_the_read() {
    let text = zone_text("a.test");
    let (endpoint, etcd) = fake_etcd(vec![("a.test", text.clone().into_bytes(), 1)]);
    let mut source = EtcdZoneSource::with_default_prefix(endpoint);
    source.poll().unwrap().unwrap();
    for unreadable in [&[][..], &[b'x', 0xe9], b"not a zone"] {
        etcd.lock().unwrap().zones[0] = ("a.test", unreadable.to_vec(), 2);
        let error = source.poll().err().expect("읽지 못할 값을 받았습니다");
        assert!(error.contains("a.test"), "{error}");
    }

    // A cluster built anew, whose key happens to have the revision the old one had.
    let rebuilt = text.replace("10.0.0.1", "10.0.0.2").into_bytes();
    etcd.lock().unwrap().zones[0] = ("a.test", rebuilt, 1);
    assert!(
        source.poll().unwrap().is_some(),
        "실패한 뒤에 같은 리비전의 다른 값을 그대로로 봤습니다"
    );
}

#[test]
/// The answer is read up to the budget of a source; parsing it must not stop shorter.
fn a_range_answer_over_a_mebibyte_loads() {
    let mut text = zone_text("etcd-big.test");
    for index in 0..6_000 {
        text.push_str(&format!("t{index} IN TXT \"{}\"\n", "x".repeat(200)));
    }
    let (endpoint, _) = fake_etcd(vec![("etcd-big.test", text.into_bytes(), 1)]);
    let store = EtcdZoneSource::with_default_prefix(endpoint)
        .poll()
        .expect("1 MiB 를 넘는 etcd 응답을 읽지 못했습니다");
    assert_eq!(store.unwrap().len(), 1);
}

#[test]
fn rejects_https_without_trust_store() {
    let mut src = EtcdZoneSource::with_default_prefix("https://127.0.0.1:2379");
    let err = match src.poll() {
        Err(e) => e,
        Ok(_) => panic!("신뢰 스토어 없는 https는 거부되어야"),
    };
    assert!(err.contains("needs a CA"), "{err}");
}

/// Gets a token, reuses it, and signs in again when it is rejected.
#[test]
fn auth_token_flow() {
    let (endpoint, observed, ca_der, generation) =
        fake_etcd_auth(vec![("auth.test", zone_text("auth.test"))]);
    let password = onetdns_core::SecretString::from("pw");
    let password_ptr = password.as_ptr();
    let mut src = EtcdZoneSource::with_default_prefix(endpoint)
        .with_tls(TrustStore::from_ders([ca_der.as_slice()]))
        .with_auth("root", password);
    assert_eq!(src.creds.as_ref().unwrap().1.as_ptr(), password_ptr);
    let store = src.poll().expect("인증 후 로드").unwrap();
    assert_eq!(store.len(), 1);
    assert_eq!(
        format!("{:?}", src.token.as_ref().expect("발급 토큰")),
        "<redacted>"
    );

    generation.store(2, Ordering::SeqCst);
    let changed = src
        .poll()
        .expect("거절당한 토큰을 버리고 다시 로그인해야 합니다");
    assert!(changed.is_none());

    let seen: Vec<(String, Option<String>)> = observed
        .lock()
        .unwrap()
        .iter()
        .map(|head| {
            let path = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1));
            let token = head.lines().find_map(|l| l.strip_prefix("Authorization: "));
            (path.unwrap_or("").to_string(), token.map(str::to_string))
        })
        .collect();
    let range = |token: &str| ("/v3/kv/range".to_string(), Some(token.to_string()));
    let sign_in = (AUTHENTICATE.to_string(), None);
    assert_eq!(
        seen,
        [
            sign_in.clone(),
            range("tok-1"),
            range("tok-1"),
            sign_in,
            range("tok-2"),
        ]
    );
}

#[test]
fn plain_http_reaches_only_loopback_and_never_carries_credentials() {
    for endpoint in [
        "http://127.0.0.1:2379",
        "http://localhost:2379",
        "http://[::1]:2379",
        "https://etcd.example:2379",
    ] {
        assert!(
            EtcdZoneSource::with_default_prefix(endpoint)
                .check()
                .is_ok(),
            "{endpoint} was refused"
        );
    }
    for endpoint in ["http://192.0.2.10:2379", "http://etcd.example:2379"] {
        assert!(
            EtcdZoneSource::with_default_prefix(endpoint)
                .check()
                .is_err(),
            "{endpoint} was accepted for plain http"
        );
    }
    assert!(
        EtcdZoneSource::with_default_prefix("https://etcd.example:2379")
            .with_auth("root", "pw")
            .check()
            .is_ok()
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let mut src = EtcdZoneSource::with_default_prefix(endpoint).with_auth("root", "pw");
    let error = src.poll().err().expect("credentials over http were used");
    assert!(error.contains("https://"), "{error}");
    assert!(
        listener.accept().is_err(),
        "the client connected to send the password over plain http"
    );
}

/// `check` judged the endpoint, not where a redirect leads.
#[test]
fn a_redirect_is_an_error() {
    let elsewhere = TcpListener::bind("127.0.0.1:0").unwrap();
    elsewhere.set_nonblocking(true).unwrap();
    let target = format!("http://{}/v3/kv/range", elsewhere.local_addr().unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0u8; 1024];
        let _ = stream.read(&mut request);
        let response = format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {target}\r\nContent-Length: 0\r\n\r\n"
        );
        let _ = stream.write_all(response.as_bytes());
    });

    let error = EtcdZoneSource::with_default_prefix(endpoint)
        .poll()
        .err()
        .expect("리디렉트를 따라가 영역을 읽었습니다");
    assert!(error.contains("307"), "{error}");
    assert!(
        elsewhere.accept().is_err(),
        "리디렉트한 주소로 연결했습니다"
    );
}

/// Go's HTTP server sends a body of unknown length in chunks, and ends the session with
/// close_notify after either framing.
#[test]
fn https_etcd_self_tls() {
    use onetdns_tls::server_handshake;

    let content_length = |body: &str| {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let chunked = |body: &str| {
        let (head, tail) = body.split_at(body.len() / 2);
        format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{head}\r\n{:x}\r\n{tail}\r\n0\r\n\r\n",
            head.len(),
            tail.len()
        )
    };
    for frame in [content_length as fn(&str) -> String, chunked] {
        let (scfg, ca_der) = self_signed("localhost");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let body = format!(
            "{{\"kvs\":[{{\"key\":\"{}\",\"value\":\"{}\",\"mod_revision\":\"1\"}}],\"count\":\"1\"}}",
            b64(b"/onetdns/zones/tls.test"),
            b64(zone_text("tls.test").as_bytes())
        );
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                if let Ok(mut conn) = server_handshake(&mut s, &scfg) {
                    let _ = conn.read_app(&mut s);
                    let _ = conn.write_app(&mut s, frame(&body).as_bytes());
                    let _ = conn.send_close_notify(&mut s);
                }
            }
        });

        let endpoint = format!("https://localhost:{port}");
        let mut src = EtcdZoneSource::with_default_prefix(endpoint)
            .with_tls(TrustStore::from_ders([ca_der.as_slice()]));
        let store = src.poll().expect("HTTPS etcd 로드").unwrap();
        assert_eq!(store.len(), 1);
        assert!(store
            .zones()
            .any(|z| z.origin().to_ascii_lower() == "tls.test"));
    }
}

#[test]
fn b64_roundtrip_and_prefix_end() {
    assert_eq!(b64(b"abc"), "YWJj");
    assert_eq!(b64_decode("YWJj").unwrap(), b"abc");
    assert_eq!(
        b64_decode(&b64(b"/onetdns/zones/x.test")).unwrap(),
        b"/onetdns/zones/x.test"
    );
    assert_eq!(prefix_end(b"/a/"), b"/a0".to_vec());
    assert_eq!(prefix_end(&[0x2f, 0xff]), vec![0x30]);
    assert_eq!(prefix_end(&[0xff, 0xff]), vec![0]);
}
