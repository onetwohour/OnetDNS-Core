use super::*;

#[test]
fn b64url_no_padding() {
    assert_eq!(b64url(b"abc"), "YWJj");
    assert_eq!(b64url(b"a"), "YQ");
    assert_eq!(b64url(b"ab"), "YWI");

    assert_eq!(b64url(&[0xfb, 0xff]), "-_8");
}

#[test]
fn jwk_is_canonical_and_thumbprint_stable() {
    let k = AccountKey::generate();
    let jwk = k.jwk_json();

    assert!(jwk.starts_with("{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\""));
    assert!(jwk.contains("\",\"y\":\""));

    assert_eq!(k.thumbprint(), k.thumbprint());
    assert!(!k.thumbprint().contains('='));
}

#[test]
fn key_authorization_and_dns01() {
    let k = AccountKey::generate();
    let ka = k.key_authorization("tok123");
    assert!(ka.starts_with("tok123."));
    assert_eq!(ka, format!("tok123.{}", k.thumbprint()));

    let d = k.dns01_value("tok123");
    assert_eq!(d.len(), 43);
}

#[test]
fn dns01_challenge_can_be_removed() {
    set_dns01("_Acme-Challenge.Example.", "proof");
    assert_eq!(
        dns01_txt("_acme-challenge.example"),
        Some("proof".to_string())
    );
    clear_dns01("_ACME-CHALLENGE.EXAMPLE.");
    assert_eq!(dns01_txt("_acme-challenge.example"), None);
}

#[test]
fn a_failed_authorization_reports_the_ca_reason() {
    let body = r#"{"identifier":{"type":"dns","value":"dns.example"},"status":"invalid","challenges":[{"type":"dns-01","url":"https://ca.example/chall/1","status":"invalid","error":{"type":"urn:ietf:params:acme:error:unauthorized","detail":"No TXT record found at _acme-challenge.dns.example","status":403},"token":"t"}]}"#;
    let authz = json::parse(body).unwrap();
    assert_eq!(
        authz_failure(&authz),
        "The CA could not validate dns.example: No TXT record found at _acme-challenge.dns.example"
    );
}

#[test]
fn account_key_pem_roundtrip() {
    let k = AccountKey::generate();
    let pem = k.to_pkcs8_pem();
    assert!(pem.contains("BEGIN PRIVATE KEY"));
    let k2 = AccountKey::from_pkcs8_pem(&pem).unwrap();

    assert_eq!(k.thumbprint(), k2.thumbprint());
}

#[test]
fn jws_structure_and_signature_verifies() {
    let k = AccountKey::generate();
    let jws = k.jws("https://acme.test/x", "{\"a\":1}", "nonce123", None);
    let j = json::parse(&jws).unwrap();
    let protected = j.get("protected").and_then(|v| v.as_str()).unwrap();
    let payload = j.get("payload").and_then(|v| v.as_str()).unwrap();
    let sig = j.get("signature").and_then(|v| v.as_str()).unwrap();

    use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
    let vk: VerifyingKey = *k.signing.verifying_key();
    let signing_input = format!("{protected}.{payload}");
    let sig_bytes = b64_decode(&sig.replace('-', "+").replace('_', "/")).unwrap();
    let signature = Signature::from_slice(sig_bytes.as_slice()).unwrap();
    assert!(vk.verify(signing_input.as_bytes(), &signature).is_ok());

    let mut hdr_bytes = b64_decode(protected).unwrap();
    let hdr = String::from_utf8(std::mem::take(&mut *hdr_bytes)).unwrap();
    assert!(hdr.contains("\"alg\":\"ES256\"") && hdr.contains("\"jwk\""));
}

#[test]
fn csr_has_spki_and_san() {
    let k = AccountKey::generate();
    let domains = vec!["a.test".to_string(), "b.test".to_string()];
    let csr = build_csr(&domains, &k);
    assert_eq!(csr[0], 0x30);

    assert!(csr.windows(6).any(|w| w == b"a.test"));
    assert!(csr.windows(6).any(|w| w == b"b.test"));
}

type Seen = Arc<Mutex<Vec<(String, String)>>>;

fn reply(status: &str, headers: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\nReplay-Nonce: \
         next\r\n{headers}\r\n{body}",
        body.len()
    )
}

fn signed_nonce(body: &[u8]) -> Option<String> {
    let jws = json::parse(std::str::from_utf8(body).ok()?).ok()?;
    let protected = b64_decode(jws.get("protected")?.as_str()?)?;
    let header = json::parse(std::str::from_utf8(&protected).ok()?).ok()?;
    Some(header.get("nonce")?.as_str()?.to_string())
}

fn fake_ca(
    requests: usize,
    answer: impl Fn(usize) -> String + Send + 'static,
) -> (AcmeClient, String, Seen) {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let directory = format!(
        "{{\"newNonce\":\"{base}/nonce\",\"newAccount\":\"{base}/account\",\"newOrder\":\"{base}/order\"}}"
    );
    let seen = Seen::default();
    let log = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().take(requests) {
            let mut reader = BufReader::new(stream.unwrap());
            let mut head = String::new();
            reader.read_line(&mut head).unwrap();
            let path = head.split(' ').nth(1).unwrap().to_string();
            let mut length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                match line.split_once(':') {
                    Some((name, value)) if name.eq_ignore_ascii_case("content-length") => {
                        length = value.trim().parse().unwrap();
                    }
                    Some(_) => {}
                    None => break,
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let response = match path.as_str() {
                "/directory" => reply("200 OK", "", &directory),
                "/nonce" => reply("200 OK", "", ""),
                _ => {
                    let mut log = log.lock().unwrap();
                    log.push((path, signed_nonce(&body).unwrap()));
                    answer(log.len())
                }
            };
            reader.get_mut().write_all(response.as_bytes()).unwrap();
        }
    });
    let resolver: onetdns_http::HostResolver = Arc::new(|_, _| Ok(Vec::new()));
    let url = format!("{base}/directory");
    let key = AccountKey::generate();
    let timeout = Duration::from_secs(5);
    let client = AcmeClient::new(key, &url, timeout, resolver, Arc::default()).unwrap();
    (client, base, seen)
}

const BAD_NONCE: &str = "{\"type\":\"urn:ietf:params:acme:error:badNonce\",\"detail\":\"stale\"}";

#[test]
fn a_refused_nonce_is_replaced_by_the_one_the_refusal_carries() {
    let (mut client, _, seen) = fake_ca(4, |count| match count {
        1 => reply("400 Bad Request", "", BAD_NONCE).replace("next", "carried"),
        _ => reply(
            "201 Created",
            "Location: http://acme.test/account/1\r\n",
            "{}",
        ),
    });
    let account = client.register_account(None).unwrap();
    assert_eq!(account, "http://acme.test/account/1");
    let nonces: Vec<String> = seen.lock().unwrap().iter().map(|s| s.1.clone()).collect();
    assert_eq!(nonces, ["next", "carried"]);
}

#[test]
fn a_nonce_refused_twice_fails_with_the_ca_reason() {
    let (mut client, _, seen) = fake_ca(4, |_| reply("400 Bad Request", "", BAD_NONCE));
    let error = client.register_account(None).unwrap_err();
    assert!(
        error.contains("HTTP 400") && error.ends_with("stale"),
        "{error}"
    );
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[test]
fn a_refused_read_fails_at_once_with_the_ca_reason() {
    let unauthorized =
        "{\"type\":\"urn:ietf:params:acme:error:unauthorized\",\"detail\":\"not yours\"}";
    let (mut client, base, seen) = fake_ca(3, move |_| reply("403 Forbidden", "", unauthorized));
    let error = client.poll_authz(&format!("{base}/authz")).unwrap_err();
    assert!(
        error.contains("HTTP 403") && error.ends_with("not yours"),
        "{error}"
    );
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn polling_waits_as_long_as_the_ca_asks() {
    let (mut client, base, seen) = fake_ca(4, |count| match count {
        1 => reply("200 OK", "Retry-After: 1\r\n", "{\"status\":\"pending\"}"),
        _ => reply("200 OK", "", "{\"status\":\"valid\"}"),
    });
    let started = std::time::Instant::now();
    client.poll_authz(&format!("{base}/authz")).unwrap();
    assert!(started.elapsed() >= Duration::from_secs(1));
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[test]
fn an_authorization_without_a_status_is_a_failure() {
    let (mut client, base, _) = fake_ca(3, |_| reply("200 OK", "", "{}"));
    let error = client.poll_authz(&format!("{base}/authz")).unwrap_err();
    assert!(error.starts_with("The CA could not validate"), "{error}");
}

#[test]
fn a_valid_authorization_is_not_validated_again() {
    let valid = "{\"status\":\"valid\",\"identifier\":{\"type\":\"dns\",\"value\":\"a.test\"}}";
    let (mut client, base, seen) = fake_ca(3, move |_| reply("200 OK", "", valid));
    let provision = Provision::Dns01(&|_, _| panic!("검증이 끝난 이름에 답을 걸었습니다"));
    client
        .do_authz(&format!("{base}/authz"), &provision)
        .unwrap();
    assert_eq!(seen.lock().unwrap().len(), 1);
}
