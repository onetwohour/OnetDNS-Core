use super::*;

#[test]
fn mode_parse() {
    assert_eq!(RevocationMode::parse("ocsp"), RevocationMode::Ocsp);
    assert_eq!(RevocationMode::parse("CRL"), RevocationMode::Crl);
    assert_eq!(RevocationMode::parse("auto"), RevocationMode::Auto);
    assert_eq!(RevocationMode::parse("off"), RevocationMode::Off);
    assert_eq!(RevocationMode::parse("garbage"), RevocationMode::Off);
}

#[test]
fn off_mode_passes() {
    let c = RevocationChecker::new(RevocationMode::Off, false, Duration::from_secs(1));
    assert_eq!(c.check_chain(&[]).unwrap(), RevocationStatus::Good);
}

#[test]
/// A leaf trusted through a certificate pin has no issuer in the path.
fn missing_issuer_softfails_or_hardfails() {
    let (certs, _key) = onetdns_transport::self_signed_material("leaf.test").unwrap();
    let leaf = X509::parse(&certs[0]).unwrap();
    let soft = RevocationChecker::new(RevocationMode::Ocsp, true, Duration::from_secs(1));
    assert_eq!(
        soft.check_chain(std::slice::from_ref(&leaf)).unwrap(),
        RevocationStatus::Unknown
    );
    let hard = RevocationChecker::new(RevocationMode::Ocsp, false, Duration::from_secs(1));
    assert!(hard.check_chain(std::slice::from_ref(&leaf)).is_err());
}

fn urls(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| name.to_string()).collect()
}

#[test]
fn later_urls_are_tried_until_a_definitive_answer() {
    let answers = |url: &str| match url {
        "down" => None,
        "unsure" => Some(RevocationStatus::Unknown),
        "revoked" => Some(RevocationStatus::Revoked),
        _ => Some(RevocationStatus::Good),
    };
    let mut asked = Vec::new();
    let status = first_definitive(
        &urls(&["down", "unsure", "revoked", "good"]),
        Duration::from_secs(5),
        |url, _| {
            asked.push(url.to_string());
            answers(url)
        },
    );
    assert_eq!(status, Some(RevocationStatus::Revoked));
    assert_eq!(
        asked,
        ["down", "unsure", "revoked"],
        "확정 답 뒤로는 묻지 않아야 한다"
    );

    let mut asked = Vec::new();
    let status = first_definitive(
        &urls(&["good", "revoked"]),
        Duration::from_secs(5),
        |url, _| {
            asked.push(url.to_string());
            answers(url)
        },
    );
    assert_eq!(status, Some(RevocationStatus::Good));
    assert_eq!(asked, ["good"]);
}

#[test]
fn no_definitive_answer_reports_unknown_only_if_a_server_answered() {
    let none = first_definitive(&urls(&["a", "b"]), Duration::from_secs(5), |_, _| None);
    assert_eq!(none, None);

    let unknown = first_definitive(&urls(&["a", "b"]), Duration::from_secs(5), |url, _| {
        (url == "a").then_some(RevocationStatus::Unknown)
    });
    assert_eq!(unknown, Some(RevocationStatus::Unknown));

    assert_eq!(
        first_definitive(&[], Duration::from_secs(5), |_, _| None),
        None
    );
}

#[test]
fn urls_share_one_budget() {
    let budget = Duration::from_millis(400);
    let mut given = Vec::new();
    first_definitive(&urls(&["slow", "next"]), budget, |url, remaining| {
        given.push(remaining);
        if url == "slow" {
            std::thread::sleep(Duration::from_millis(100));
        }
        None
    });
    assert_eq!(given.len(), 2);
    assert!(given[0] <= budget);
    assert!(
        given[1] <= budget - Duration::from_millis(100),
        "앞 주소가 쓴 시간을 빼고 넘겨야 한다: {given:?}"
    );

    let mut asked = Vec::new();
    first_definitive(
        &urls(&["hang", "never"]),
        Duration::from_millis(30),
        |url, _| {
            asked.push(url.to_string());
            std::thread::sleep(Duration::from_millis(60));
            None
        },
    );
    assert_eq!(
        asked,
        ["hang"],
        "예산을 다 쓰면 다음 주소를 시도하지 않아야 한다"
    );
}

#[test]
fn pem_chain_decodes_multiple() {
    let (cert_pem, _key_pem) = onetdns_transport::generate_self_signed_pem("a.test").unwrap();
    let two = format!("{cert_pem}\n{cert_pem}");
    assert_eq!(pem_chain_to_ders(&two).len(), 2);
}
