use super::*;

#[test]
fn integers_are_encoded_at_minimum_length() {
    assert_eq!(der_positive_integer(&[0x7f]), vec![0x02, 0x01, 0x7f]);
    assert_eq!(
        der_positive_integer(&[0x80]),
        vec![0x02, 0x02, 0x00, 0x80],
        "최상위 비트가 서면 0을 붙여 양수로 만든다"
    );
    assert_eq!(
        der_positive_integer(&[0x00, 0x7f]),
        vec![0x02, 0x01, 0x7f],
        "잉여 0은 걷어낸다"
    );
    assert_eq!(
        der_positive_integer(&[0x00, 0x80]),
        vec![0x02, 0x02, 0x00, 0x80],
        "걷어낸 뒤 다시 필요하면 하나만 붙인다"
    );
    assert_eq!(der_positive_integer(&[]), vec![0x02, 0x01, 0x00]);
    assert_eq!(der_positive_integer(&[0x00, 0x00]), vec![0x02, 0x01, 0x00]);
}

#[test]
/// Generates several certificates so both top-bit cases occur. This side's parser and GnuTLS
/// accept redundant padding, so only this test catches it.
fn every_generated_serial_is_minimal_der() {
    let mut saw_high_bit = false;
    let mut saw_low_bit = false;
    for _ in 0..64 {
        let (certs, _key) = self_signed_material("serial.example.test").unwrap();
        let content = first_serial_content(&certs[0]);
        assert!(!content.is_empty(), "일련번호가 비었습니다");
        assert!(
            content[0] & 0x80 == 0,
            "일련번호가 음수로 읽힙니다: {content:02x?}"
        );
        if content[0] == 0x00 {
            saw_high_bit = true;
            assert!(
                content.len() >= 2 && content[1] & 0x80 != 0,
                "잉여 padding입니다: {content:02x?}"
            );
        } else {
            saw_low_bit = true;
        }
    }
    assert!(saw_high_bit && saw_low_bit, "난수가 한쪽으로만 나왔습니다");
}

/// The serial's content bytes. Only short-form lengths occur here.
fn first_serial_content(der: &[u8]) -> Vec<u8> {
    let mut i = 0usize;
    // Certificate, then TBSCertificate.
    for _ in 0..2 {
        assert_eq!(der[i], 0x30, "SEQUENCE를 기대했습니다");
        i += 1;
        i += if der[i] & 0x80 == 0 {
            1
        } else {
            1 + (der[i] & 0x7f) as usize
        };
    }
    if der[i] == 0xa0 {
        let len = der[i + 1] as usize;
        i += 2 + len;
    }
    assert_eq!(der[i], 0x02, "일련번호 INTEGER를 기대했습니다");
    let len = der[i + 1] as usize;
    der[i + 2..i + 2 + len].to_vec()
}

#[test]
fn self_signed_parses_with_onetdns_tls() {
    let (certs, key) = self_signed_material("dns.example.test").unwrap();
    assert_eq!(certs.len(), 1);

    let x = onetdns_tls::X509::parse(&certs[0]).expect("X.509 파싱");
    assert!(x.matches_hostname("dns.example.test"), "SAN dNSName 매칭");

    assert!(onetdns_tls::ServerConfig::from_pkcs8(certs[0].clone(), &key).is_some());
}

#[test]
fn self_signed_meets_apple_server_certificate_rules() {
    let (certs, _key) = self_signed_material("dns.example.test").unwrap();
    let x = onetdns_tls::X509::parse(&certs[0]).unwrap();
    assert_eq!(x.eku_server_auth, Some(true), "serverAuth EKU가 없습니다");
    assert!(
        x.not_after - x.not_before < MAX_VALIDITY_DAYS * 86400,
        "유효 기간이 {MAX_VALIDITY_DAYS}일을 넘습니다"
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!(x.valid_at(now), "만든 즉시 유효해야 합니다");
}

#[test]
fn pem_roundtrip() {
    let (cert_pem, key_pem) = generate_self_signed_pem("h.test").unwrap();
    assert!(cert_pem.contains("BEGIN CERTIFICATE"));
    let certs = pem_blocks(&cert_pem, "CERTIFICATE");
    assert_eq!(certs.len(), 1);
    let key = key_der_from_pem(&key_pem).unwrap();
    assert!(onetdns_tls::ServerConfig::from_pkcs8(certs[0].clone(), &key).is_some());
}

#[test]
fn b64_known_vectors() {
    assert_eq!(b64_encode(b"abc"), "YWJj");
    assert_eq!(b64_encode(b"a"), "YQ==");
    assert_eq!(b64_decode("YWJj").unwrap(), b"abc");
}

#[test]
fn key_cert_match_detects_mismatch() {
    let (certs, key) = self_signed_material("match.test").unwrap();

    assert!(verify_key_matches_cert(&certs[0], &key).is_ok());

    let (_other_certs, other_key) = self_signed_material("other.test").unwrap();
    assert!(verify_key_matches_cert(&certs[0], &other_key).is_err());
}
