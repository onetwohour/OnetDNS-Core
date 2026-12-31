use super::*;
use crate::testing::{issued_certificate, SIGNATURE_CHECKS};
use onetdns_core::test_scratch::ScratchDir;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, KeyPair,
    KeyUsagePurpose, NameConstraints as RcNameConstraints,
};

fn ca_and_leaf(host: &str) -> (Vec<u8>, Vec<u8>) {
    let (ca, leaf, _) = issued_certificate(host);
    (ca, leaf)
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[test]
fn tls_leaf_requires_digital_signature_key_usage() {
    let build = |ku: KeyUsagePurpose| {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["dns.test".to_string()]).unwrap();
        params.key_usages = vec![ku];
        params.self_signed(&key).unwrap().der().to_vec()
    };
    let agreement_only = X509::parse(&build(KeyUsagePurpose::KeyAgreement)).unwrap();
    assert!(
        !agreement_only.allows_tls_leaf_usage(),
        "keyAgreement 전용 leaf는 거부되어야 한다"
    );
    let signing = X509::parse(&build(KeyUsagePurpose::DigitalSignature)).unwrap();
    assert!(
        signing.allows_tls_leaf_usage(),
        "digitalSignature leaf는 허용되어야 한다"
    );
}

#[test]
/// From `openssl pkey -pubin -outform DER | openssl dgst -sha256`.
fn client_identity_is_the_hex_sha256_of_the_spki() {
    use sha2::{Digest, Sha256};

    let ck = rcgen::generate_simple_self_signed(vec!["client.test".to_string()]).unwrap();
    let cert = X509::parse(ck.cert.der()).unwrap();
    let hex: String = Sha256::digest(ck.key_pair.public_key_der())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(client_identity(&cert), format!("mtls:{hex}"));
}

#[test]
fn client_identity_covers_the_whole_key() {
    const P256_PRIME: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff,
    ];
    let ck = rcgen::generate_simple_self_signed(vec!["client.test".to_string()]).unwrap();
    let der = ck.cert.der().to_vec();
    let cert = X509::parse(&der).unwrap();
    let key = &cert.public_key;
    let mut negated = key.clone();
    let mut borrow = 0u16;
    for at in (0..32).rev() {
        let difference = u16::from(P256_PRIME[at]) + 256 - u16::from(key[33 + at]) - borrow;
        negated[33 + at] = difference.to_le_bytes()[0];
        borrow = u16::from(difference < 256);
    }
    let start = der.windows(key.len()).position(|w| w == &key[..]).unwrap();
    let mut twin = der.clone();
    twin[start..start + key.len()].copy_from_slice(&negated);
    let twin = X509::parse(&twin).expect("(x, p - y) 도 P-256 위의 점이어야 합니다");
    assert_eq!(
        twin.public_key[..33],
        key[..33],
        "대조군이 무효입니다: 두 키의 앞 33바이트가 같아야 합니다"
    );
    assert_ne!(
        client_identity(&twin),
        client_identity(&cert),
        "앞부분만 같은 다른 키는 다른 클라이언트여야 합니다"
    );
}

#[test]
fn pinned_self_signed_leaf_verifies() {
    let ck = rcgen::generate_simple_self_signed(vec!["dns.test".to_string()]).unwrap();
    let der = ck.cert.der().to_vec();
    let x = X509::parse(&der);
    assert!(x.is_ok(), "X509::parse 실패: {:?}", x.err());
    let store = TrustStore::from_ders([der.as_slice()]);
    assert_eq!(store.len(), 1, "trust store 비어있음 → parse 실패");
    assert_eq!(
        verify_chain([der.as_slice()], &store, "dns.test", now()).map(drop),
        Ok(()),
        "verify_chain 실패"
    );
}

#[test]
fn certificate_pin_requires_exact_der_fingerprint() {
    let ck = rcgen::generate_simple_self_signed(vec!["dns.test".to_string()]).unwrap();
    let pinned_der = ck.cert.der().to_vec();
    let store = TrustStore::from_ders([pinned_der.as_slice()]);

    let mut different_der = pinned_der.clone();
    let last = different_der.len() - 1;
    different_der[last] ^= 0x01;
    assert_eq!(
        verify_chain([different_der.as_slice()], &store, "dns.test", now()).map(drop),
        Err(TlsError::UnknownCa)
    );
}

#[test]
fn located_issuer_failures_keep_their_own_alerts() {
    let (trusted, _) = root_ca_with(|_| {});
    let (impostor, impostor_key) = root_ca_with(|_| {});
    let leaf_der = leaf_signed_by("host.example", &impostor, &impostor_key, |_| {});
    let store = TrustStore::from_ders([trusted.der().as_ref()]);
    assert_eq!(
        verify_chain([leaf_der.as_slice()], &store, "host.example", now()).map(drop),
        Err(TlsError::BadCert),
        "이름만 같고 키가 다른 루트"
    );

    let (expired, expired_key) = root_ca_with(|params| {
        params.not_before = rcgen::date_time_ymd(2000, 1, 1);
        params.not_after = rcgen::date_time_ymd(2001, 1, 1);
    });
    let leaf_der = leaf_signed_by("host.example", &expired, &expired_key, |_| {});
    let store = TrustStore::from_ders([expired.der().as_ref()]);
    assert_eq!(
        verify_chain([leaf_der.as_slice()], &store, "host.example", now()).map(drop),
        Err(TlsError::CertificateExpired),
        "만료된 루트"
    );
}

#[test]
fn valid_chain_to_trusted_root() {
    let (ca_der, leaf_der) = ca_and_leaf("host.example");
    let store = TrustStore::from_ders([ca_der.as_slice()]);
    assert_eq!(store.len(), 1);

    assert_eq!(
        verify_chain([leaf_der.as_slice()], &store, "host.example", now()).map(drop),
        Ok(())
    );
}

#[test]
fn ca_is_recognized_as_ca() {
    let (ca_der, _) = ca_and_leaf("host.example");
    let ca = X509::parse(&ca_der).unwrap();
    assert!(ca.is_ca, "CA 인증서는 basicConstraints cA=TRUE");
}

#[test]
fn wrong_hostname_rejected() {
    let (ca_der, leaf_der) = ca_and_leaf("host.example");
    let store = TrustStore::from_ders([ca_der.as_slice()]);
    assert_eq!(
        verify_chain([leaf_der.as_slice()], &store, "evil.example", now()).map(drop),
        Err(TlsError::BadCert)
    );
}

/// Public servers often send their root as a copy cross-signed by an older root.
fn cross_signed_root_chain(host: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let bridge_key = KeyPair::generate().unwrap();
    let mut bridge_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    bridge_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    bridge_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "OnetDNS Test Bridge");
    let bridge_cert = bridge_params.self_signed(&bridge_key).unwrap();

    let root_key = KeyPair::generate().unwrap();
    let root_params = || {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "OnetDNS Test Root");
        params
    };
    let root_self = root_params().self_signed(&root_key).unwrap();
    let root_cross = root_params()
        .signed_by(&root_key, &bridge_cert, &bridge_key)
        .unwrap();

    let mid_key = KeyPair::generate().unwrap();
    let mut mid_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    mid_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    mid_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "OnetDNS Test Intermediate");
    let mid_cert = mid_params
        .signed_by(&mid_key, &root_self, &root_key)
        .unwrap();

    let leaf_key = KeyPair::generate().unwrap();
    let leaf_params = CertificateParams::new(vec![host.to_string()]).unwrap();
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &mid_cert, &mid_key)
        .unwrap();

    (
        root_self.der().to_vec(),
        leaf_cert.der().to_vec(),
        mid_cert.der().to_vec(),
        root_cross.der().to_vec(),
    )
}

#[test]
fn cross_signed_root_at_chain_top_still_anchors() {
    let (root_self, leaf_der, mid_der, cross_der) = cross_signed_root_chain("host.example");
    let store = TrustStore::from_ders([root_self.as_slice()]);
    let chain = [
        leaf_der.as_slice(),
        mid_der.as_slice(),
        cross_der.as_slice(),
    ];
    assert_eq!(
        verify_chain(chain, &store, "host.example", now()).map(drop),
        Ok(()),
        "교차 서명 사본이 끝에 붙었다고 체인 전체를 버렸습니다"
    );
}

#[test]
fn chain_without_any_trusted_link_is_still_rejected() {
    let (_root_self, leaf_der, mid_der, cross_der) = cross_signed_root_chain("host.example");
    let (other_root, _) = ca_and_leaf("other.example");
    let store = TrustStore::from_ders([other_root.as_slice()]);
    let chain = [
        leaf_der.as_slice(),
        mid_der.as_slice(),
        cross_der.as_slice(),
    ];
    assert_eq!(
        verify_chain(chain, &store, "host.example", now()).map(drop),
        Err(TlsError::UnknownCa)
    );
}

#[test]
fn untrusted_root_rejected() {
    let (_ca_der, leaf_der) = ca_and_leaf("host.example");
    let (other_ca_der, _) = ca_and_leaf("other.example");
    let store = TrustStore::from_ders([other_ca_der.as_slice()]);
    let rejected = verify_chain([leaf_der.as_slice()], &store, "host.example", now()).map(drop);
    assert_eq!(rejected, Err(TlsError::UnknownCa));
    assert_eq!(
        rejected.unwrap_err().alert(),
        Some(48),
        "루트를 찾지 못한 거부는 unknown_ca 로 알려야 합니다"
    );
}

#[test]
fn empty_store_rejects() {
    let (_ca_der, leaf_der) = ca_and_leaf("host.example");
    let store = TrustStore::empty();
    assert_eq!(
        verify_chain([leaf_der.as_slice()], &store, "host.example", now()).map(drop),
        Err(TlsError::UnknownCa)
    );
}

#[test]
fn outside_validity_rejected() {
    let (ca_der, leaf_der) = ca_and_leaf("host.example");
    let store = TrustStore::from_ders([ca_der.as_slice()]);

    let long_ago = now() - 100 * 365 * 86400;
    let rejected = verify_chain([leaf_der.as_slice()], &store, "host.example", long_ago).map(drop);
    assert_eq!(rejected, Err(TlsError::CertificateExpired));
    assert_eq!(
        rejected.unwrap_err().alert(),
        Some(45),
        "유효 기간 밖의 인증서는 certificate_expired 로 알려야 합니다"
    );
}

#[test]
fn ip_name_constraints_enforced() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let nc = NameConstraints {
        permitted_ip: vec![IpConstraint {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
            prefix_len: 8,
        }],
        excluded_ip: vec![IpConstraint {
            address: IpAddr::V4(Ipv4Addr::new(10, 13, 0, 0)),
            prefix_len: 16,
        }],
        ..Default::default()
    };
    assert!(name_constraints_ok(
        &nc,
        &[],
        &[IpAddr::V4(Ipv4Addr::new(10, 12, 1, 5))]
    ));
    assert!(!name_constraints_ok(
        &nc,
        &[],
        &[IpAddr::V4(Ipv4Addr::new(10, 13, 1, 5))]
    ));
    assert!(!name_constraints_ok(
        &nc,
        &[],
        &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5))]
    ));

    let v6 = NameConstraints {
        permitted_ip: vec![IpConstraint {
            address: "2001:db8::".parse::<Ipv6Addr>().map(IpAddr::V6).unwrap(),
            prefix_len: 32,
        }],
        ..Default::default()
    };
    assert!(name_constraints_ok(
        &v6,
        &[],
        &["2001:db8::1".parse().unwrap()]
    ));
    assert!(!name_constraints_ok(
        &v6,
        &[],
        &["2001:4860::1".parse().unwrap()]
    ));
}

#[test]
fn system_roots_load() {
    let store = TrustStore::system();

    assert!(
        !store.is_empty(),
        "시스템 루트 스토어가 비어있음(환경에 CA 번들 없음?)"
    );
}

#[test]
fn ssl_cert_file_replaces_the_system_store() {
    let dir = ScratchDir::new();
    let (ca_der, _) = ca_and_leaf("host.example");
    let path = dir.join("ssl-cert.pem");
    std::fs::write(&path, rcgen_pem(&ca_der)).unwrap();
    let store = load_system_store(Some(path.clone().into_os_string()));
    std::fs::remove_file(&path).unwrap();
    assert_eq!(store.len(), 1);
    assert!(load_system_store(Some(path.into_os_string())).is_empty());
    assert!(
        !load_system_store(Some(OsString::new())).is_empty(),
        "빈 값은 시스템 저장소를 써야 합니다"
    );
}

#[test]
fn pem_parse_extracts_cert() {
    let (ca_der, _) = ca_and_leaf("host.example");
    let pem = rcgen_pem(&ca_der);
    let store = TrustStore::from_pem(pem.as_bytes());
    assert_eq!(store.len(), 1);
}

#[test]
fn explicit_pem_bundle_rejects_any_corrupted_certificate() {
    let (ca_der, _) = ca_and_leaf("host.example");
    let pem = format!(
        "{}\n-----BEGIN CERTIFICATE-----\nnot-base64!\n-----END CERTIFICATE-----\n",
        rcgen_pem(&ca_der)
    );
    assert!(TrustStore::try_from_pem(pem.as_bytes()).is_err());
    assert!(TrustStore::try_from_pem(rcgen_pem(&ca_der).as_bytes()).is_ok());
}

fn root_ca_with(mutate: impl FnOnce(&mut CertificateParams)) -> (rcgen::Certificate, KeyPair) {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p.distinguished_name
        .push(rcgen::DnType::CommonName, "OnetDNS Test Root");
    mutate(&mut p);
    let cert = p.self_signed(&key).unwrap();
    (cert, key)
}

fn leaf_signed_by(
    host: &str,
    ca: &rcgen::Certificate,
    ca_key: &KeyPair,
    mutate: impl FnOnce(&mut CertificateParams),
) -> Vec<u8> {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(vec![host.to_string()]).unwrap();
    mutate(&mut p);
    p.signed_by(&key, ca, ca_key).unwrap().der().to_vec()
}

/// The length stays the same, so nothing shifts.
fn with_unverifiable_sig_algid(der: &[u8]) -> Vec<u8> {
    const ECDSA_SHA256_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    const UNKNOWN_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x09];
    let mut out = der.to_vec();
    let mut replaced = 0;
    for i in 0..out.len().saturating_sub(ECDSA_SHA256_OID.len()) {
        if &out[i..i + ECDSA_SHA256_OID.len()] == ECDSA_SHA256_OID {
            out[i..i + UNKNOWN_OID.len()].copy_from_slice(UNKNOWN_OID);
            replaced += 1;
        }
    }
    assert_eq!(replaced, 2, "서명 식별자는 tbs 안팎에 한 번씩 있어야 한다");
    out
}

#[test]
fn root_with_unverifiable_self_signature_still_anchors() {
    let (ca_der, leaf_der) = ca_and_leaf("dns.test");
    let patched_ca = with_unverifiable_sig_algid(&ca_der);

    let ca = X509::parse(&patched_ca).expect("이전 방식으로 자기 서명한 루트도 읽어야 한다");
    assert_eq!(ca.sig_scheme, 0);
    assert!(ca.verify_self_signed().is_err());

    let not_before = X509::parse(&leaf_der).unwrap().not_before;
    let store = TrustStore::from_ders([patched_ca.as_slice()]);
    assert_eq!(
        verify_chain([leaf_der.as_slice()], &store, "dns.test", not_before).map(drop),
        Ok(())
    );
}

#[test]
fn chain_link_with_unverifiable_signature_is_rejected() {
    let (ca_der, leaf_der) = ca_and_leaf("dns.test");
    let patched_leaf = with_unverifiable_sig_algid(&leaf_der);

    let leaf = X509::parse(&patched_leaf).expect("읽히기는 해야 한다");
    assert_eq!(leaf.sig_scheme, 0);

    let store = TrustStore::from_ders([ca_der.as_slice()]);
    assert_eq!(
        verify_chain(
            [patched_leaf.as_slice()],
            &store,
            "dns.test",
            leaf.not_before
        )
        .map(drop),
        Err(TlsError::BadCert)
    );
}

#[test]
fn leaf_eku_server_auth_required() {
    let (ca, ca_key) = root_ca_with(|_| {});
    let store = TrustStore::from_ders([ca.der().as_ref()]);

    let ok = leaf_signed_by("host.example", &ca, &ca_key, |p| {
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    });
    assert_eq!(
        verify_chain([ok.as_slice()], &store, "host.example", now()).map(drop),
        Ok(())
    );

    let bad = leaf_signed_by("host.example", &ca, &ca_key, |p| {
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    });
    assert_eq!(
        verify_chain([bad.as_slice()], &store, "host.example", now()).map(drop),
        Err(TlsError::BadCert),
        "serverAuth 없는 EKU는 TLS 서버로 거부되어야"
    );
}

#[test]
fn only_an_authority_that_may_sign_certificates_extends_a_path() {
    type Change = fn(&mut CertificateParams);
    let changes: [(Change, bool); 3] = [
        (|_| {}, true),
        (|params| params.is_ca = IsCa::ExplicitNoCa, false),
        (
            |params| params.key_usages = vec![KeyUsagePurpose::CrlSign],
            false,
        ),
    ];
    for (at, (change, allowed)) in changes.into_iter().enumerate() {
        let expected = allowed.then_some(()).ok_or(TlsError::BadCert);
        let (root, root_key) = root_ca_with(|_| {});
        let key = KeyPair::generate().unwrap();
        let mut params = ca_params("OnetDNS Test Intermediate");
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        change(&mut params);
        let above = params.signed_by(&key, &root, &root_key).unwrap();
        let leaf = leaf_signed_by("host.example", &above, &key, |_| {});
        let store = TrustStore::from_ders([root.der().as_ref()]);
        let chain = [leaf.as_slice(), above.der()];
        let path = verify_chain(chain, &store, "host.example", now());
        assert_eq!(path.map(drop), expected, "중간 인증서 {at}");

        let (root, root_key) = root_ca_with(change);
        let leaf = leaf_signed_by("host.example", &root, &root_key, |_| {});
        let store = TrustStore::from_ders([root.der().as_ref()]);
        let path = verify_chain([leaf.as_slice()], &store, "host.example", now());
        assert_eq!(path.is_ok(), allowed, "저장소의 루트 {at}");
    }
}

#[test]
fn intermediate_ca_eku_is_applied_to_the_whole_path() {
    let (root, root_key) = root_ca_with(|_| {});
    let store = TrustStore::from_ders([root.der().as_ref()]);

    let int_key = KeyPair::generate().unwrap();
    let mut int_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    int_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    int_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    int_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    int_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Client-only Intermediate");
    let int_cert = int_params.signed_by(&int_key, &root, &root_key).unwrap();

    let leaf = leaf_signed_by("host.example", &int_cert, &int_key, |p| {
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    });
    assert_eq!(
        verify_chain(
            [leaf.as_slice(), int_cert.der().as_ref()],
            &store,
            "host.example",
            now()
        )
        .map(drop),
        Err(TlsError::BadCert),
        "serverAuth를 허용하지 않는 중간 CA는 서버 체인에 사용할 수 없습니다"
    );
}

#[test]
fn name_constraints_apply_to_intermediate_certificate_names() {
    let (root, root_key) = root_ca_with(|p| {
        p.name_constraints = Some(RcNameConstraints {
            permitted_subtrees: vec![GeneralSubtree::DnsName("example".into())],
            excluded_subtrees: vec![],
        });
    });
    let store = TrustStore::from_ders([root.der().as_ref()]);

    let int_key = KeyPair::generate().unwrap();
    let mut int_params = CertificateParams::new(vec!["ca.evil".to_string()]).unwrap();
    int_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    int_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    int_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Outside-name Intermediate");
    let int_cert = int_params.signed_by(&int_key, &root, &root_key).unwrap();

    let leaf = leaf_signed_by("host.example", &int_cert, &int_key, |_| {});
    assert_eq!(
        verify_chain(
            [leaf.as_slice(), int_cert.der().as_ref()],
            &store,
            "host.example",
            now()
        )
        .map(drop),
        Err(TlsError::BadCert),
        "루트의 Name Constraints는 중간 CA SAN에도 적용되어야 함"
    );
}

#[test]
fn an_intermediates_name_constraints_bind_what_it_issued() {
    let (root, root_key) = root_ca_with(|_| {});
    let store = TrustStore::from_ders([root.der().as_ref()]);
    let key = KeyPair::generate().unwrap();
    let mut params = ca_params("OnetDNS Test Intermediate");
    params.name_constraints = Some(RcNameConstraints {
        permitted_subtrees: vec![GeneralSubtree::DnsName("example".into())],
        excluded_subtrees: vec![],
    });
    let above = params.signed_by(&key, &root, &root_key).unwrap();
    for (host, expected) in [
        ("host.example", Ok(())),
        ("host.evil", Err(TlsError::BadCert)),
    ] {
        let leaf = leaf_signed_by(host, &above, &key, |_| {});
        let path = verify_chain([leaf.as_slice(), above.der()], &store, host, now());
        assert_eq!(path.map(drop), expected, "{host}");
    }
}

#[test]
fn name_constraints_permitted_enforced() {
    let (ca, ca_key) = root_ca_with(|p| {
        p.name_constraints = Some(RcNameConstraints {
            permitted_subtrees: vec![GeneralSubtree::DnsName("example".into())],
            excluded_subtrees: vec![],
        });
    });
    let store = TrustStore::from_ders([ca.der().as_ref()]);

    let inside = leaf_signed_by("host.example", &ca, &ca_key, |_| {});
    assert_eq!(
        verify_chain([inside.as_slice()], &store, "host.example", now()).map(drop),
        Ok(())
    );

    let outside = leaf_signed_by("host.evil", &ca, &ca_key, |_| {});
    assert_eq!(
        verify_chain([outside.as_slice()], &store, "host.evil", now()).map(drop),
        Err(TlsError::BadCert),
        "permitted 밖 dNSName은 거부되어야"
    );
}

#[test]
fn name_constraints_excluded_enforced() {
    let (ca, ca_key) = root_ca_with(|p| {
        p.name_constraints = Some(RcNameConstraints {
            permitted_subtrees: vec![],
            excluded_subtrees: vec![GeneralSubtree::DnsName("evil.example".into())],
        });
    });
    let store = TrustStore::from_ders([ca.der().as_ref()]);

    let blocked = leaf_signed_by("bad.evil.example", &ca, &ca_key, |_| {});
    assert_eq!(
        verify_chain([blocked.as_slice()], &store, "bad.evil.example", now()).map(drop),
        Err(TlsError::BadCert),
        "excluded 서브트리는 거부되어야"
    );

    let allowed = leaf_signed_by("good.example", &ca, &ca_key, |_| {});
    assert_eq!(
        verify_chain([allowed.as_slice()], &store, "good.example", now()).map(drop),
        Ok(())
    );
}

#[test]
fn pathlen_zero_blocks_intermediate() {
    let (root, root_key) = root_ca_with(|p| {
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    });
    let store = TrustStore::from_ders([root.der().as_ref()]);

    let int_key = KeyPair::generate().unwrap();
    let mut int_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    int_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    int_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    int_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "OnetDNS Intermediate");
    let int_cert = int_params.signed_by(&int_key, &root, &root_key).unwrap();

    let leaf_key = KeyPair::generate().unwrap();
    let leaf_params = CertificateParams::new(vec!["host.example".to_string()]).unwrap();
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &int_cert, &int_key)
        .unwrap();

    assert_eq!(
        verify_chain(
            [leaf_cert.der().as_ref(), int_cert.der().as_ref()],
            &store,
            "host.example",
            now()
        )
        .map(drop),
        Err(TlsError::BadCert),
        "pathLen=0 루트 아래 중간 CA는 거부되어야"
    );
}

#[test]
fn presented_top_cannot_strip_stored_name_constraints() {
    let root_key = KeyPair::generate().unwrap();
    let mut rp = CertificateParams::new(Vec::<String>::new()).unwrap();
    rp.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    rp.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    rp.distinguished_name
        .push(rcgen::DnType::CommonName, "OnetDNS NC Root");
    rp.name_constraints = Some(RcNameConstraints {
        permitted_subtrees: vec![GeneralSubtree::DnsName("example".into())],
        excluded_subtrees: vec![],
    });
    let root = rp.self_signed(&root_key).unwrap();
    let store = TrustStore::from_ders([root.der().as_ref()]);

    let leaf_key = KeyPair::generate().unwrap();
    let mut lp = CertificateParams::new(vec!["host.evil".to_string()]).unwrap();
    lp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = lp.signed_by(&leaf_key, &root, &root_key).unwrap();

    let mut fp = CertificateParams::new(Vec::<String>::new()).unwrap();
    fp.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    fp.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    fp.distinguished_name
        .push(rcgen::DnType::CommonName, "OnetDNS NC Root");
    let forged = fp.self_signed(&root_key).unwrap();
    let mut forged_der = forged.der().to_vec();
    let n = forged_der.len();
    forged_der[n - 1] ^= 0xff;

    assert_eq!(
        verify_chain(
            [leaf.der().as_ref(), forged_der.as_slice()],
            &store,
            "host.evil",
            now()
        )
        .map(drop),
        Err(TlsError::BadCert),
        "제시된 top이 저장 앵커의 이름 제약을 우회해선 안 됨"
    );
}

#[test]
fn presented_root_direct_leaf_pathlen_zero_ok() {
    let (root, root_key) = root_ca_with(|p| {
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    });
    let store = TrustStore::from_ders([root.der().as_ref()]);

    let leaf = leaf_signed_by("host.example", &root, &root_key, |_| {});
    assert_eq!(
        verify_chain(
            [leaf.as_slice(), root.der().as_ref()],
            &store,
            "host.example",
            now()
        )
        .map(drop),
        Ok(()),
        "제시된 pathLen=0 루트가 leaf를 직접 서명하면 유효해야"
    );
}

#[test]
fn presented_root_with_intermediate_pathlen_one_ok() {
    let (root, root_key) = root_ca_with(|p| {
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
    });
    let store = TrustStore::from_ders([root.der().as_ref()]);

    let int_key = KeyPair::generate().unwrap();
    let mut ip = CertificateParams::new(Vec::<String>::new()).unwrap();
    ip.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ip.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ip.distinguished_name
        .push(rcgen::DnType::CommonName, "OnetDNS Intermediate");
    let int_cert = ip.signed_by(&int_key, &root, &root_key).unwrap();

    let leaf_key = KeyPair::generate().unwrap();
    let lp = CertificateParams::new(vec!["host.example".to_string()]).unwrap();
    let leaf_cert = lp.signed_by(&leaf_key, &int_cert, &int_key).unwrap();

    let chain = [
        leaf_cert.der().as_ref(),
        int_cert.der().as_ref(),
        root.der().as_ref(),
    ];
    assert_eq!(
        verify_chain(chain, &store, "host.example", now()).map(drop),
        Ok(()),
        "제시된 pathLen=1 루트 + 중간 CA 1개는 유효해야"
    );
}

#[test]
fn presented_root_still_enforces_stored_pathlen_zero() {
    let (root, root_key) = root_ca_with(|p| {
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    });
    let store = TrustStore::from_ders([root.der().as_ref()]);

    let int_key = KeyPair::generate().unwrap();
    let mut ip = CertificateParams::new(Vec::<String>::new()).unwrap();
    ip.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ip.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ip.distinguished_name
        .push(rcgen::DnType::CommonName, "OnetDNS Intermediate");
    let int_cert = ip.signed_by(&int_key, &root, &root_key).unwrap();

    let leaf_key = KeyPair::generate().unwrap();
    let lp = CertificateParams::new(vec!["host.example".to_string()]).unwrap();
    let leaf_cert = lp.signed_by(&leaf_key, &int_cert, &int_key).unwrap();

    let chain = [
        leaf_cert.der().as_ref(),
        int_cert.der().as_ref(),
        root.der().as_ref(),
    ];
    assert_eq!(
        verify_chain(chain, &store, "host.example", now()).map(drop),
        Err(TlsError::BadCert),
        "제시된 루트여도 저장 pathLen=0 아래 중간 CA는 거부"
    );
}

#[test]
fn root_issued_leaf_path_ends_at_the_stored_root_not_a_presented_impostor() {
    let (root, root_key) = root_ca_with(|_| {});
    let store = TrustStore::from_ders([root.der().as_ref()]);
    let leaf_der = leaf_signed_by("host.example", &root, &root_key, |_| {});
    let leaf = X509::parse(&leaf_der).unwrap();
    let (impostor, _) = root_ca_with(|_| {});
    let impostor_der = impostor.der().to_vec();
    let root = X509::parse(root.der().as_ref()).unwrap();
    assert_eq!(
        X509::parse(&impostor_der).unwrap().subject_raw,
        root.subject_raw
    );

    let chain = [leaf_der.as_slice(), impostor_der.as_slice()];
    let path = verify_chain(chain, &store, "host.example", now())
        .expect("루트가 바로 발급한 리프는 통과해야 한다");
    let path: Vec<[u8; 32]> = path.iter().map(|cert| cert.cert_sha256).collect();
    assert_eq!(
        path,
        vec![leaf.cert_sha256, root.cert_sha256],
        "경로는 리프와 저장소의 루트로만 이뤄져야 한다"
    );
}

#[test]
fn intermediate_path_keeps_the_intermediate_and_ends_at_the_stored_root() {
    let (root, root_key) = root_ca_with(|_| {});
    let store = TrustStore::from_ders([root.der().as_ref()]);
    let int_key = KeyPair::generate().unwrap();
    let mut ip = CertificateParams::new(Vec::<String>::new()).unwrap();
    ip.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ip.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ip.distinguished_name
        .push(rcgen::DnType::CommonName, "OnetDNS Intermediate");
    let int_cert = ip.signed_by(&int_key, &root, &root_key).unwrap();
    let leaf = leaf_signed_by("host.example", &int_cert, &int_key, |_| {});

    let chain = [
        leaf.as_slice(),
        int_cert.der().as_ref(),
        root.der().as_ref(),
    ];
    let [leaf, int, root] = chain.map(|der| X509::parse(der).unwrap());
    let path = verify_chain(chain, &store, "host.example", now())
        .expect("중간 CA를 거친 체인은 통과해야 한다");
    let path: Vec<[u8; 32]> = path.iter().map(|cert| cert.cert_sha256).collect();
    assert_eq!(
        path,
        vec![leaf.cert_sha256, int.cert_sha256, root.cert_sha256],
        "경로는 리프, 중간 CA, 루트 순서여야 한다"
    );
}

fn rcgen_pem(der: &[u8]) -> String {
    let b = onetdns_core::to_base64(der);
    format!("-----BEGIN CERTIFICATE-----\n{b}\n-----END CERTIFICATE-----\n")
}

fn fingerprints(path: &[X509]) -> Vec<[u8; 32]> {
    path.iter().map(|cert| cert.cert_sha256).collect()
}

fn sha256_of<const N: usize>(ders: [&[u8]; N]) -> [[u8; 32]; N] {
    ders.map(|der| X509::parse(der).unwrap().cert_sha256)
}

fn ca_params(name: &str) -> CertificateParams {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params
}

fn ca_named(
    name: &str,
    key: &KeyPair,
    issuer: Option<(&rcgen::Certificate, &KeyPair)>,
) -> rcgen::Certificate {
    let params = ca_params(name);
    match issuer {
        Some((issuer, issuer_key)) => params.signed_by(key, issuer, issuer_key),
        None => params.self_signed(key),
    }
    .unwrap()
}

fn counting_signatures(
    verify: impl FnOnce() -> Result<Vec<X509>, TlsError>,
) -> (Result<Vec<X509>, TlsError>, usize) {
    SIGNATURE_CHECKS.with(|checks| checks.set(0));
    let result = verify();
    (result, SIGNATURE_CHECKS.with(std::cell::Cell::get))
}

#[test]
fn roots_are_found_by_subject_whatever_order_the_store_was_given() {
    let names = [
        "OnetDNS Test C",
        "OnetDNS Test A",
        "OnetDNS Test B",
        "OnetDNS Test A",
    ];
    let ders: Vec<Vec<u8>> = names
        .iter()
        .map(|name| {
            ca_named(name, &KeyPair::generate().unwrap(), None)
                .der()
                .to_vec()
        })
        .collect();
    let store = TrustStore::from_ders(ders.iter().map(Vec::as_slice));
    let certificates: Vec<X509> = ders.iter().map(|der| X509::parse(der).unwrap()).collect();
    for certificate in &certificates {
        let subject = &certificate.subject_raw;
        let named = store.roots_named(subject);
        let expected = certificates
            .iter()
            .filter(|other| &other.subject_raw == subject)
            .count();
        assert_eq!(
            named.len(),
            expected,
            "주체 이름으로 루트를 다 찾지 못했습니다"
        );
        assert!(named.iter().all(|root| &root.subject_raw == subject));
    }
}

#[test]
fn the_walk_checks_at_most_two_signatures_against_store_roots() {
    let (root, _) = root_ca_with(|_| {});
    let store = TrustStore::from_ders([root.der().as_ref()]);
    let (impostor, impostor_key) = root_ca_with(|_| {});
    let leaf = leaf_signed_by("host.example", &impostor, &impostor_key, |_| {});
    let mut chain = vec![leaf.as_slice()];
    chain.extend(std::iter::repeat_n(impostor.der().as_ref(), 50));

    let (result, checks) =
        counting_signatures(|| verify_chain(chain, &store, "host.example", now()));
    assert_eq!(result.map(drop), Err(TlsError::BadCert));
    assert_eq!(
        checks, 2,
        "저장소 루트에 대한 서명 검사가 체인 길이만큼 늘었습니다"
    );
}

#[test]
fn a_stale_store_root_gives_way_to_the_cross_signed_copy_above_it() {
    let bridge_key = KeyPair::generate().unwrap();
    let bridge = ca_named("OnetDNS Test Bridge", &bridge_key, None);
    let root_key = KeyPair::generate().unwrap();
    let root = ca_named("OnetDNS Test Root", &root_key, None);
    let root_by_bridge = ca_named("OnetDNS Test Root", &root_key, Some((&bridge, &bridge_key)));
    let int_key = KeyPair::generate().unwrap();
    let int = ca_named(
        "OnetDNS Test Intermediate",
        &int_key,
        Some((&root, &root_key)),
    );
    let leaf = leaf_signed_by("host.example", &int, &int_key, |_| {});
    let (rekeyed, _) = root_ca_with(|_| {});
    let (expired, _) = root_ca_with(|params| {
        params.not_before = rcgen::date_time_ymd(2000, 1, 1);
        params.not_after = rcgen::date_time_ymd(2001, 1, 1);
    });
    let store = TrustStore::from_ders([
        rekeyed.der().as_ref(),
        expired.der().as_ref(),
        bridge.der().as_ref(),
    ]);

    let chain = [leaf.as_slice(), int.der(), root_by_bridge.der()];
    let path = verify_chain(chain, &store, "host.example", now())
        .expect("낡은 루트 위의 교차 서명 사본으로 이어져야 합니다");
    let expected = [
        leaf.as_slice(),
        int.der(),
        root_by_bridge.der(),
        bridge.der(),
    ];
    assert_eq!(fingerprints(&path), sha256_of(expected));
}

#[test]
fn stale_store_roots_do_not_use_up_the_checks() {
    let root_key = KeyPair::generate().unwrap();
    let root = ca_named("OnetDNS Test Root", &root_key, None);
    let stale = |name: &str| {
        let mut params = ca_params(name);
        params.not_before = rcgen::date_time_ymd(2000, 1, 1);
        params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        params.self_signed(&KeyPair::generate().unwrap()).unwrap()
    };
    let (upper_key, lower_key) = (KeyPair::generate().unwrap(), KeyPair::generate().unwrap());
    let upper = ca_named("OnetDNS Test Upper", &upper_key, Some((&root, &root_key)));
    let lower = ca_named("OnetDNS Test Lower", &lower_key, Some((&upper, &upper_key)));
    let leaf = leaf_signed_by("host.example", &lower, &lower_key, |_| {});
    let store = TrustStore::from_ders([
        root.der().as_ref(),
        stale("OnetDNS Test Upper").der().as_ref(),
        stale("OnetDNS Test Lower").der().as_ref(),
    ]);

    let chain = [leaf.as_slice(), lower.der(), upper.der()];
    let path = verify_chain(chain, &store, "host.example", now()).unwrap();
    let expected = [leaf.as_slice(), lower.der(), upper.der(), root.der()];
    assert_eq!(fingerprints(&path), sha256_of(expected));
}

#[test]
fn the_descent_stops_at_the_first_certificate_its_issuer_did_not_sign() {
    let (root, root_key) = root_ca_with(|_| {});
    let store = TrustStore::from_ders([root.der().as_ref()]);
    let int_key = KeyPair::generate().unwrap();
    let int = ca_named(
        "OnetDNS Test Intermediate",
        &int_key,
        Some((&root, &root_key)),
    );

    let mut issuer_key = KeyPair::generate().unwrap();
    let mut issuer = ca_named("OnetDNS Test Intermediate", &issuer_key, None);
    let mut links = Vec::new();
    for i in 0..40 {
        let key = KeyPair::generate().unwrap();
        let link = ca_named(
            &format!("OnetDNS Test Link {i}"),
            &key,
            Some((&issuer, &issuer_key)),
        );
        links.push(link.der().to_vec());
        (issuer, issuer_key) = (link, key);
    }
    let leaf = leaf_signed_by("host.example", &issuer, &issuer_key, |_| {});
    let mut chain = vec![leaf.as_slice()];
    chain.extend(links.iter().rev().map(Vec::as_slice));
    chain.push(int.der());

    let (result, checks) =
        counting_signatures(|| verify_chain(chain, &store, "host.example", now()));
    assert_eq!(result.map(drop), Err(TlsError::BadCert));
    assert_eq!(
        checks, 2,
        "실제 CA 가 서명하지 않은 첫 인증서에서 멈추지 않았습니다"
    );
}

#[test]
fn authorities_that_signed_each_other_do_not_trap_the_walk() {
    let (top, top_key) = root_ca_with(|_| {});
    let store = TrustStore::from_ders([top.der().as_ref()]);
    let a_key = KeyPair::generate().unwrap();
    let b_key = KeyPair::generate().unwrap();
    let b_by_top = ca_named("OnetDNS Test B", &b_key, Some((&top, &top_key)));
    let a_by_b = ca_named("OnetDNS Test A", &a_key, Some((&b_by_top, &b_key)));
    let b_by_a = ca_named("OnetDNS Test B", &b_key, Some((&a_by_b, &a_key)));
    let leaf = leaf_signed_by("host.example", &a_by_b, &a_key, |_| {});
    let (a, b, b_top): (&[u8], &[u8], &[u8]) = (a_by_b.der(), b_by_a.der(), b_by_top.der());

    let looped = [leaf.as_slice(), a, b];
    assert_eq!(
        verify_chain(looped, &store, "host.example", now()).map(drop),
        Err(TlsError::UnknownCa)
    );
    let left = [leaf.as_slice(), a, b, a, b_top];
    let path = verify_chain(left, &store, "host.example", now()).unwrap();
    assert_eq!(fingerprints(&path), sha256_of([&leaf, a, b_top, top.der()]));
}

#[test]
fn each_signature_on_the_path_is_checked_once() {
    let (root, root_key) = root_ca_with(|_| {});
    let store = TrustStore::from_ders([root.der().as_ref()]);
    let direct = leaf_signed_by("host.example", &root, &root_key, |_| {});
    let (result, checks) =
        counting_signatures(|| verify_chain([direct.as_slice()], &store, "host.example", now()));
    assert_eq!(result.map(|path| path.len()), Ok(2));
    assert_eq!(
        checks, 1,
        "루트가 바로 서명한 리프의 서명을 두 번 검사했습니다"
    );

    let (mut issuer, mut issuer_key) = (root, root_key);
    let mut intermediates = Vec::new();
    for i in 0..20 {
        let key = KeyPair::generate().unwrap();
        let name = format!("OnetDNS Test Level {i}");
        let intermediate = ca_named(&name, &key, Some((&issuer, &issuer_key)));
        intermediates.push(intermediate.der().to_vec());
        (issuer, issuer_key) = (intermediate, key);
    }
    let leaf = leaf_signed_by("host.example", &issuer, &issuer_key, |_| {});
    let mut chain = vec![leaf.as_slice()];
    chain.extend(intermediates.iter().rev().map(Vec::as_slice));

    let (result, checks) =
        counting_signatures(|| verify_chain(chain, &store, "host.example", now()));
    assert_eq!(result.map(|path| path.len()), Ok(22));
    assert_eq!(checks, 21, "인증서마다 서명을 한 번씩만 검사해야 합니다");
}

#[test]
fn certificates_come_in_any_order_and_some_lead_nowhere() {
    let (root, root_key) = root_ca_with(|_| {});
    let store = TrustStore::from_ders([root.der().as_ref()]);
    let (a_key, b_key) = (KeyPair::generate().unwrap(), KeyPair::generate().unwrap());
    let a = ca_named("OnetDNS Test A", &a_key, Some((&root, &root_key)));
    let b = ca_named("OnetDNS Test B", &b_key, Some((&a, &a_key)));
    let leaf = leaf_signed_by("host.example", &b, &b_key, |_| {});
    let other = ca_named("OnetDNS Test Other", &KeyPair::generate().unwrap(), None);
    let (a, b, other): (&[u8], &[u8], &[u8]) = (a.der(), b.der(), other.der());
    let broken = b"not a certificate".as_slice();

    let expected = sha256_of([&leaf, b, a, root.der()]);
    for above in [
        vec![b, a],
        vec![a, b],
        vec![a, other, broken, b],
        vec![root.der(), a, leaf.as_slice(), b],
    ] {
        let chain = [vec![leaf.as_slice()], above].concat();
        let path = verify_chain(chain, &store, "host.example", now()).unwrap();
        assert_eq!(fingerprints(&path), expected);
    }
    for above in [vec![], vec![a], vec![b, other], vec![broken]] {
        let chain = [vec![leaf.as_slice()], above].concat();
        assert_eq!(
            verify_chain(chain, &store, "host.example", now()).map(drop),
            Err(TlsError::UnknownCa)
        );
    }
}

#[test]
fn a_certificate_an_authority_issued_itself_takes_none_of_the_path_length() {
    let (root, root_key) = root_ca_with(|params| {
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
    });
    let store = TrustStore::from_ders([root.der().as_ref()]);
    let (old_key, new_key) = (KeyPair::generate().unwrap(), KeyPair::generate().unwrap());
    let old = ca_named("OnetDNS Test Old", &old_key, Some((&root, &root_key)));
    for (name, allowed) in [("OnetDNS Test Old", true), ("OnetDNS Test New", false)] {
        let mut params = ca_params(name);
        params.use_authority_key_identifier_extension = true;
        let new = params.signed_by(&new_key, &old, &old_key).unwrap();
        let leaf = leaf_signed_by("host.example", &new, &new_key, |params| {
            params.use_authority_key_identifier_extension = true;
        });
        for above in [[new.der(), old.der()], [old.der(), new.der()]] {
            let chain = [leaf.as_slice(), above[0], above[1]];
            let path = verify_chain(chain, &store, "host.example", now());
            let expected = [leaf.as_slice(), new.der(), old.der(), root.der()];
            let found = path.is_ok_and(|path| fingerprints(&path) == sha256_of(expected));
            assert_eq!(found, allowed, "{name}");
        }
    }
}

#[test]
fn a_key_identifier_no_certificate_has_leaves_every_namesake_to_try() {
    let (root, root_key) = root_ca_with(|_| {});
    let store = TrustStore::from_ders([root.der().as_ref()]);
    let key = KeyPair::generate().unwrap();
    let issued = |id: &[u8]| {
        let mut params = ca_params("OnetDNS Test Intermediate");
        params.key_identifier_method = rcgen::KeyIdMethod::PreSpecified(id.to_vec());
        params.signed_by(&key, &root, &root_key).unwrap()
    };
    let (sent, meant) = (issued(b"first"), issued(b"second"));
    let rekeyed = ca_named(
        "OnetDNS Test Intermediate",
        &KeyPair::generate().unwrap(),
        None,
    );
    let leaf = leaf_signed_by("host.example", &meant, &key, |params| {
        params.use_authority_key_identifier_extension = true;
    });
    let chain = [leaf.as_slice(), rekeyed.der(), sent.der()];
    let path = verify_chain(chain, &store, "host.example", now()).unwrap();
    let expected = [leaf.as_slice(), sent.der(), root.der()];
    assert_eq!(fingerprints(&path), sha256_of(expected));
}

#[test]
fn an_issuer_that_does_not_fit_gives_way_to_its_namesake() {
    let (root, root_key) = root_ca_with(|_| {});
    let store = TrustStore::from_ders([root.der().as_ref()]);
    let named = |key: &KeyPair, change: &dyn Fn(&mut CertificateParams)| {
        let mut params = ca_params("OnetDNS Test Intermediate");
        change(&mut params);
        params.signed_by(key, &root, &root_key).unwrap()
    };
    let key = KeyPair::generate().unwrap();
    let fits = named(&key, &|_| {});
    let rekeyed = named(&KeyPair::generate().unwrap(), &|_| {});
    let expired = named(&key, &|params| {
        params.not_before = rcgen::date_time_ymd(2000, 1, 1);
        params.not_after = rcgen::date_time_ymd(2001, 1, 1);
    });
    let without_key_id = named(&key, &|params| params.is_ca = IsCa::NoCa);
    let leaf = leaf_signed_by("host.example", &fits, &key, |_| {});
    for (other, error) in [
        (&rekeyed, TlsError::BadCert),
        (&without_key_id, TlsError::BadCert),
        (&expired, TlsError::CertificateExpired),
    ] {
        let alone = [leaf.as_slice(), other.der()];
        assert_eq!(
            verify_chain(alone, &store, "host.example", now()).map(drop),
            Err(error)
        );
        let beside = [leaf.as_slice(), other.der(), fits.der()];
        let path = verify_chain(beside, &store, "host.example", now()).unwrap();
        assert_eq!(
            fingerprints(&path),
            sha256_of([&leaf, fits.der(), root.der()])
        );
    }
}
