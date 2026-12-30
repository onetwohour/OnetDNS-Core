use super::*;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};

fn gen_ca_and_leaf() -> (X509, X509, SigningKey, Vec<u8>) {
    gen_ca_and_leaf_with_name("ca.test")
}

fn gen_ca_and_leaf_with_name(ca_name: &str) -> (X509, X509, SigningKey, Vec<u8>) {
    let mut p = rcgen::CertificateParams::new(vec![ca_name.into()]).unwrap();
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.distinguished_name
        .push(rcgen::DnType::CommonName, ca_name);
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_kp = rcgen::KeyPair::generate().unwrap();
    let ca = p.self_signed(&ca_kp).unwrap();
    let ca_der = ca.der().to_vec();
    let ca_x = X509::parse(&ca_der).unwrap();

    let leaf_p = rcgen::CertificateParams::new(vec!["leaf.test".into()]).unwrap();
    let leaf_kp = rcgen::KeyPair::generate().unwrap();
    let leaf = leaf_p.signed_by(&leaf_kp, &ca, &ca_kp).unwrap();
    let leaf_der = leaf.der().to_vec();
    let leaf_x = X509::parse(&leaf_der).unwrap();

    let pkcs8 = ca_kp.serialize_der();
    use p256::pkcs8::DecodePrivateKey;
    let sk = p256::SecretKey::from_pkcs8_der(&pkcs8).unwrap();
    let signing = SigningKey::from(sk);
    (ca_x, leaf_x, signing, leaf_der)
}

fn ecdsa_sha256_algid() -> Vec<u8> {
    seq(&tlv(
        der::OID,
        &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
    ))
}

fn sign_tbs(signing: &SigningKey, tbs: &[u8]) -> Vec<u8> {
    let sig: Signature = signing.sign(tbs);
    let mut bits = vec![0x00];
    bits.extend_from_slice(sig.to_der().as_bytes());
    tlv(der::BIT_STRING, &bits)
}

#[test]
fn ocsp_request_has_certid_with_serial() {
    let (ca, leaf, _sk, _) = gen_ca_and_leaf();
    let req = build_ocsp_request(&leaf, &ca);

    assert!(window_contains(&req, &leaf.serial));

    assert_eq!(req[0], der::SEQUENCE);
}

fn window_contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn build_basic_ocsp(
    signing: &SigningKey,
    ca: &X509,
    leaf: &X509,
    status_tag: u8,
    now: i64,
) -> Vec<u8> {
    build_basic_ocsp_custom(
        signing,
        ca,
        leaf,
        status_tag,
        now,
        sha1(&ca.subject_raw),
        sha1(&ca.public_key),
        leaf.serial.clone(),
        now - 600,
        Some(now + 3600),
        ca.subject_raw.clone(),
        &[],
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
fn build_basic_ocsp_custom(
    signing: &SigningKey,
    _ca: &X509,
    _leaf: &X509,
    status_tag: u8,
    produced_at: i64,
    name_hash: Vec<u8>,
    key_hash: Vec<u8>,
    serial: Vec<u8>,
    this_update_at: i64,
    next_update_at: Option<i64>,
    responder_name: Vec<u8>,
    single_extensions: &[Vec<u8>],
    response_extensions: &[Vec<u8>],
) -> Vec<u8> {
    let alg = seq(&{
        let mut a = tlv(der::OID, OID_SHA1);
        a.extend_from_slice(&[0x05, 0x00]);
        a
    });
    let mut cert_id = alg;
    cert_id.extend(tlv(der::OCTET_STRING, &name_hash));
    cert_id.extend(tlv(der::OCTET_STRING, &key_hash));
    cert_id.extend(tlv(der::INTEGER, &serial));
    let cert_id = seq(&cert_id);

    let cert_status = if status_tag == 0 {
        vec![0x80, 0x00]
    } else {
        let t = gen_time(this_update_at);
        tlv(0xA1, &t)
    };

    let mut single = cert_id;
    single.extend(cert_status);
    single.extend(gen_time(this_update_at));
    if let Some(next_update_at) = next_update_at {
        single.extend(tlv(der::context(0), &gen_time(next_update_at)));
    }
    if !single_extensions.is_empty() {
        single.extend(tlv(der::context(1), &seq(&single_extensions.concat())));
    }
    let single = seq(&single);
    let responses = seq(&single);

    let responder_id = tlv(der::context(1), &responder_name);
    let mut rd = responder_id;
    rd.extend(gen_time(produced_at));
    rd.extend(responses);
    if !response_extensions.is_empty() {
        rd.extend(tlv(der::context(1), &seq(&response_extensions.concat())));
    }
    let tbs = seq(&rd);

    let sig = sign_tbs(signing, &tbs);
    let mut basic = tbs;
    basic.extend(ecdsa_sha256_algid());
    basic.extend(sig);
    seq(&basic)
}

/// The GeneralizedTime of a moment that a certificate would write as a UTCTime of this century.
fn gen_time(unix: i64) -> Vec<u8> {
    let utc = crate::x509::encode_time(unix);
    assert_eq!(utc[0], 0x17);
    tlv(0x18, &[b"20", &utc[2..]].concat())
}

#[test]
fn ocsp_good_and_revoked_verify() {
    let (ca, leaf, sk, _) = gen_ca_and_leaf();
    let now = 1_700_000_000i64;

    let good = wrap_ocsp(&build_basic_ocsp(&sk, &ca, &leaf, 0, now));
    assert_eq!(
        check_ocsp_response(&good, &ca, &leaf.serial, now).unwrap(),
        RevocationStatus::Good
    );

    let revoked = wrap_ocsp(&build_basic_ocsp(&sk, &ca, &leaf, 1, now));
    assert_eq!(
        check_ocsp_response(&revoked, &ca, &leaf.serial, now).unwrap(),
        RevocationStatus::Revoked
    );
}

#[test]
fn ocsp_bad_signature_rejected() {
    let (ca, leaf, _sk, _) = gen_ca_and_leaf();
    let (_ca2, _l2, other_sk, _) = gen_ca_and_leaf();
    let now = 1_700_000_000i64;

    let forged = wrap_ocsp(&build_basic_ocsp(&other_sk, &ca, &leaf, 0, now));
    assert!(check_ocsp_response(&forged, &ca, &leaf.serial, now).is_err());
}

#[test]
fn ocsp_rejects_wrong_certid_issuer_hashes() {
    let (ca, leaf, sk, _) = gen_ca_and_leaf();
    let now = 1_700_000_000i64;
    let response = build_basic_ocsp_custom(
        &sk,
        &ca,
        &leaf,
        0,
        now,
        vec![0x55; 20],
        sha1(&ca.public_key),
        leaf.serial.clone(),
        now - 60,
        Some(now + 3600),
        ca.subject_raw.clone(),
        &[],
        &[],
    );
    assert_eq!(
        check_ocsp_response(&wrap_ocsp(&response), &ca, &leaf.serial, now).unwrap(),
        RevocationStatus::Unknown
    );
}

/// The status at `now` of a response for `leaf` with these times.
fn ocsp_status_at(
    status_tag: u8,
    produced_at: i64,
    this: i64,
    next: Option<i64>,
    now: i64,
) -> RevocationStatus {
    let (ca, leaf, sk, _) = gen_ca_and_leaf();
    let response = build_basic_ocsp_custom(
        &sk,
        &ca,
        &leaf,
        status_tag,
        produced_at,
        sha1(&ca.subject_raw),
        sha1(&ca.public_key),
        leaf.serial.clone(),
        this,
        next,
        ca.subject_raw.clone(),
        &[],
        &[],
    );
    check_ocsp_response(&wrap_ocsp(&response), &ca, &leaf.serial, now).unwrap()
}

#[test]
/// From the this update time to the next update time, with a second of clock difference either
/// way. Without a next update time, never.
fn ocsp_good_counts_only_between_its_update_times() {
    use RevocationStatus::{Good, Unknown};
    let now = 1_700_000_000i64;
    let good = |produced_at, this, next| ocsp_status_at(0, produced_at, this, next, now);
    assert_eq!(good(now, now - 60, Some(now + 60)), Good);
    assert_eq!(
        good(now + 1, now + 1, Some(now + 60)),
        Good,
        "1초 앞선 응답자 시계를 받지 않았습니다"
    );
    assert_eq!(
        good(now + 2, now + 2, Some(now + 60)),
        Unknown,
        "2초 뒤에 시작하는 정상을 받았습니다"
    );
    assert_eq!(
        good(now + 2, now - 60, Some(now + 60)),
        Unknown,
        "2초 뒤에 서명한 응답을 받았습니다"
    );
    assert_eq!(
        good(now - 60, now - 30, Some(now + 60)),
        Unknown,
        "서명한 뒤의 상태라고 적힌 응답을 받았습니다"
    );
    assert_eq!(
        good(now - 60, now - 60, Some(now - 1)),
        Good,
        "1초 뒤진 응답자 시계를 받지 않았습니다"
    );
    assert_eq!(
        good(now - 60, now - 60, Some(now - 2)),
        Unknown,
        "2초 전에 끝난 정상을 받았습니다"
    );
    assert_eq!(
        good(now, now, None),
        Unknown,
        "다음 갱신 시각이 없는 정상을 받았습니다"
    );
}

#[test]
fn ocsp_revoked_counts_whatever_its_times() {
    let now = 1_700_000_000i64;
    let revoked = |produced_at, this, next| ocsp_status_at(1, produced_at, this, next, now);
    for (produced_at, this, next) in [
        (now + 3600, now + 3600, Some(now + 7200)),
        (now - 7200, now - 7200, Some(now - 3600)),
        (now - 60, now, Some(now - 30)),
        (now, now, None),
    ] {
        assert_eq!(
            revoked(produced_at, this, next),
            RevocationStatus::Revoked,
            "시각 때문에 폐기를 알 수 없음으로 바꿨습니다: {produced_at} {this} {next:?}"
        );
    }
}

#[test]
fn ocsp_responder_id_must_match_signer() {
    let (ca, leaf, sk, _) = gen_ca_and_leaf();
    let (other_ca, _, _, _) = gen_ca_and_leaf_with_name("other-ca.test");
    let now = 1_700_000_000i64;
    let response = build_basic_ocsp_custom(
        &sk,
        &ca,
        &leaf,
        0,
        now,
        sha1(&ca.subject_raw),
        sha1(&ca.public_key),
        leaf.serial.clone(),
        now - 60,
        Some(now + 3600),
        other_ca.subject_raw,
        &[],
        &[],
    );
    assert!(check_ocsp_response(&wrap_ocsp(&response), &ca, &leaf.serial, now).is_err());
}

/// A responder certificate `issuer` authorized for OCSP signing, and the key it signs with.
fn ocsp_responder(issuer: &CrlIssuer) -> (Vec<u8>, X509, SigningKey) {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "responder.test");
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::OcspSigning];
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    let key = rcgen::KeyPair::generate().unwrap();
    let der = params
        .signed_by(&key, &issuer.cert, &issuer.key)
        .unwrap()
        .der()
        .to_vec();
    use p256::pkcs8::DecodePrivateKey;
    let secret = p256::SecretKey::from_pkcs8_der(&key.serialize_der()).unwrap();
    let x509 = X509::parse(&der).unwrap();
    (der, x509, SigningKey::from(secret))
}

/// A good response for serial 7 that `responder` signed, carrying `certs`.
fn delegated_response(
    issuer: &X509,
    responder: &X509,
    key: &SigningKey,
    certs: &[Vec<u8>],
    now: i64,
) -> Vec<u8> {
    let basic = build_basic_ocsp_custom(
        key,
        issuer,
        responder,
        0,
        now,
        sha1(&issuer.subject_raw),
        sha1(&issuer.public_key),
        vec![7],
        now - 60,
        Some(now + 3600),
        responder.subject_raw.clone(),
        &[],
        &[],
    );
    let mut fields = Der::new(&basic).expect(der::SEQUENCE).unwrap().to_vec();
    fields.extend(tlv(der::context(0), &seq(&certs.concat())));
    wrap_ocsp(&seq(&fields))
}

#[test]
fn ocsp_delegated_responder_signs_for_its_issuer() {
    let issuer = crl_issuer();
    let (der, responder, key) = ocsp_responder(&issuer);
    let now = 1_700_000_000i64;
    let response = delegated_response(&issuer.x509, &responder, &key, &[der], now);
    assert_eq!(
        check_ocsp_response(&response, &issuer.x509, &[7], now).unwrap(),
        RevocationStatus::Good
    );
}

#[test]
/// An impostor under the same names, put first, is the only certificate tried.
fn ocsp_tries_only_the_first_certificate_naming_the_responder() {
    let issuer = crl_issuer();
    let (der, responder, key) = ocsp_responder(&issuer);
    let (impostor, _, _) = ocsp_responder(&crl_issuer());
    let now = 1_700_000_000i64;
    let response = delegated_response(&issuer.x509, &responder, &key, &[impostor, der], now);
    assert!(
        check_ocsp_response(&response, &issuer.x509, &[7], now).is_err(),
        "응답자 이름이 맞는 두 번째 인증서까지 서명을 검증했습니다"
    );
}

#[test]
/// Non-critical extensions are skipped.
fn ocsp_critical_extensions_are_rejected() {
    let (ca, leaf, sk, _) = gen_ca_and_leaf();
    let now = 1_700_000_000i64;
    let respond = |single: &[Vec<u8>], response: &[Vec<u8>]| {
        let basic = build_basic_ocsp_custom(
            &sk,
            &ca,
            &leaf,
            0,
            now,
            sha1(&ca.subject_raw),
            sha1(&ca.public_key),
            leaf.serial.clone(),
            now - 600,
            Some(now + 3600),
            ca.subject_raw.clone(),
            single,
            response,
        );
        check_ocsp_response(&wrap_ocsp(&basic), &ca, &leaf.serial, now)
    };
    let nonce_oid: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02];
    let nonce = ext(nonce_oid, false, &tlv(der::OCTET_STRING, &[7; 16]));
    let critical = ext(&[0x2a, 0x03, 0x04], true, &[0x05, 0x00]);

    assert_eq!(
        respond(std::slice::from_ref(&nonce), std::slice::from_ref(&nonce)),
        Ok(RevocationStatus::Good),
        "필수가 아닌 확장은 넘겨야 한다"
    );
    for (case, single, response) in [
        ("응답 확장", vec![], vec![critical.clone()]),
        ("단건 확장", vec![critical.clone()], vec![]),
        (
            "두 번 나온 확장",
            vec![],
            vec![nonce.clone(), nonce.clone()],
        ),
    ] {
        assert_eq!(
            respond(&single, &response),
            Err(TlsError::BadCert),
            "{case}: 거부해야 한다"
        );
    }
}

#[test]
fn explicit_extensions_reject_trailing_bytes() {
    let list = seq(&ext(&[0x2a, 0x03, 0x04], false, &[0x05, 0x00]));
    assert_eq!(explicit_extensions(&list).map(|list| list.len()), Ok(1));
    let mut trailing = list;
    trailing.push(0);
    assert_eq!(
        explicit_extensions(&trailing).map(|list| list.len()),
        Err(TlsError::BadCert),
        "SEQUENCE 뒤에 남은 바이트는 거부해야 한다"
    );
}

fn wrap_ocsp(basic: &[u8]) -> Vec<u8> {
    let status = vec![0x0a, 0x01, 0x00];
    let rt = tlv(der::OID, OID_OCSP_BASIC);
    let mut rb_inner = rt;
    rb_inner.extend(tlv(der::OCTET_STRING, basic));
    let response_bytes = tlv(der::context(0), &seq(&rb_inner));
    let mut body = status;
    body.extend(response_bytes);
    seq(&body)
}

fn sign_crl(signing: &SigningKey, tbs_fields: &[u8]) -> Vec<u8> {
    let tbs = seq(tbs_fields);
    let sig = sign_tbs(signing, &tbs);
    let mut crl = tbs;
    crl.extend(ecdsa_sha256_algid());
    crl.extend(sig);
    seq(&crl)
}

fn build_crl(signing: &SigningKey, issuer: &X509, revoked_serials: &[&[u8]], now: i64) -> Vec<u8> {
    let mut revoked_list = Vec::new();
    for s in revoked_serials {
        let mut entry = tlv(der::INTEGER, s);
        entry.extend(gen_time(now - 3600));
        revoked_list.extend(seq(&entry));
    }
    let mut tbs = ecdsa_sha256_algid();
    tbs.extend_from_slice(&issuer.subject_raw);
    tbs.extend(gen_time(now - 600));
    tbs.extend(gen_time(now + 86400));
    if !revoked_list.is_empty() {
        tbs.extend(seq(&revoked_list));
    }
    sign_crl(signing, &tbs)
}

fn ext(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut body = tlv(der::OID, oid);
    if critical {
        body.extend_from_slice(&[der::BOOLEAN, 0x01, 0xFF]);
    }
    body.extend(tlv(der::OCTET_STRING, value));
    seq(&body)
}

fn build_crl_v2(
    signing: &SigningKey,
    issuer: &X509,
    serial: &[u8],
    entry_extensions: &[Vec<u8>],
    crl_extensions: &[Vec<u8>],
    now: i64,
) -> Vec<u8> {
    let mut entry = tlv(der::INTEGER, serial);
    entry.extend(gen_time(now - 3600));
    if !entry_extensions.is_empty() {
        entry.extend(seq(&entry_extensions.concat()));
    }
    let mut tbs = tlv(der::INTEGER, &[1]);
    tbs.extend(ecdsa_sha256_algid());
    tbs.extend_from_slice(&issuer.subject_raw);
    tbs.extend(gen_time(now - 600));
    tbs.extend(gen_time(now + 86400));
    tbs.extend(seq(&seq(&entry)));
    if !crl_extensions.is_empty() {
        tbs.extend(tlv(der::context(0), &seq(&crl_extensions.concat())));
    }
    sign_crl(signing, &tbs)
}

#[test]
fn crl_detects_revoked_and_good() {
    let (ca, leaf, sk, _) = gen_ca_and_leaf();
    let now = 1_700_000_000i64;
    let crl_der = build_crl(&sk, &ca, &[&leaf.serial], now);
    let crl = Crl::parse(&crl_der, &ca).unwrap();
    assert_eq!(crl.status(&leaf, now), RevocationStatus::Revoked);
    let mut other = leaf.clone();
    other.serial = vec![0x99, 0x88];
    assert_eq!(crl.status(&other, now), RevocationStatus::Good);
}

#[test]
/// A good status needs the list current, with a second of clock difference either way; a
/// listed certificate is revoked whatever the list's times.
fn crl_good_needs_a_current_list_and_revoked_does_not() {
    use RevocationStatus::{Good, Revoked, Unknown};
    let (ca, leaf, sk, _) = gen_ca_and_leaf();
    let now = 1_700_000_000i64;
    let der = build_crl(&sk, &ca, &[&leaf.serial], now);
    let crl = Crl::parse(&der, &ca).unwrap();
    let mut other = leaf.clone();
    other.serial = vec![0x99, 0x88];
    let (this_update, next_update) = (now - 600, now + 86400);

    assert_eq!(crl.status(&other, this_update - 1), Good);
    assert_eq!(
        crl.status(&other, this_update - 2),
        Unknown,
        "2초 뒤에 나올 목록을 받았습니다"
    );
    assert_eq!(crl.status(&other, next_update + 1), Good);
    assert_eq!(
        crl.status(&other, next_update + 2),
        Unknown,
        "2초 전에 끝난 목록을 받았습니다"
    );
    for at in [this_update - 3600, next_update + 3600] {
        assert_eq!(
            crl.status(&leaf, at),
            Revoked,
            "목록의 시각 때문에 폐기를 알 수 없음으로 바꿨습니다"
        );
    }
}

#[test]
fn crl_bad_signature_rejected() {
    let (ca, leaf, _sk, _) = gen_ca_and_leaf();
    let (_c2, _l2, other, _) = gen_ca_and_leaf();
    let now = 1_700_000_000i64;
    let crl_der = build_crl(&other, &ca, &[&leaf.serial], now);
    assert!(Crl::parse(&crl_der, &ca).is_err());
}

/// Inside the update window of the CRLs rcgen builds.
const RCGEN_CRL_NOW: i64 = 1_705_276_800;

/// rcgen needs the original certificate and key to sign a CRL.
struct CrlIssuer {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
    x509: X509,
}

fn crl_issuer() -> CrlIssuer {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "crl-ca.test");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let x509 = X509::parse(cert.der()).unwrap();
    CrlIssuer { cert, key, x509 }
}

fn issued_with_crl_url(issuer: &CrlIssuer, serial: u64, crl_url: &str, is_ca: bool) -> X509 {
    let mut params = rcgen::CertificateParams::new(vec!["leaf.test".to_string()]).unwrap();
    params.serial_number = Some(rcgen::SerialNumber::from(serial));
    params.crl_distribution_points = vec![rcgen::CrlDistributionPoint {
        uris: vec![crl_url.to_string()],
    }];
    if is_ca {
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    }
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, &issuer.cert, &issuer.key).unwrap();
    let x509 = X509::parse(cert.der()).unwrap();
    assert_eq!(x509.crl_urls, [crl_url]);
    x509
}

fn idp(url: &str, scope: Option<rcgen::CrlScope>) -> rcgen::CrlIssuingDistributionPoint {
    rcgen::CrlIssuingDistributionPoint {
        distribution_point: rcgen::CrlDistributionPoint {
            uris: vec![url.to_string()],
        },
        scope,
    }
}

/// Always carries an authority key identifier and a CRL number, and a reason code and
/// invalidity date per entry.
fn rcgen_crl(
    issuer: &CrlIssuer,
    revoked: &[u64],
    distribution_point: Option<rcgen::CrlIssuingDistributionPoint>,
) -> Vec<u8> {
    let params = rcgen::CertificateRevocationListParams {
        this_update: rcgen::date_time_ymd(2024, 1, 1),
        next_update: rcgen::date_time_ymd(2024, 2, 1),
        crl_number: rcgen::SerialNumber::from(782u64),
        issuing_distribution_point: distribution_point,
        revoked_certs: revoked
            .iter()
            .map(|&serial| rcgen::RevokedCertParams {
                serial_number: rcgen::SerialNumber::from(serial),
                revocation_time: rcgen::date_time_ymd(2024, 1, 1),
                reason_code: Some(rcgen::RevocationReason::KeyCompromise),
                invalidity_date: Some(rcgen::date_time_ymd(2023, 12, 31)),
            })
            .collect(),
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    };
    params
        .signed_by(&issuer.cert, &issuer.key)
        .unwrap()
        .der()
        .to_vec()
}

#[test]
/// With the extensions public CAs attach.
fn crl_with_standard_extensions_is_read() {
    let issuer = crl_issuer();
    let url = "http://crl.test/7.crl";
    let revoked = issued_with_crl_url(&issuer, 0x1001, url, false);
    let good = issued_with_crl_url(&issuer, 0x1002, url, false);
    for distribution_point in [None, Some(idp(url, Some(rcgen::CrlScope::UserCertsOnly)))] {
        let with_idp = distribution_point.is_some();
        let der = rcgen_crl(&issuer, &[0x1001], distribution_point);
        let crl = Crl::parse(&der, &issuer.x509)
            .unwrap_or_else(|e| panic!("배포 지점 확장 {with_idp}: 목록을 읽어야 한다: {e}"));
        assert_eq!(
            crl.status(&revoked, RCGEN_CRL_NOW),
            RevocationStatus::Revoked
        );
        assert_eq!(crl.status(&good, RCGEN_CRL_NOW), RevocationStatus::Good);
    }
}

#[test]
/// The shard does not list this certificate, so treating it as good would hide a revocation.
fn crl_shard_for_another_distribution_point_does_not_vouch() {
    let issuer = crl_issuer();
    let leaf = issued_with_crl_url(&issuer, 0x2001, "http://crl.test/7.crl", false);
    let shard = |url: &str| rcgen_crl(&issuer, &[0x2002], Some(idp(url, None)));
    let other = shard("http://crl.test/8.crl");
    let other = Crl::parse(&other, &issuer.x509).unwrap();
    assert!(!other.covers(&leaf));
    assert_eq!(
        other.status(&leaf, RCGEN_CRL_NOW),
        RevocationStatus::Unknown
    );
    let own = shard("http://crl.test/7.crl");
    let own = Crl::parse(&own, &issuer.x509).unwrap();
    assert!(own.covers(&leaf));
    assert_eq!(own.status(&leaf, RCGEN_CRL_NOW), RevocationStatus::Good);
}

#[test]
fn crl_scope_follows_certificate_kind() {
    let issuer = crl_issuer();
    let url = "http://crl.test/7.crl";
    let leaf = issued_with_crl_url(&issuer, 0x3001, url, false);
    let sub_ca = issued_with_crl_url(&issuer, 0x3002, url, true);
    let scoped = |scope| rcgen_crl(&issuer, &[], Some(idp(url, Some(scope))));

    let users = scoped(rcgen::CrlScope::UserCertsOnly);
    let users = Crl::parse(&users, &issuer.x509).unwrap();
    assert_eq!(users.status(&leaf, RCGEN_CRL_NOW), RevocationStatus::Good);
    assert_eq!(
        users.status(&sub_ca, RCGEN_CRL_NOW),
        RevocationStatus::Unknown
    );

    let cas = scoped(rcgen::CrlScope::CaCertsOnly);
    let cas = Crl::parse(&cas, &issuer.x509).unwrap();
    assert_eq!(cas.status(&leaf, RCGEN_CRL_NOW), RevocationStatus::Unknown);
    assert_eq!(cas.status(&sub_ca, RCGEN_CRL_NOW), RevocationStatus::Good);
}

#[test]
/// Unknown critical extensions, the delta CRL indicator, and scope markers this side does not
/// handle. Unknown non-critical extensions are skipped.
fn crl_extensions_it_cannot_interpret_are_rejected() {
    let (ca, leaf, sk, _) = gen_ca_and_leaf();
    let now = 1_700_000_000i64;
    let unknown_oid: &[u8] = &[0x2a, 0x03, 0x04];
    let null = [0x05, 0x00];
    let delta = |critical| ext(OID_DELTA_CRL_INDICATOR, critical, &tlv(der::INTEGER, &[5]));
    let scope = |fields: &[u8]| ext(OID_ISSUING_DISTRIBUTION_POINT, true, &seq(fields));
    let full_name = tlv(
        der::context(0),
        &tlv(der::context(0), &tlv(0x86, b"http://crl.test/7.crl")),
    );
    let relative_name = tlv(
        der::context(0),
        &tlv(der::context(1), &tlv(der::SEQUENCE, &[])),
    );

    let rejected: Vec<(&str, Vec<Vec<u8>>, Vec<Vec<u8>>)> = vec![
        (
            "모르는 필수 목록 확장",
            vec![],
            vec![ext(unknown_oid, true, &null)],
        ),
        (
            "모르는 필수 항목 확장",
            vec![ext(unknown_oid, true, &null)],
            vec![],
        ),
        ("필수 표시가 붙은 델타 목록", vec![], vec![delta(true)]),
        ("필수 표시가 없는 델타 목록", vec![], vec![delta(false)]),
        ("간접 목록", vec![], vec![scope(&tlv(0x84, &[0xFF]))]),
        (
            "일부 사유만 싣는 목록",
            vec![],
            vec![scope(&tlv(0x83, &[0x07, 0x80]))],
        ),
        ("속성 인증서 목록", vec![], vec![scope(&tlv(0x85, &[0xFF]))]),
        (
            "상대 이름으로 적은 배포 지점",
            vec![],
            vec![scope(&relative_name)],
        ),
        (
            "리프와 CA를 함께 고른 범위",
            vec![],
            vec![scope(&[tlv(0x81, &[0xFF]), tlv(0x82, &[0xFF])].concat())],
        ),
        (
            "순서가 뒤바뀐 범위 필드",
            vec![],
            vec![scope(&[tlv(0x81, &[0xFF]), full_name.clone()].concat())],
        ),
        (
            "두 번 나온 목록 확장",
            vec![],
            vec![
                ext(unknown_oid, false, &null),
                ext(unknown_oid, false, &null),
            ],
        ),
    ];
    for (case, entry_extensions, crl_extensions) in rejected {
        let der = build_crl_v2(&sk, &ca, &[0x7f], &entry_extensions, &crl_extensions, now);
        assert!(Crl::parse(&der, &ca).is_err(), "{case}: 거부해야 한다");
    }

    let tolerated = build_crl_v2(
        &sk,
        &ca,
        &[0x7f],
        &[ext(unknown_oid, false, &null)],
        &[ext(unknown_oid, false, &null)],
        now,
    );
    let crl = Crl::parse(&tolerated, &ca).expect("필수가 아닌 모르는 확장은 넘겨야 한다");
    assert_eq!(crl.status(&leaf, now), RevocationStatus::Good);
}

#[test]
/// The same number even when the certificate and the CRL write it differently.
fn crl_serial_comparison_ignores_leading_zeros() {
    let (ca, leaf, sk, _) = gen_ca_and_leaf();
    let now = 1_700_000_000i64;
    let der = build_crl(&sk, &ca, &[&[0x00, 0x01, 0x02]], now);
    let crl = Crl::parse(&der, &ca).unwrap();
    let mut padded = leaf.clone();
    padded.serial = vec![0x01, 0x02];
    assert_eq!(crl.status(&padded, now), RevocationStatus::Revoked);
}
