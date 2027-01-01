use super::*;
use crate::testing::{rsa_certificate, rsa_signer};

#[test]
fn certificate_list_roundtrip() {
    let chain = vec![vec![0xAA; 50], vec![0xBB; 30]];
    let message = certificate_message(&chain);
    let back = CertificateList::tls13(&message.body).unwrap();
    assert_eq!(back.iter().collect::<Vec<_>>(), chain);
    assert_eq!(back.leaf().unwrap().len(), 50);
    assert!(!back.is_empty());

    let mut extended = Writer::new();
    extended.vec8(|_| {});
    extended.vec24(|w| {
        w.vec24(|w| w.bytes(&[1, 2]));
        w.vec16(|w| w.bytes(&[0, 5, 0, 0]));
        w.vec24(|w| w.bytes(&[3]));
        w.vec16(|_| {});
    });
    let extended = CertificateList::tls13(&extended.buf).unwrap();
    assert_eq!(
        extended.iter().collect::<Vec<_>>(),
        [&[1u8, 2][..], &[3]],
        "항목 확장을 인증서로 읽었습니다"
    );
}

#[test]
fn certificate_list_rejects_trailing_bytes_empty_entries_and_a_context() {
    let valid = certificate_message(&[vec![1]]).body;
    assert!(CertificateList::tls13(&valid).is_ok());
    let mut trailing = valid.clone();
    trailing.push(0);
    assert_eq!(
        CertificateList::tls13(&trailing).err(),
        Some(TlsError::Decode)
    );
    let empty = certificate_message(&[vec![1], Vec::new()]).body;
    assert_eq!(CertificateList::tls13(&empty).err(), Some(TlsError::Decode));

    let mut context = valid.clone();
    context[0] = 1;
    context.insert(1, 7);
    assert_eq!(
        CertificateList::tls13(&context).err(),
        Some(TlsError::IllegalParameter),
        "요청 맥락이 든 Certificate 를 받아들였습니다"
    );
}

#[test]
fn certificate_verify_roundtrip() {
    let cv = CertificateVerify {
        algorithm: consts::ED25519,
        signature: vec![0x11; 64],
    };
    let body = cv.encode();
    assert_eq!(CertificateVerify::parse(&body).unwrap(), cv);

    let mut trailing = body;
    trailing.push(0);
    assert!(CertificateVerify::parse(&trailing).is_err());
    assert!(CertificateVerify::parse(&[0x08, 0x07, 0, 0]).is_err());

    let mut request = CertificateRequestMsg::standard().encode();
    request.push(0);
    assert!(CertificateRequestMsg::parse(&request).is_err());
}

#[test]
fn tls13_certificate_verify_requires_a_requested_non_pkcs1_scheme() {
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use p256::pkcs8::DecodePrivateKey;

    assert!(tls13_signature_scheme_allowed(
        consts::ED25519,
        &REQUESTED_SIGNATURE_SCHEMES
    ));
    assert!(!tls13_signature_scheme_allowed(
        consts::RSA_PKCS1_SHA256,
        &REQUESTED_SIGNATURE_SCHEMES
    ));
    assert!(!tls13_signature_scheme_allowed(
        consts::RSA_PSS_RSAE_SHA512,
        &REQUESTED_SIGNATURE_SCHEMES
    ));

    let ck = rcgen::generate_simple_self_signed(vec!["dns.test".to_string()]).unwrap();
    let peer = crate::x509::X509::parse(ck.cert.der().as_ref()).unwrap();
    let secret = p256::SecretKey::from_pkcs8_der(&ck.key_pair.serialize_der()).unwrap();
    let content = certificate_verify_content(&[0x5a; 32], true);
    let signature: Signature = SigningKey::from(secret).sign(&content);
    let cv = |algorithm| CertificateVerify {
        algorithm,
        signature: signature.to_der().as_bytes().to_vec(),
    };

    assert_eq!(
        cv(consts::ECDSA_SECP256R1_SHA256).verify_tls13(
            &peer,
            &[consts::ECDSA_SECP256R1_SHA256],
            &content
        ),
        Ok(())
    );
    assert_eq!(
        cv(consts::ECDSA_SECP256R1_SHA256).verify_tls13(&peer, &[consts::ED25519], &content),
        Err(TlsError::IllegalParameter),
        "알리지 않은 방식"
    );

    let (rsa_der, rsa_key) = rsa_certificate("dns.test");
    let rsa_peer = crate::x509::X509::parse(&rsa_der).unwrap();
    let rsa_cv = |scheme| CertificateVerify {
        algorithm: scheme,
        signature: rsa_signer(rsa_key.clone(), scheme)(&content),
    };
    assert_eq!(
        rsa_cv(consts::RSA_PSS_RSAE_SHA256).verify_tls13(
            &rsa_peer,
            &REQUESTED_SIGNATURE_SCHEMES,
            &content
        ),
        Ok(())
    );
    assert_eq!(
        rsa_cv(consts::RSA_PKCS1_SHA256).verify_tls13(
            &rsa_peer,
            &REQUESTED_SIGNATURE_SCHEMES,
            &content
        ),
        Err(TlsError::IllegalParameter),
        "알렸어도 RSA PKCS#1 은 1.3 서명에 쓸 수 없다"
    );
    assert_eq!(
        rsa_cv(consts::RSA_PSS_RSAE_SHA512).verify_tls13(
            &rsa_peer,
            &REQUESTED_SIGNATURE_SCHEMES,
            &content
        ),
        Err(TlsError::IllegalParameter),
        "서명이 맞아도 알리지 않은 방식"
    );
}

#[test]
fn handshake_certificate_request_needs_empty_context_and_signature_algorithms() {
    let standard = CertificateRequestMsg::standard();
    assert_eq!(
        standard.handshake_signature_algorithms(),
        Ok(REQUESTED_SIGNATURE_SCHEMES.to_vec())
    );
    let with_context = CertificateRequestMsg {
        context: vec![1],
        ..standard
    };
    assert_eq!(
        with_context.handshake_signature_algorithms(),
        Err(TlsError::IllegalParameter)
    );
    let without_algorithms = CertificateRequestMsg {
        context: Vec::new(),
        extensions: Vec::new(),
    };
    assert_eq!(
        without_algorithms.handshake_signature_algorithms(),
        Err(TlsError::MissingExtension)
    );
    let malformed = CertificateRequestMsg {
        context: Vec::new(),
        extensions: vec![crate::msg::Extension::new(
            consts::EXT_SIGNATURE_ALGORITHMS,
            vec![0, 1],
        )],
    };
    assert_eq!(
        malformed.handshake_signature_algorithms(),
        Err(TlsError::Decode)
    );
}

#[test]
fn cv_content_layout() {
    let th = [0xCDu8; 32];
    let c = certificate_verify_content(&th, true);
    assert_eq!(&c[..64], &[0x20u8; 64]);
    assert_eq!(&c[64..64 + 33], b"TLS 1.3, server CertificateVerify");
    assert_eq!(c[64 + 33], 0x00);
    assert_eq!(&c[64 + 34..], &th);

    assert_ne!(certificate_verify_content(&th, false), c);
}
