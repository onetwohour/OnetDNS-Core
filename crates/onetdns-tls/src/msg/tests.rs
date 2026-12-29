use super::*;
use crate::tls12::{EXT_EC_POINT_FORMATS, EXT_EXTENDED_MASTER_SECRET, EXT_RENEGOTIATION_INFO};

#[test]
fn client_hello_roundtrip_with_extensions() {
    let ch = ClientHello {
        legacy_version: TLS12,
        random: [0x11; 32],
        session_id: vec![0xAB; 32],
        cipher_suites: vec![TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256],
        compression_methods: vec![0],
        extensions: vec![
            Extension::supported_versions_client(&[TLS13]),
            Extension::server_name("dns.example.com"),
            Extension::key_share_client(&[(X25519, vec![0x42; 32])]),
            Extension::alpn(&[b"dot", b"h2"]),
        ],
    };
    let body = ch.encode();
    let back = ClientHello::parse(&body).unwrap();
    assert_eq!(back, ch);

    assert_eq!(
        back.ext(EXT_SUPPORTED_VERSIONS)
            .unwrap()
            .as_supported_versions_client(),
        Some(vec![TLS13])
    );
    assert_eq!(
        back.ext(EXT_SERVER_NAME)
            .unwrap()
            .as_server_name()
            .as_deref(),
        Some("dns.example.com")
    );
    let ks = back
        .ext(EXT_KEY_SHARE)
        .unwrap()
        .as_key_share_client()
        .unwrap();
    assert_eq!(ks.len(), 1);
    assert_eq!(ks[0].0, X25519);
    assert_eq!(ks[0].1, vec![0x42; 32]);
    assert_eq!(
        back.ext(EXT_ALPN).unwrap().as_alpn().unwrap(),
        vec![b"dot".to_vec(), b"h2".to_vec()]
    );
}

#[test]
fn server_hello_roundtrip() {
    let sh = ServerHello {
        legacy_version: TLS12,
        random: [0x55; 32],
        session_id_echo: vec![0xAB; 32],
        cipher_suite: TLS_AES_128_GCM_SHA256,
        extensions: vec![
            Extension::supported_versions_server(TLS13),
            Extension::key_share_server(X25519, &[0x99; 32]),
        ],
    };
    let body = sh.encode();
    let back = ServerHello::parse(&body).unwrap();
    assert_eq!(back, sh);
    assert_eq!(
        back.ext(EXT_SUPPORTED_VERSIONS)
            .unwrap()
            .as_supported_versions_server(),
        Some(TLS13)
    );
    let (g, k) = back
        .ext(EXT_KEY_SHARE)
        .unwrap()
        .as_key_share_server()
        .unwrap();
    assert_eq!(g, X25519);
    assert_eq!(k, vec![0x99; 32]);
}

#[test]
fn handshake_wrapping() {
    let ch = ClientHello {
        legacy_version: TLS12,
        random: [0; 32],
        session_id: vec![],
        cipher_suites: vec![TLS_AES_128_GCM_SHA256],
        compression_methods: vec![0],
        extensions: vec![Extension::supported_versions_client(&[TLS13])],
    };
    let hs = ch.to_handshake();
    assert_eq!(hs.msg_type, HandshakeType::ClientHello);
    let back = ClientHello::from_handshake(&hs).unwrap();
    assert_eq!(back, ch);
}

#[test]
/// As an out-of-order message.
fn wrong_handshake_type_rejected() {
    let hs = HandshakeMsg::new(HandshakeType::Finished, vec![0; 10]);
    assert_eq!(
        ClientHello::from_handshake(&hs),
        Err(TlsError::UnexpectedMessage)
    );
    assert_eq!(
        ServerHello::from_handshake(&hs),
        Err(TlsError::UnexpectedMessage)
    );
}

#[test]
/// Accepting them would let implementation differences steer negotiation.
fn noncanonical_extensions_and_hello_fields_are_rejected() {
    let extension = Extension::supported_versions_server(TLS13);
    let mut encoded = Writer::new();
    extension.encode_into(&mut encoded);
    extension.encode_into(&mut encoded);
    assert!(Extension::parse_list(&encoded.buf).is_err());
    let mut vector = Writer::new();
    vector.vec16(|writer| extension.encode_into(writer));
    assert_eq!(
        Extension::parse_vector(&vector.buf).unwrap(),
        vec![extension]
    );
    vector.buf.push(0);
    assert!(Extension::parse_vector(&vector.buf).is_err());

    let with_trailing = Extension::new(EXT_SUPPORTED_VERSIONS, vec![0x03, 0x04, 0]);
    assert_eq!(with_trailing.as_supported_versions_server(), None);
    let empty_alpn = Extension::new(EXT_ALPN, vec![0, 1, 0]);
    assert_eq!(empty_alpn.as_alpn(), None);

    let mut sh = ServerHello {
        legacy_version: TLS12,
        random: [0; 32],
        session_id_echo: Vec::new(),
        cipher_suite: TLS_AES_128_GCM_SHA256,
        extensions: vec![
            Extension::supported_versions_server(TLS13),
            Extension::key_share_server(X25519, &[1; 32]),
        ],
    };
    let hello = hello_with(vec![Extension::alpn(&[b"h2"])]);
    assert_eq!(sh.validate_tls13(&hello, false), Ok(()));
    sh.extensions.push(Extension::alpn(&[b"h2"]));
    assert_eq!(
        sh.validate_tls13(&hello, false),
        Err(TlsError::IllegalParameter)
    );

    let mut body = sh.encode();
    let compression_offset = 2 + 32 + 1 + sh.session_id_echo.len() + 2;
    body[compression_offset] = 1;
    assert_eq!(ServerHello::parse(&body), Err(TlsError::IllegalParameter));
}

#[test]
/// Each reason matches the alert RFC 8446 sets.
fn tls13_server_hello_rejections_name_their_alert() {
    let hello = hello_with(vec![
        Extension::supported_versions_client(&[TLS13]),
        Extension::alpn(&[b"dot"]),
    ]);
    let base = ServerHello {
        legacy_version: TLS12,
        random: [0; 32],
        session_id_echo: Vec::new(),
        cipher_suite: TLS_AES_128_GCM_SHA256,
        extensions: vec![
            Extension::supported_versions_server(TLS13),
            Extension::key_share_server(X25519, &[1; 32]),
        ],
    };
    assert_eq!(base.validate_tls13(&hello, false), Ok(()));
    assert_eq!(base.validate_tls13(&hello, true), Ok(()));

    let with = |change: &dyn Fn(&mut ServerHello)| {
        let mut sh = base.clone();
        change(&mut sh);
        sh
    };
    let replace_versions = |data: Vec<u8>| {
        move |sh: &mut ServerHello| {
            sh.extensions[0] = Extension::new(EXT_SUPPORTED_VERSIONS, data.clone())
        }
    };
    assert_eq!(
        with(&|sh| sh.legacy_version = 0x0301).validate_tls13(&hello, false),
        Ok(()),
        "지원 버전 확장이 있으면 legacy_version 은 보지 않는다"
    );
    let cases: [(&str, ServerHello, bool, TlsError); 9] = [
        (
            "legacy_version 이 SSL 3.0 이하",
            with(&|sh| sh.legacy_version = 0x0300),
            false,
            TlsError::ProtocolVersion,
        ),
        (
            "세션 번호를 되비추지 않음",
            with(&|sh| sh.session_id_echo = vec![1; 32]),
            false,
            TlsError::IllegalParameter,
        ),
        (
            "지원 버전 확장 없음",
            with(&|sh| {
                sh.extensions.remove(0);
            }),
            false,
            TlsError::MissingExtension,
        ),
        (
            "지원 버전 확장 형식이 깨짐",
            with(&replace_versions(vec![0x03])),
            false,
            TlsError::Decode,
        ),
        (
            "1.3 이 아닌 버전을 고름",
            with(&replace_versions(vec![0x03, 0x03])),
            false,
            TlsError::IllegalParameter,
        ),
        (
            "제안한 확장을 올 수 없는 자리에 보냄",
            with(&|sh| sh.extensions.push(Extension::alpn(&[b"dot"]))),
            false,
            TlsError::IllegalParameter,
        ),
        (
            "제안하지 않은 확장을 보냄",
            with(&|sh| sh.extensions.push(Extension::new(0x1234, Vec::new()))),
            false,
            TlsError::UnsupportedExtension,
        ),
        (
            "ServerHello 에 쿠키",
            with(&|sh| sh.extensions.push(Extension::cookie(b"cookie"))),
            false,
            TlsError::UnsupportedExtension,
        ),
        (
            "HelloRetryRequest 에 재개 응답",
            with(&|sh| sh.extensions.push(Extension::pre_shared_key_server(0))),
            true,
            TlsError::UnsupportedExtension,
        ),
    ];
    for (case, sh, hrr, expected) in cases {
        assert_eq!(sh.validate_tls13(&hello, hrr), Err(expected), "{case}");
    }

    let cookie = with(&|sh| sh.extensions.push(Extension::cookie(b"cookie")));
    assert_eq!(
        cookie.validate_tls13(&hello, true),
        Ok(()),
        "HelloRetryRequest 의 쿠키는 제안하지 않았어도 받아야 한다"
    );
}

#[test]
/// The chosen group must be among the supported groups with no key share sent in the first
/// hello, and the request must change something in the hello.
fn hello_retry_request_may_select_another_offered_group_or_carry_only_a_cookie() {
    let hello = hello_with(vec![
        Extension::supported_versions_client(&[TLS13]),
        Extension::supported_groups(&[X25519, SECP256R1]),
        Extension::key_share_client(&[(X25519, vec![1; 32])]),
    ]);
    let retry = |extensions: Vec<Extension>| ServerHello {
        legacy_version: TLS12,
        random: HRR_RANDOM,
        session_id_echo: Vec::new(),
        cipher_suite: TLS_AES_128_GCM_SHA256,
        extensions: [
            vec![Extension::supported_versions_server(TLS13)],
            extensions,
        ]
        .concat(),
    };
    assert_eq!(
        retry(vec![Extension::key_share_hrr(SECP256R1)]).validate_retry_request(&hello),
        Ok(Some(SECP256R1))
    );
    assert_eq!(
        retry(vec![Extension::cookie(b"cookie")]).validate_retry_request(&hello),
        Ok(None),
        "쿠키만 담은 요청에는 첫 키 공유를 그대로 보낸다"
    );
    for (case, extensions) in [
        (
            "이미 키 공유를 보낸 곡선",
            vec![Extension::key_share_hrr(X25519)],
        ),
        (
            "제안하지 않은 곡선",
            vec![Extension::key_share_hrr(SECP384R1)],
        ),
        ("바꿀 것이 없는 요청", Vec::new()),
    ] {
        assert_eq!(
            retry(extensions).validate_retry_request(&hello),
            Err(TlsError::IllegalParameter),
            "{case}"
        );
    }

    let answer = ServerHello {
        random: [0; 32],
        ..retry(vec![Extension::key_share_server(SECP256R1, &[4; 65])])
    };
    assert_eq!(
        answer.key_share(&[X25519, SECP256R1]),
        Ok((SECP256R1, vec![4; 65]))
    );
    assert_eq!(
        answer.key_share(&[X25519]),
        Err(TlsError::IllegalParameter),
        "키 공유를 보내지 않은 곡선으로 답하면 안 된다"
    );
    assert_eq!(answer.key_share(&[]), Err(TlsError::IllegalParameter));
}

#[test]
fn selected_alpn_names_the_reason_for_rejection() {
    let offered = vec![b"dot".to_vec(), b"h2".to_vec()];
    assert_eq!(
        Extension::alpn(&[b"h2"]).selected_alpn(&offered),
        Ok(b"h2".to_vec())
    );
    for (case, extension, ours, expected) in [
        (
            "제안하지 않은 확장",
            Extension::alpn(&[b"h2"]),
            Vec::new(),
            TlsError::UnsupportedExtension,
        ),
        (
            "형식이 깨진 목록",
            Extension::new(EXT_ALPN, vec![0, 1, 0]),
            offered.clone(),
            TlsError::Decode,
        ),
        (
            "프로토콜 둘",
            Extension::alpn(&[b"dot", b"h2"]),
            offered.clone(),
            TlsError::IllegalParameter,
        ),
        (
            "제안하지 않은 프로토콜",
            Extension::alpn(&[b"h3"]),
            offered.clone(),
            TlsError::IllegalParameter,
        ),
    ] {
        assert_eq!(extension.selected_alpn(&ours), Err(expected), "{case}");
    }
}

#[test]
/// The binder's coverage would be wrong.
fn tls13_psk_extension_must_be_last() {
    let mut ch = ClientHello {
        legacy_version: TLS12,
        random: [0; 32],
        session_id: Vec::new(),
        cipher_suites: vec![TLS_AES_128_GCM_SHA256],
        compression_methods: vec![0],
        extensions: vec![
            Extension::supported_versions_client(&[TLS13]),
            Extension::psk_key_exchange_modes(&[PSK_DHE_KE]),
            Extension::pre_shared_key_client(b"ticket", 0, 32),
            Extension::server_name("dns.example"),
        ],
    };
    assert_eq!(ch.validate_tls13(), Err(TlsError::IllegalParameter));
    ch.extensions.swap(2, 3);
    assert_eq!(ch.validate_tls13(), Ok(()));
}

#[test]
fn tls13_psk_identity_and_binder_minimums_are_enforced() {
    assert!(Extension::pre_shared_key_client(b"", 0, 32)
        .as_pre_shared_key_client()
        .is_none());
    assert!(Extension::pre_shared_key_client(b"ticket", 0, 31)
        .as_pre_shared_key_client()
        .is_none());
    assert!(Extension::pre_shared_key_client(b"ticket", 0, 32)
        .as_pre_shared_key_client()
        .is_some());
}

#[test]
fn tls13_retry_client_hello_preserves_the_first_context() {
    let first = ClientHello {
        legacy_version: TLS12,
        random: [7; 32],
        session_id: vec![9; 32],
        cipher_suites: vec![TLS_AES_128_GCM_SHA256],
        compression_methods: vec![0],
        extensions: vec![
            Extension::supported_versions_client(&[TLS13]),
            Extension::supported_groups(&[X25519]),
            Extension::signature_algorithms(&[ECDSA_SECP256R1_SHA256]),
            Extension::key_share_client(&[]),
            Extension::server_name("dns.example"),
            Extension::psk_key_exchange_modes(&[PSK_DHE_KE]),
            Extension::early_data(),
            Extension::pre_shared_key_client(b"ticket", 1, 32),
        ],
    };
    let mut retry = first.clone();
    *retry
        .extensions
        .iter_mut()
        .find(|extension| extension.ext_type == EXT_KEY_SHARE)
        .unwrap() = Extension::key_share_client(&[(X25519, vec![3; 32])]);
    retry
        .extensions
        .retain(|extension| extension.ext_type != EXT_EARLY_DATA);
    let psk_at = retry.extensions.len() - 1;
    retry
        .extensions
        .insert(psk_at, Extension::cookie(b"retry-cookie"));
    *retry.extensions.last_mut().unwrap() = Extension::pre_shared_key_client(b"ticket", 2, 32);
    assert_eq!(retry.validate_tls13(), Ok(()));
    assert!(retry.is_valid_retry_of(&first));

    let mut changed_name = retry.clone();
    *changed_name
        .extensions
        .iter_mut()
        .find(|extension| extension.ext_type == EXT_SERVER_NAME)
        .unwrap() = Extension::server_name("other.example");
    assert!(!changed_name.is_valid_retry_of(&first));

    let mut new_psk = retry.clone();
    *new_psk.extensions.last_mut().unwrap() =
        Extension::pre_shared_key_client(b"other-ticket", 2, 32);
    assert!(!new_psk.is_valid_retry_of(&first));

    let mut retained_early_data = retry;
    let psk_at = retained_early_data.extensions.len() - 1;
    retained_early_data
        .extensions
        .insert(psk_at, Extension::early_data());
    assert!(!retained_early_data.is_valid_retry_of(&first));
}

fn hello_with(extensions: Vec<Extension>) -> ClientHello {
    ClientHello {
        legacy_version: TLS12,
        random: [0; 32],
        session_id: Vec::new(),
        cipher_suites: vec![TLS_AES_128_GCM_SHA256],
        compression_methods: vec![0],
        extensions,
    }
}

#[test]
/// Extensions this stack does not interpret are not looked into.
fn client_hello_rejects_malformed_extensions_it_interprets() {
    let interpreted = [
        Extension::server_name("dns.example"),
        Extension::supported_groups(&[X25519]),
        Extension::signature_algorithms(&[ECDSA_SECP256R1_SHA256]),
        Extension::alpn(&[b"dot"]),
        Extension::new(EXT_EXTENDED_MASTER_SECRET, Vec::new()),
        Extension::early_data(),
        Extension::supported_versions_client(&[TLS13]),
        Extension::cookie(b"cookie"),
        Extension::psk_key_exchange_modes(&[PSK_DHE_KE]),
        Extension::key_share_client(&[(X25519, vec![1; 32])]),
        Extension::new(EXT_RENEGOTIATION_INFO, vec![0]),
        Extension::new(EXT_EC_POINT_FORMATS, vec![1, 0]),
        Extension::pre_shared_key_client(b"ticket", 0, 32),
    ];
    for extension in interpreted {
        let ext_type = extension.ext_type;
        assert_eq!(
            extension.client_hello_syntax_ok(),
            Some(true),
            "확장 {ext_type}: 정상 형식이어야 한다"
        );
        assert!(
            ClientHello::parse(&hello_with(vec![extension.clone()]).encode()).is_ok(),
            "확장 {ext_type}: 정상 형식이 실린 ClientHello 는 읽어야 한다"
        );
        let mut trailing = extension;
        trailing.data.push(0);
        assert_eq!(
            trailing.client_hello_syntax_ok(),
            Some(false),
            "확장 {ext_type}: 뒤에 바이트가 남으면 형식이 깨진 것이다"
        );
        assert_eq!(
            ClientHello::parse(&hello_with(vec![trailing]).encode()),
            Err(TlsError::Decode),
            "확장 {ext_type}: 형식이 깨진 확장이 실린 ClientHello 는 거부해야 한다"
        );
    }

    let wrong_length = [
        Extension::new(EXT_SUPPORTED_GROUPS, vec![0, 0]),
        Extension::new(EXT_SUPPORTED_GROUPS, vec![0, 1, 0x1d]),
        Extension::new(EXT_SIGNATURE_ALGORITHMS, vec![0, 0]),
        Extension::new(EXT_ALPN, vec![0, 1, 0]),
        Extension::new(EXT_SUPPORTED_VERSIONS, vec![0]),
        Extension::new(EXT_COOKIE, vec![0, 0]),
        Extension::new(EXT_PSK_KEY_EXCHANGE_MODES, vec![0]),
        Extension::key_share_client(&[(X25519, Vec::new())]),
        Extension::pre_shared_key_client(b"ticket", 0, 31),
        Extension::new(EXT_EC_POINT_FORMATS, vec![0]),
    ];
    for extension in wrong_length {
        assert_eq!(
            ClientHello::parse(&hello_with(vec![extension.clone()]).encode()),
            Err(TlsError::Decode),
            "{extension:?}: 규격이 정한 길이를 어기면 거부해야 한다"
        );
    }

    let ignored = hello_with(vec![
        Extension::new(0x0a0a, vec![0xff; 3]),
        Extension::new(0xfe0d, vec![0x00]),
        Extension::new(0x0039, vec![0xff, 0xff]),
    ]);
    assert!(ignored
        .extensions
        .iter()
        .all(|extension| extension.client_hello_syntax_ok().is_none()));
    assert_eq!(
        ClientHello::parse(&ignored.encode()),
        Ok(ignored),
        "해석하지 않는 확장은 내용이 무엇이든 받아들여야 한다"
    );
}

#[test]
/// Well-formed but with no usable name is accepted.
fn server_name_list_must_be_well_formed() {
    let list = |entries: &[(u8, &[u8])]| {
        let mut w = Writer::new();
        w.vec16(|w| {
            for (name_type, name) in entries {
                w.u8(*name_type);
                w.vec16(|w| w.bytes(name));
            }
        });
        Extension::new(EXT_SERVER_NAME, w.buf)
    };
    for (case, extension) in [
        ("빈 목록", list(&[])),
        ("빈 호스트 이름", list(&[(0, b"")])),
        (
            "호스트 이름 두 개",
            list(&[(0, b"a.example"), (0, b"b.example")]),
        ),
        (
            "길이가 잘린 항목",
            Extension::new(EXT_SERVER_NAME, vec![0, 3, 0, 0, 5]),
        ),
    ] {
        assert_eq!(extension.client_hello_syntax_ok(), Some(false), "{case}");
        assert_eq!(extension.as_server_name(), None, "{case}");
    }

    let mixed = list(&[(1, b"opaque"), (0, b"dns.example")]);
    assert_eq!(mixed.as_server_name().as_deref(), Some("dns.example"));
    for (case, extension) in [
        ("다른 종류만 있는 목록", list(&[(1, b"opaque")])),
        ("UTF-8 이 아닌 이름", list(&[(0, &[0xff, 0xfe])])),
    ] {
        assert_eq!(extension.client_hello_syntax_ok(), Some(true), "{case}");
        assert_eq!(extension.as_server_name(), None, "{case}");
    }
}

#[test]
/// Without a PSK offer, signature_algorithms and supported_groups; with one,
/// psk_key_exchange_modes; supported_groups and key_share go together.
fn tls13_hello_requires_the_extensions_rfc_8446_mandates() {
    let versions = || Extension::supported_versions_client(&[TLS13]);
    let groups = || Extension::supported_groups(&[X25519]);
    let schemes = || Extension::signature_algorithms(&[ECDSA_SECP256R1_SHA256]);
    let shares = || Extension::key_share_client(&[(X25519, vec![1; 32])]);
    let modes = || Extension::psk_key_exchange_modes(&[PSK_DHE_KE]);
    let psk = || Extension::pre_shared_key_client(b"ticket", 0, 32);

    for (case, extensions, valid) in [
        (
            "완전한 ClientHello",
            vec![versions(), groups(), schemes(), shares()],
            true,
        ),
        (
            "빈 키 공유",
            vec![
                versions(),
                groups(),
                schemes(),
                Extension::key_share_client(&[]),
            ],
            true,
        ),
        ("키 공유 없음", vec![versions(), groups(), schemes()], false),
        (
            "지원 곡선 없음",
            vec![versions(), schemes(), shares()],
            false,
        ),
        (
            "서명 방식 없음",
            vec![versions(), groups(), shares()],
            false,
        ),
        ("재개만 제안", vec![versions(), modes(), psk()], true),
        (
            "재개 제안의 서명 방식 생략",
            vec![versions(), groups(), shares(), modes(), psk()],
            true,
        ),
        (
            "재개 방식 없는 재개 제안",
            vec![versions(), groups(), schemes(), shares(), psk()],
            false,
        ),
        (
            "재개 제안의 키 공유 없음",
            vec![versions(), groups(), modes(), psk()],
            false,
        ),
    ] {
        let expected = if valid {
            Ok(())
        } else {
            Err(TlsError::MissingExtension)
        };
        assert_eq!(hello_with(extensions).validate_tls13(), expected, "{case}");
    }

    let complete = || hello_with(vec![versions(), groups(), schemes(), shares()]);
    let mut tls10_legacy = complete();
    tls10_legacy.legacy_version = 0x0301;
    assert_eq!(
        tls10_legacy.validate_tls13(),
        Ok(()),
        "지원 버전 확장이 있으면 legacy_version 은 보지 않는다"
    );
    let mut ssl3_legacy = complete();
    ssl3_legacy.legacy_version = 0x0300;
    let without_versions = hello_with(vec![groups(), schemes(), shares()]);
    let mut compressed = complete();
    compressed.compression_methods = vec![1, 0];
    for (case, hello, expected) in [
        (
            "legacy_version 이 SSL 3.0 이하",
            ssl3_legacy,
            TlsError::ProtocolVersion,
        ),
        (
            "지원 버전에 1.3 이 없음",
            without_versions,
            TlsError::ProtocolVersion,
        ),
        (
            "압축 방식이 null 하나가 아님",
            compressed,
            TlsError::IllegalParameter,
        ),
    ] {
        assert_eq!(hello.validate_tls13(), Err(expected), "{case}");
    }
}

#[test]
fn tls_parsers_no_panic_on_adversarial_input() {
    use crate::cert::{CertificateList, CertificateRequestMsg, CertificateVerify};
    use crate::handshake::HandshakeMsg;
    use crate::record::TlsRecord;
    use crate::x509::X509;

    let feed = |b: &[u8]| {
        let _ = TlsRecord::parse(b);
        let _ = HandshakeMsg::parse(b);
        let _ = ClientHello::parse(b);
        let _ = ServerHello::parse(b);
        let _ = Extension::parse_list(b);
        let _ = NewSessionTicket::parse(b);
        let _ = CertificateList::tls13(b);
        let _ = CertificateList::tls12(b).map(|list| list.iter().count());
        let _ = CertificateRequestMsg::parse(b);
        let _ = CertificateVerify::parse(b);
        let _ = X509::parse(b);
    };

    let mut seed: u32 = 0x9e37_79b9;
    let mut rng = || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    for _ in 0..20000 {
        let len = (rng() % 96) as usize;
        let v: Vec<u8> = (0..len).map(|_| (rng() & 0xff) as u8).collect();
        feed(&v);
    }

    let ch = ClientHello {
        legacy_version: TLS12,
        random: [0x11; 32],
        session_id: vec![0xAB; 32],
        cipher_suites: vec![TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256],
        compression_methods: vec![0],
        extensions: vec![
            Extension::supported_versions_client(&[TLS13]),
            Extension::server_name("dns.example.com"),
            Extension::key_share_client(&[(X25519, vec![0x42; 32])]),
            Extension::alpn(&[b"dot", b"h2"]),
        ],
    };
    let sh = ServerHello {
        legacy_version: TLS12,
        random: [0x55; 32],
        session_id_echo: vec![0xAB; 32],
        cipher_suite: TLS_AES_128_GCM_SHA256,
        extensions: vec![
            Extension::supported_versions_server(TLS13),
            Extension::key_share_server(X25519, &[0x99; 32]),
        ],
    };
    let hs = HandshakeMsg::new(HandshakeType::ClientHello, ch.encode());

    let frag = hs.encode();
    let mut rec = vec![22u8, 0x03, 0x03];
    rec.extend_from_slice(&(frag.len() as u16).to_be_bytes());
    rec.extend_from_slice(&frag);

    let valids: Vec<Vec<u8>> = vec![ch.encode(), sh.encode(), hs.encode(), rec];
    for v in &valids {
        for cut in 0..=v.len() {
            feed(&v[..cut]);
            if cut < v.len() {
                let mut m = v.clone();
                m[cut] ^= 0xff;
                feed(&m);
            }
        }
    }
}
