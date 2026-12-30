use super::*;
use crate::testing::{pad, respond, secretbox_seal, unsealed};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

fn txt_query(label: &[u8]) -> Vec<u8> {
    let mut packet = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    packet.push(label.len() as u8);
    packet.extend_from_slice(label);
    packet.extend_from_slice(&[0, 0, 16, 0, 1]);
    packet
}

#[test]
fn provider_name_preserves_raw_query_octets() {
    let provider = Provider::generate("�", 86400);
    assert!(provider
        .cert_txt_response(&txt_query("�".as_bytes()))
        .is_some());
    assert!(provider.cert_txt_response(&txt_query(&[0xff])).is_none());
}

fn client_parse_cert(cert: &[u8], provider_pub: &[u8; 32]) -> ([u8; 32], [u8; 8]) {
    assert_eq!(&cert[0..4], &CERT_MAGIC);
    assert_eq!(u16::from_be_bytes([cert[4], cert[5]]), ES_VERSION_XCHACHA);
    let sig = Signature::from_slice(&cert[8..72]).unwrap();
    let signed = &cert[72..124];
    let vk = VerifyingKey::from_bytes(provider_pub).unwrap();
    vk.verify(signed, &sig).expect("cert 서명 검증");
    let mut rpk = [0u8; 32];
    rpk.copy_from_slice(&signed[0..32]);
    let mut cm = [0u8; 8];
    cm.copy_from_slice(&signed[32..40]);
    (rpk, cm)
}

#[test]
fn persisted_signing_seed_keeps_provider_pubkey_stable() {
    let a = Provider::generate("2.dnscrypt-cert.onetdns", 86400);
    let seed = a.signing_seed();
    let b = Provider::with_signing_seed(&seed, "2.dnscrypt-cert.onetdns", 86400);
    assert_eq!(a.provider_public_key(), b.provider_public_key());
}

#[test]
/// Expected values come from implementations independent of this crate: HChaCha20 from the
/// XChaCha draft's public vectors, the message layout from libsodium's crypto_secretbox. The
/// message is longer than 32 bytes so it spans the end of block 0 and block 1. A round-trip
/// test alone passes when both sides are wrong the same way.
fn secretbox_matches_libsodium_layout() {
    let key: [u8; 32] = core::array::from_fn(|i| i as u8);
    let nonce: [u8; 24] = core::array::from_fn(|i| 100 + i as u8);
    let msg = b"OnetDNS DNSCrypt secretbox known answer, longer than one half block.";
    let expected = "a1fcfe60564f2a1ecdf820a26ad00cac009a7ff9d75c488b3932a1d50f363073\
                    a341f062e01d631d6d0441e05f6959575c1297c3884bfbaea75cf251c10acfe9\
                    2fd3331fc443a4d5ac3d05cb4d7e1a7cc4652850";
    let mut sealed = secretbox_seal(&key, &nonce, msg);
    let hex: String = sealed.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, expected);
    assert_eq!(
        secretbox_open(&key, &nonce, &mut sealed).as_deref(),
        Some(&msg[..])
    );
}

#[test]
fn malformed_padding_is_rejected() {
    assert_eq!(unpadded_len(&[]), None);
    assert_eq!(unpadded_len(&[0, 0]), None);
    assert_eq!(unpadded_len(&[1, 2, 0, 0]), None);
    assert_eq!(unpadded_len(&[1, 2, 0x80, 0]), Some(2));

    let key = [7u8; 32];
    let client_nonce = [3u8; 12];
    let mut nonce = [0u8; 24];
    nonce[..12].copy_from_slice(&client_nonce);
    let mut ciphertext = secretbox_seal(&key, &nonce, &[1, 2, 0, 0]);
    assert_eq!(decrypt_query(&key, &client_nonce, &mut ciphertext), None);
}

#[test]
fn reissue_cert_keeps_keys_and_refreshes_window() {
    let p = Provider::generate("2.dnscrypt-cert.onetdns", 86400);
    let before = p.cert_bytes();
    let pk_before = p.resolver_pk;
    let magic_before = p.client_magic;
    p.reissue_cert(86400);
    let after = p.cert_bytes();
    assert_eq!(p.resolver_pk, pk_before);
    assert_eq!(p.client_magic, magic_before);

    assert_eq!(before.len(), after.len());
    let (rpk, _) = client_parse_cert(&after, &p.provider_public_key());
    assert_eq!(rpk, p.resolver_pk);
}

#[test]
/// A client holding the first provider's certificate gets the same shared key from a provider
/// given its resolver secret, and the new certificate names the same resolver key.
fn the_resolver_secret_answers_clients_holding_the_old_certificate() {
    let first = Provider::generate("2.dnscrypt-cert.onetdns", 86400);
    let successor =
        Provider::with_signing_seed(&first.signing_seed(), "2.dnscrypt-cert.onetdns", 86400)
            .with_resolver_secret(&first.resolver_secret(), 86400);

    let (resolver_pk, client_magic) =
        client_parse_cert(&first.cert_bytes(), &first.provider_public_key());
    assert_eq!(
        client_parse_cert(&successor.cert_bytes(), &first.provider_public_key()),
        (resolver_pk, client_magic)
    );
    let client_sk = StaticSecret::from([9u8; 32]);
    let client_shared = box_beforenm(
        &client_sk
            .diffie_hellman(&PublicKey::from(resolver_pk))
            .to_bytes(),
    );
    let client_pk = PublicKey::from(&client_sk).to_bytes();
    assert_eq!(
        successor.shared_key(&client_pk).as_slice(),
        client_shared.as_slice()
    );
}

#[test]
fn shared_keys_are_computed_once_per_client_key() {
    let provider = Provider::generate("2.dnscrypt-cert.onetdns", 86400);
    let client_sk = StaticSecret::from([9u8; 32]);
    let client_pk = PublicKey::from(&client_sk).to_bytes();
    let expected = box_beforenm(
        &client_sk
            .diffie_hellman(&PublicKey::from(provider.resolver_pk))
            .to_bytes(),
    );
    for _ in 0..2 {
        assert_eq!(*provider.clone().shared_key(&client_pk), expected);
    }
    assert_eq!(
        provider
            .shared_keys
            .each()
            .map(|keys| keys.len())
            .sum::<usize>(),
        1
    );

    let rotated = provider.with_resolver_secret(&[5u8; 32], 86400);
    let rotated_expected = box_beforenm(
        &client_sk
            .diffie_hellman(&PublicKey::from(rotated.resolver_pk))
            .to_bytes(),
    );
    assert_eq!(*rotated.shared_key(&client_pk), rotated_expected);
}

#[test]
/// A client that never fetches the certificate again keeps sealing to the resolver key from
/// before the restart, and an unknown key gets no answer at all.
fn a_restarted_server_answers_clients_holding_the_old_certificate() {
    let first = Provider::generate("2.dnscrypt-cert.onetdns", 86400);
    let (resolver_pk, client_magic) =
        client_parse_cert(&first.cert_bytes(), &first.provider_public_key());
    let restarted =
        Provider::with_signing_seed(&first.signing_seed(), "2.dnscrypt-cert.onetdns", 86400);

    let client_sk = StaticSecret::from([9u8; 32]);
    let shared = box_beforenm(
        &client_sk
            .diffie_hellman(&PublicKey::from(resolver_pk))
            .to_bytes(),
    );
    let client_nonce = [5u8; 12];
    let mut nonce = [0u8; 24];
    nonce[..12].copy_from_slice(&client_nonce);
    let query: &[u8] =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    let mut packet = Vec::new();
    packet.extend_from_slice(&client_magic);
    packet.extend_from_slice(&PublicKey::from(&client_sk).to_bytes());
    packet.extend_from_slice(&client_nonce);
    packet.extend_from_slice(&secretbox_seal(&shared, &nonce, &pad(query, 256)));

    let answer: &[u8] =
        b"\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    let reply = respond(&restarted, &packet, |received| {
        assert_eq!(received, query);
        Some(answer.to_vec())
    })
    .expect("재시작한 서버는 이전 인증서로 봉한 질의에 답해야 합니다");
    let mut response_nonce = [0u8; 24];
    response_nonce.copy_from_slice(&reply[8..32]);
    let plain = unsealed(&shared, &response_nonce, &reply[32..]).expect("응답 복호화");
    assert_eq!(plain, answer);
}

#[test]
fn each_signing_seed_has_its_own_resolver_key() {
    let a = Provider::generate("2.dnscrypt-cert.onetdns", 86400);
    let b = Provider::generate("2.dnscrypt-cert.onetdns", 86400);
    assert_ne!(a.resolver_pk, b.resolver_pk);
    assert_ne!(a.client_magic, b.client_magic);
}

#[test]
fn full_dnscrypt_roundtrip() {
    let provider = Provider::generate("2.dnscrypt-cert.onetdns", 86400);

    let (resolver_pk, client_magic) =
        client_parse_cert(&provider.cert_bytes(), &provider.provider_public_key());
    assert_eq!(client_magic, provider.client_magic);

    let mut csk = [0u8; 32];
    onetdns_core::fill_random(&mut csk);
    let client_sk = StaticSecret::from(csk);
    let client_pk = PublicKey::from(&client_sk).to_bytes();
    let raw_x25519 = client_sk
        .diffie_hellman(&PublicKey::from(resolver_pk))
        .to_bytes();
    let client_shared = box_beforenm(&raw_x25519);
    let server_shared = provider.shared_key(&client_pk);
    assert_eq!(
        client_shared.as_slice(),
        server_shared.as_slice(),
        "공유 키 일치"
    );
    assert_ne!(
        client_shared.as_slice(),
        raw_x25519.as_slice(),
        "X25519 결과를 그대로 쓰면 표준 클라이언트와 키가 어긋납니다"
    );

    let dns_query: &[u8] =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    let mut client_nonce = [0u8; 12];
    onetdns_core::fill_random(&mut client_nonce);
    let mut qnonce = [0u8; 24];
    qnonce[..12].copy_from_slice(&client_nonce);
    let padded = pad(dns_query, 64);
    let qct = secretbox_seal(&client_shared, &qnonce, &padded);
    assert_eq!(
        qct.len(),
        padded.len() + 16,
        "MAC 16바이트가 암호문에 더해집니다"
    );
    assert_ne!(
        &qct[..16],
        &qct[qct.len() - 16..],
        "MAC 곳을 가리는 우연이 아닌지 확인합니다"
    );

    let mut received = qct.clone();
    let decrypted =
        decrypt_query(&server_shared, &client_nonce, &mut received).expect("서버 복호화");
    assert_eq!(decrypted, dns_query, "복호화된 질의 = 원본");

    // A MAC moved to the end must be rejected; this pins it to the front.
    let mut tag_appended = qct[16..].to_vec();
    tag_appended.extend_from_slice(&qct[..16]);
    assert_eq!(
        decrypt_query(&server_shared, &client_nonce, &mut tag_appended),
        None,
        "MAC 은 암호문 앞에 옵니다"
    );

    let dns_response: &[u8] = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00fake-response";
    let mut sent = b"before".to_vec();
    encrypt_response(&server_shared, &client_nonce, dns_response, &mut sent);
    let (rnonce, rct) = sent[b"before".len()..].split_first_chunk().unwrap();
    assert_eq!(rct.len() % 64, 16);
    let plain = unsealed(&client_shared, rnonce, rct).expect("클라이언트 복호화");
    assert_eq!(plain, dns_response, "복호화된 응답 = 원본");
}

#[test]
/// Runs the real listener loop: correct crypto with a wrong wire layout would still lock out
/// every client.
fn dnscrypt_listener_answers_over_a_real_socket() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let provider = Provider::generate("2.dnscrypt-cert.onetdns", 86400);
    let provider_pub = provider.provider_public_key();
    let server_socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).expect("서버 소켓");
    let server_addr = server_socket.local_addr().expect("서버 주소");
    let shutdown = Arc::new(AtomicBool::new(false));

    let answer: &[u8] =
        b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    let listener_shutdown = shutdown.clone();
    let (ready, readied) = std::sync::mpsc::channel();
    let listener = std::thread::spawn(move || {
        crate::server::serve(
            provider,
            server_socket,
            Arc::new(crate::testing::Answering::new(|query: &[u8]| {
                assert_eq!(&query[12..], b"\x07example\x03com\x00\x00\x01\x00\x01");
                Some(answer.to_vec())
            })),
            None,
            2,
            &listener_shutdown,
            move || ready.send(()).expect("준비 알림"),
        )
    });
    readied
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("작업자가 읽기 시작하면 준비를 알립니다");

    let client = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).expect("클라이언트 소켓");
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .expect("수신 제한 시간");
    let mut buf = [0u8; 4096];

    let mut question = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in "2.dnscrypt-cert.onetdns".split('.') {
        question.push(label.len() as u8);
        question.extend_from_slice(label.as_bytes());
    }
    question.extend_from_slice(&[0, 0, 16, 0, 1]);
    client.send_to(&question, server_addr).expect("인증서 조회");
    let (n, _) = client.recv_from(&mut buf).expect("인증서 응답");
    // The answer echoes the question; a compression pointer (2), type (2), class (2), TTL (4),
    // length (2) and string length (1) precede the certificate.
    let cert_start = question.len() + 13;
    let (resolver_pk, client_magic) = client_parse_cert(&buf[cert_start..n], &provider_pub);

    let mut client_secret = [0u8; 32];
    onetdns_core::fill_random(&mut client_secret);
    let client_sk = StaticSecret::from(client_secret);
    let client_pk = PublicKey::from(&client_sk).to_bytes();
    let shared = box_beforenm(
        &client_sk
            .diffie_hellman(&PublicKey::from(resolver_pk))
            .to_bytes(),
    );

    let dns_query: &[u8] =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    let mut client_nonce = [0u8; 12];
    onetdns_core::fill_random(&mut client_nonce);
    let mut nonce = [0u8; 24];
    nonce[..12].copy_from_slice(&client_nonce);
    let mut packet = Vec::new();
    packet.extend_from_slice(&client_magic);
    packet.extend_from_slice(&client_pk);
    packet.extend_from_slice(&client_nonce);
    packet.extend_from_slice(&secretbox_seal(&shared, &nonce, &pad(dns_query, 256)));
    client.send_to(&packet, server_addr).expect("암호화 질의");

    let (n, from) = client.recv_from(&mut buf).expect("암호화 응답");
    assert_eq!(from, server_addr, "응답은 질의를 보낸 주소에서 옵니다");
    assert_eq!(&buf[..8], &RESOLVER_MAGIC, "응답 매직");
    assert!(
        n <= packet.len(),
        "UDP 응답이 질의보다 길면 증폭이 됩니다: 응답={n} 질의={}",
        packet.len()
    );
    let mut response_nonce = [0u8; 24];
    response_nonce.copy_from_slice(&buf[8..32]);
    assert_eq!(
        &response_nonce[..12],
        &client_nonce,
        "논스 앞절반은 클라이언트 것"
    );
    let plain = unsealed(&shared, &response_nonce, &buf[32..n]).expect("응답 복호화");
    assert_eq!(plain, answer, "와이어로 받은 응답 = 서버가 만든 응답");

    shutdown.store(true, Ordering::Release);
    listener
        .join()
        .expect("리스너 스레드")
        .expect("리스너 종료");
}
