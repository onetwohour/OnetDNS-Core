use super::*;
use crate::aead::Aead;
use crate::conn::testing::{encrypted_records, test_peer_crypto};
use crate::keyschedule::{traffic_keys, Hash};

#[test]
/// Upper layers may treat only an EOF at a record boundary as a clean close; treating a
/// mid-record EOF the same would miss a truncation.
fn read_record_separates_boundary_eof_from_truncation() {
    assert_eq!(read_record(&mut &[][..]).unwrap_err(), TlsError::Eof);
    let truncated = TlsError::Io(std::io::ErrorKind::UnexpectedEof);
    assert_eq!(read_record(&mut &[23u8, 3, 3][..]).unwrap_err(), truncated);
    assert_eq!(
        read_record(&mut &[23u8, 3, 3, 0, 4, 1, 2][..]).unwrap_err(),
        truncated
    );
    let record = read_record(&mut &[23u8, 3, 3, 0, 2, 7, 8][..]).unwrap();
    assert_eq!(record.fragment, vec![7, 8]);
}

#[test]
/// A warning-level user_canceled is a closure alert, not an error; a record holding only that
/// yields nothing so the following close_notify is read. In 1.3 the level is ignored.
fn close_notify_is_distinct_from_fatal_alerts() {
    let handshake_failure = TlsError::PeerAlert {
        level: 2,
        description: 40,
    };
    assert_eq!(alert_error(&[1, 0]), Some(TlsError::CloseNotify));
    assert_eq!(alert_error(&[2, 40]), Some(handshake_failure.clone()));
    assert_eq!(alert_error(&[1, 0, 1, 0]), Some(TlsError::CloseNotify));
    assert_eq!(alert_error(&[1, 0, 2, 40]), Some(handshake_failure));
    assert_eq!(alert_error(&[2]), Some(TlsError::Decode));
    assert_eq!(alert_error(&[1, ALERT_USER_CANCELED]), None);
    assert_eq!(
        alert_error(&[1, ALERT_USER_CANCELED, 1, 0]),
        Some(TlsError::CloseNotify)
    );
    assert_eq!(
        alert_error(&[2, ALERT_USER_CANCELED]),
        Some(TlsError::PeerAlert {
            level: 2,
            description: ALERT_USER_CANCELED,
        })
    );
    assert_eq!(tls13_alert_error(&[1, ALERT_USER_CANCELED]), None);
    assert_eq!(tls13_alert_error(&[2, ALERT_USER_CANCELED]), None);
    assert_eq!(tls13_alert_error(&[]), Some(TlsError::UnexpectedMessage));
    assert_eq!(tls13_alert_error(&[1, 0, 1, 0]), Some(TlsError::Decode));
}

#[test]
fn encrypted_handshake_reader_rejects_unexpected_records() {
    for (content_type, plaintext, expected) in [
        (
            ContentType::ApplicationData,
            &b"x"[..],
            TlsError::UnexpectedMessage,
        ),
        (
            ContentType::Handshake,
            &b""[..],
            TlsError::UnexpectedMessage,
        ),
        (ContentType::Alert, &[1, 0, 1, 0][..], TlsError::Decode),
        (
            ContentType::Alert,
            &[2, 42][..],
            TlsError::PeerAlert {
                level: 2,
                description: 42,
            },
        ),
    ] {
        let mut reader = EncReader::new();
        let secret = vec![0x42; Hash::Sha256.len()];
        let (key, iv) = traffic_keys(Hash::Sha256, &secret, 16);
        let mut crypto = RecordCrypto::new(Aead::Aes128Gcm, key, iv12(iv));
        assert_eq!(
            reader.next(
                &mut encrypted_records(&[(content_type, plaintext)]),
                &mut crypto,
                &[HandshakeType::Finished]
            ),
            Err(expected)
        );
    }
}

#[test]
/// A header the read does not take ends it before the next record, whose absence would
/// otherwise show as Eof.
fn a_refused_header_ends_the_read_before_the_next_record() {
    for (header, expected) in [
        (
            [HandshakeType::Certificate.0, 0x10, 0, 0],
            TlsError::UnexpectedMessage,
        ),
        ([HandshakeType::Finished.0, 0x10, 0, 0], TlsError::Decode),
    ] {
        let records = &[(ContentType::Handshake, &header[..])];
        assert_eq!(
            EncReader::new().next(
                &mut encrypted_records(records),
                &mut test_peer_crypto(),
                &[HandshakeType::Finished]
            ),
            Err(expected.clone())
        );
        let mut plain = Vec::new();
        write_plain_handshake(&mut plain, &header).unwrap();
        assert_eq!(
            PlainHsReader::new(false)
                .next(&mut std::io::Cursor::new(plain), &[HandshakeType::Finished]),
            Err(expected)
        );
    }
}

#[test]
/// Before anything is sent the peer does not know the connection, so nothing is sent. I/O
/// failures and peer alerts get no reply.
fn handshake_failure_alert_follows_the_write_protection() {
    let fail = |error: TlsError| {
        move |_: &mut Vec<u8>, _: &mut HandshakeWrite| -> Result<TlsConnection, TlsError> {
            Err(error)
        }
    };

    let mut silent = Vec::new();
    assert_eq!(
        HandshakeWrite::Silent
            .run(&mut silent, fail(TlsError::Decode))
            .err(),
        Some(TlsError::Decode)
    );
    assert!(silent.is_empty(), "아무것도 보내기 전에 경고를 보냈습니다");

    let mut plain = Vec::new();
    assert!(HandshakeWrite::Plain
        .run(&mut plain, fail(TlsError::Decode))
        .is_err());
    assert_eq!(plain, [21, 3, 3, 0, 2, 2, 50]);

    for error in [
        TlsError::Io(std::io::ErrorKind::TimedOut),
        TlsError::Eof,
        TlsError::PeerAlert {
            level: 2,
            description: 40,
        },
    ] {
        let mut quiet = Vec::new();
        assert!(HandshakeWrite::Plain
            .run(&mut quiet, fail(error.clone()))
            .is_err());
        assert!(quiet.is_empty(), "{error:?} 에 경고로 답했습니다");
    }

    let protected = HandshakeWrite::Protected(RecordLayer::Tls13(test_peer_crypto()));
    let mut sealed = Vec::new();
    assert!(protected.run(&mut sealed, fail(TlsError::BadCert)).is_err());
    let record = read_record(&mut sealed.as_slice()).unwrap();
    assert_eq!(
        record.content_type,
        ContentType::ApplicationData,
        "키를 바꾼 뒤의 경고를 평문으로 보냈습니다"
    );
    assert_eq!(
        test_peer_crypto().open(record),
        Ok((ContentType::Alert, vec![2, 42]))
    );
}

#[test]
fn plaintext_handshake_is_fragmented_at_the_record_limit() {
    let payload = vec![0x5a; MAX_FRAGMENT + 17];
    let mut wire = Vec::new();
    write_plain_handshake(&mut wire, &payload).unwrap();

    let mut decoded = Vec::new();
    let mut records = 0;
    while !wire.is_empty() {
        let (record, consumed) = TlsRecord::parse(&wire).unwrap().unwrap();
        assert_eq!(record.content_type, ContentType::Handshake);
        assert!(record.fragment.len() <= MAX_FRAGMENT);
        decoded.extend_from_slice(&record.fragment);
        wire.drain(..consumed);
        records += 1;
    }
    assert_eq!(decoded, payload);
    assert_eq!(records, 2);
}

#[test]
fn encrypted_handshake_is_fragmented_at_the_record_limit() {
    let key = vec![0x33; 16];
    let iv = [0x44; 12];
    let message = HandshakeMsg::new(HandshakeType::Certificate, vec![0x5a; MAX_FRAGMENT + 17]);
    let expected = message.encode();
    let mut sender = HandshakeWrite::Protected(RecordLayer::Tls13(RecordCrypto::new(
        Aead::Aes128Gcm,
        key.clone(),
        iv,
    )));
    let mut wire = Vec::new();
    sender.send(&mut wire, &expected).unwrap();

    let mut receiver = RecordCrypto::new(Aead::Aes128Gcm, key, iv);
    let mut decoded = Vec::new();
    let mut records = 0;
    while !wire.is_empty() {
        let (record, consumed) = TlsRecord::parse(&wire).unwrap().unwrap();
        let (content_type, fragment) = receiver.open(record).unwrap();
        assert_eq!(content_type, ContentType::Handshake);
        assert!(fragment.len() <= MAX_FRAGMENT);
        decoded.extend_from_slice(&fragment);
        wire.drain(..consumed);
        records += 1;
    }
    assert_eq!(decoded, expected);
    assert_eq!(records, 2);
}

#[test]
fn full_size_tls13_plaintext_is_accepted() {
    let key = vec![0x55; 16];
    let iv = [0x66; 12];
    let mut sender = RecordCrypto::new(crate::Aead::Aes128Gcm, key.clone(), iv);
    let record = TlsRecord::from_wire(
        &sender
            .seal(ContentType::ApplicationData, &vec![0x7a; MAX_FRAGMENT])
            .unwrap(),
    );
    let mut receiver = RecordLayer::Tls13(RecordCrypto::new(crate::Aead::Aes128Gcm, key, iv));
    let (content_type, plaintext) = receiver.open(record).unwrap();
    assert_eq!(content_type, ContentType::ApplicationData);
    assert_eq!(plaintext.len(), MAX_FRAGMENT);
}

#[test]
fn authenticated_oversized_tls13_plaintext_is_rejected() {
    let key = vec![0x55; 16];
    let iv = [0x66; 12];
    let mut inner = vec![0x7a; MAX_FRAGMENT + 1];
    inner.push(ContentType::ApplicationData.0);
    let ciphertext_len = inner.len() + 16;
    let aad = [
        ContentType::ApplicationData.0,
        (crate::record::LEGACY_VERSION >> 8) as u8,
        crate::record::LEGACY_VERSION as u8,
        (ciphertext_len >> 8) as u8,
        ciphertext_len as u8,
    ];
    let fragment = crate::aead::aead_seal(crate::Aead::Aes128Gcm, &key, &iv, &aad, &inner);
    let record = TlsRecord::new(ContentType::ApplicationData, fragment);
    let mut receiver = RecordLayer::Tls13(RecordCrypto::new(crate::Aead::Aes128Gcm, key, iv));
    assert!(matches!(
        receiver.open(record),
        Err(TlsError::RecordOverflow)
    ));
}
