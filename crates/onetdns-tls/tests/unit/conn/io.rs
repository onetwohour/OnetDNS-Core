use super::*;
use crate::conn::testing::{encrypted_records, test_peer_crypto};
use crate::handshake::HandshakeType;
use crate::record::RecordReader;
use crate::testing::record;

#[test]
fn read_record_separates_boundary_eof_from_truncation() {
    let truncated = TlsError::Io(std::io::ErrorKind::UnexpectedEof);
    let mut buf = Vec::new();
    for (mut wire, expected) in [
        (&[][..], TlsError::Eof),
        (&[23, 3, 3], truncated.clone()),
        (&[23, 3, 3, 0, 4, 1, 2], truncated),
    ] {
        assert_eq!(read_record(&mut wire, &mut buf), Err(expected));
    }
    let record = read_record(&mut &[23, 3, 3, 0, 2, 7, 8][..], &mut buf).unwrap();
    assert_eq!(record.fragment, [7, 8]);
}

/// The record comes from Node's crypto.
#[test]
fn a_record_is_sealed_as_another_implementation_would() {
    let mut layer = RecordLayer::Tls13(test_peer_crypto());
    let mut out = Vec::new();
    let sealed = layer.seal_into(ContentType::ApplicationData, b"record", &mut out);
    sealed.unwrap();
    let expected = "1703030017f427b1209ad116020099c983dd591b4250c8a720d07ac0";
    assert_eq!(out, onetdns_core::from_hex(expected).unwrap());
}

#[test]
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
fn protected_handshake_data_comes_only_in_handshake_records() {
    let sealed = |content_type, plaintext: &[u8]| {
        encrypted_records(&[(content_type, plaintext)]).into_inner()
    };
    let handshake_failure = TlsError::PeerAlert {
        level: 2,
        description: 40,
    };
    for (mut wire, expected) in [
        (sealed(ContentType::Handshake, b"x"), Ok(Some(&b"x"[..]))),
        (
            sealed(ContentType::Alert, &[1, ALERT_USER_CANCELED]),
            Ok(None),
        ),
        (
            sealed(ContentType::Handshake, b""),
            Err(TlsError::UnexpectedMessage),
        ),
        (
            sealed(ContentType::ApplicationData, b"x"),
            Err(TlsError::UnexpectedMessage),
        ),
        (
            sealed(ContentType::Alert, &[1, 0, 1, 0]),
            Err(TlsError::Decode),
        ),
        (
            sealed(ContentType::Alert, &[2, 40]),
            Err(handshake_failure.clone()),
        ),
        (
            record(ContentType::Alert, &[1, ALERT_USER_CANCELED]),
            Ok(None),
        ),
        (record(ContentType::Alert, &[2, 40]), Err(handshake_failure)),
        (CHANGE_CIPHER_SPEC.to_vec(), Ok(None)),
        (
            record(ContentType::Handshake, &[1]),
            Err(TlsError::UnexpectedMessage),
        ),
    ] {
        let case = format!("{wire:?}");
        let record = TlsRecord::from_wire(&mut wire);
        assert_eq!(
            protected_data(record, &mut test_peer_crypto()),
            expected,
            "{case}"
        );
    }
}

#[test]
fn a_message_before_a_key_change_fills_its_record() {
    let finished = HandshakeMsg::new(HandshakeType::Finished, vec![1; 12]).encode();
    assert!(parse_exact_handshake(&finished).is_ok());
    assert_eq!(
        parse_exact_handshake(&finished[..finished.len() - 1]),
        Err(TlsError::Decode)
    );
    assert_eq!(
        parse_exact_handshake(&[&finished[..], &[0]].concat()),
        Err(TlsError::UnexpectedMessage)
    );
}

#[test]
fn handshake_data_is_split_at_the_record_limit() {
    let data = vec![0x5a; MAX_FRAGMENT + 17];
    let protected = RecordLayer::Tls13(test_peer_crypto());
    for (mut write, mut read) in [(None, None), (Some(protected), Some(test_peer_crypto()))] {
        let mut wire = Vec::new();
        seal(&mut write, ContentType::Handshake, &data, &mut wire).unwrap();
        let mut received = RecordReader::new();
        received.feed(&wire);
        let mut fragments = Vec::new();
        while let Some(record) = received.next_record().unwrap() {
            let data = match &mut read {
                Some(read) => protected_data(record, read),
                None => plain_data(record, false),
            };
            fragments.push(data.unwrap().unwrap().to_vec());
        }
        let lengths: Vec<usize> = fragments.iter().map(Vec::len).collect();
        assert_eq!(lengths, [MAX_FRAGMENT, 17]);
        assert_eq!(fragments.concat(), data);
    }
}

#[test]
fn full_size_tls13_plaintext_is_accepted() {
    let key = vec![0x55; 16];
    let iv = [0x66; 12];
    let mut sender = RecordCrypto::new(crate::Aead::Aes128Gcm, &key, iv);
    let mut wire = sender
        .seal(ContentType::ApplicationData, &vec![0x7a; MAX_FRAGMENT])
        .unwrap();
    let mut receiver = RecordLayer::Tls13(RecordCrypto::new(crate::Aead::Aes128Gcm, &key, iv));
    let (content_type, plaintext) = receiver.open(TlsRecord::from_wire(&mut wire)).unwrap();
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
    let mut wire = record(ContentType::ApplicationData, &fragment);
    let mut receiver = RecordLayer::Tls13(RecordCrypto::new(crate::Aead::Aes128Gcm, &key, iv));
    assert_eq!(
        receiver.open(TlsRecord::from_wire(&mut wire)),
        Err(TlsError::RecordOverflow)
    );
}
