use super::*;
use onetdns_proto::{Header, Question};

fn key() -> TsigKey {
    TsigKey::new(
        Name::from_str("transfer-key").unwrap(),
        b"super-secret-bytes-32-chars-xxxx".to_vec(),
    )
    .unwrap()
}

#[test]
fn cloned_key_shares_one_zeroizing_secret() {
    let original = key();
    let cloned = original.clone();
    assert!(Arc::ptr_eq(&original.secret, &cloned.secret));
}

fn axfr_query() -> Message {
    Message {
        header: Header {
            id: 0x1234,
            ..Default::default()
        },
        questions: vec![Question {
            name: Name::from_str("example.com").unwrap(),
            qtype: RecordType(252),
            qclass: DnsClass::IN,
        }],
        ..Default::default()
    }
}

#[test]
fn sign_verify_roundtrip_message_and_wire() {
    let k = key();
    let mut q = axfr_query();
    sign_message(&mut q, &k, 1_700_000_000, None).unwrap();
    assert_eq!(q.additionals.len(), 1, "TSIG RR 추가됨");

    let (stripped, mac) = verify_message(&q, &k, 1_700_000_000, None).expect("verify");
    assert!(stripped.additionals.is_empty());
    assert!(!mac.is_empty());

    let wire = q.try_encode().unwrap();
    let parsed = Message::parse(&wire).unwrap();
    let (_, mac2) = verify_message(&parsed, &k, 1_700_000_000, None).expect("re-parse verify");
    assert_eq!(mac, mac2);
    let (_, mac3) = verify_wire(&wire, &k, 1_700_000_010, None).expect("wire verify");
    assert_eq!(mac, mac3);
}

#[test]
fn wrong_key_or_time_fails() {
    let k = key();
    let mut q = axfr_query();
    sign_message(&mut q, &k, 1_700_000_000, None).unwrap();

    let bad = TsigKey::new(k.name.clone(), b"wrong-wrong-wrong!".to_vec()).unwrap();
    assert_eq!(
        verify_message(&q, &bad, 1_700_000_000, None).unwrap_err(),
        TsigError::BadSig
    );

    let renamed = TsigKey {
        name: Name::from_str("other-key").unwrap(),
        secret: k.secret.clone(),
    };
    assert_eq!(
        verify_message(&q, &renamed, 1_700_000_000, None).unwrap_err(),
        TsigError::BadKey
    );

    assert_eq!(
        verify_message(&q, &k, 1_700_000_000 + 301, None).unwrap_err(),
        TsigError::BadTime {
            peer: 1_700_000_000,
            local: 1_700_000_301
        }
    );
}

#[test]
fn bad_time_shows_the_peer_clock_and_how_far_it_is() {
    let error = |peer| TsigError::BadTime {
        peer,
        local: 1_700_000_000,
    };
    assert_eq!(
        error(1_700_000_400).to_string(),
        "the peer's clock reads 2023-11-14T22:20:00Z, 400 seconds ahead of ours"
    );
    assert_eq!(
        error(0).to_string(),
        "the peer's clock reads 1970-01-01T00:00:00Z, 1700000000 seconds behind ours"
    );
    assert_eq!(
        error(1_700_000_000).to_string(),
        "the peer's clock reads 2023-11-14T22:13:20Z, the same as ours"
    );
}

#[test]
fn a_signed_badtime_response_reports_the_peer_clock() {
    let key = key();
    let (client_now, server_now) = (1_700_000_000, 1_700_000_900);
    let mut request = axfr_query();
    sign_message(&mut request, &key, client_now, None).unwrap();
    let request_wire = request.try_encode().unwrap();
    let request_tsig = match verify_wire_detailed(&request_wire, &key, server_now, None) {
        Ok(WireVerification::BadTime { tsig, .. }) => tsig,
        other => panic!("서버 시계로는 요청 시각이 창 밖입니다: {other:?}"),
    };
    let mut response = request.clone();
    response.additionals.clear();
    response.header.response = true;
    response.header.rcode = 9;
    sign_badtime_response(&mut response, &key, &request_tsig, server_now).unwrap();
    let request_mac = request_tsig.mac().to_vec();
    let expected = TsigError::BadTime {
        peer: server_now,
        local: client_now,
    };
    assert_eq!(
        verify_wire(
            &response.try_encode().unwrap(),
            &key,
            client_now,
            Some(&request_mac)
        )
        .unwrap_err(),
        expected
    );
    assert_eq!(
        verify_message(&response, &key, client_now, Some(&request_mac)).unwrap_err(),
        expected
    );
}

#[test]
fn a_later_transfer_message_out_of_time_reports_when_it_was_signed() {
    let key = key();
    let mut message = axfr_query();
    message.questions.clear();
    let prior_mac = [7u8; 32];
    sign_subsequent(&mut message, &key, 1_700_000_000, &prior_mac).unwrap();
    let wire = message.try_encode().unwrap();
    assert!(verify_wire_subsequent(&wire, &key, 1_700_000_300, &prior_mac).is_ok());
    assert_eq!(
        verify_wire_subsequent(&wire, &key, 1_700_000_301, &prior_mac).unwrap_err(),
        TsigError::BadTime {
            peer: 1_700_000_000,
            local: 1_700_000_301
        }
    );
}

fn truncate_mac(message: &mut Message, new_len: usize) {
    let raw = match &mut message.additionals.last_mut().unwrap().rdata {
        RData::Unknown(TSIG_TYPE, raw) => raw,
        _ => panic!("TSIG RDATA가 아닙니다"),
    };
    let (_, fields) = read_uncompressed_name(raw, 0).unwrap();
    let old_len = u16::from_be_bytes([raw[fields + 8], raw[fields + 9]]) as usize;
    assert!(new_len <= old_len);
    raw[fields + 8..fields + 10].copy_from_slice(&(new_len as u16).to_be_bytes());
    raw.drain(fields + 10 + new_len..fields + 10 + old_len);
}

#[test]
fn hmac_sha256_truncation_follows_rfc_8945_bounds() {
    let key = key();
    let now = 1_700_000_000;
    let mut full = axfr_query();
    sign_message(&mut full, &key, now, None).unwrap();

    let mut minimum = full.clone();
    truncate_mac(&mut minimum, 16);
    verify_message(&minimum, &key, now, None).expect("SHA-256 절반 길이 MAC");
    verify_wire(&minimum.try_encode().unwrap(), &key, now, None)
        .expect("wire SHA-256 절반 길이 MAC");

    let mut too_short = full;
    truncate_mac(&mut too_short, 15);
    assert_eq!(
        verify_message(&too_short, &key, now, None).unwrap_err(),
        TsigError::InvalidMessage
    );
    assert_eq!(
        verify_wire(&too_short.try_encode().unwrap(), &key, now, None).unwrap_err(),
        TsigError::InvalidMessage
    );
}

#[test]
fn verified_replay_window_ends_at_signed_time_plus_fudge() {
    let key = key();
    let now = 1_700_000_000;
    let client_time = now + 300;
    let mut request = axfr_query();
    sign_message(&mut request, &key, client_time, None).unwrap();
    let verified =
        match verify_wire_detailed(&request.try_encode().unwrap(), &key, now, None).unwrap() {
            WireVerification::Valid { tsig, .. } => tsig,
            WireVerification::BadTime { .. } => panic!("fudge 경계의 요청은 유효합니다"),
        };
    assert_eq!(verified.valid_until(), client_time + 300);
}

#[test]
fn a_truncated_mac_keeps_its_replay_key() {
    let key = key();
    let now = 1_700_000_000;
    let mut full = axfr_query();
    sign_message(&mut full, &key, now, None).unwrap();
    let replay_key = |message: &Message| match verify_wire_detailed(
        &message.try_encode().unwrap(),
        &key,
        now,
        None,
    )
    .unwrap()
    {
        WireVerification::Valid { tsig, .. } => tsig.replay_key().to_vec(),
        WireVerification::BadTime { .. } => panic!("시각이 맞는 요청입니다"),
    };
    let signature = replay_key(&full);
    for len in MAX_MAC_LEN / 2..MAX_MAC_LEN {
        let mut truncated = full.clone();
        truncate_mac(&mut truncated, len);
        assert_eq!(
            replay_key(&truncated),
            signature,
            "MAC 을 {len}바이트로 자른 요청을 다른 서명으로 봅니다"
        );
    }
}

#[test]
fn a_fudge_above_the_ceiling_is_capped_rather_than_refused() {
    let key = key();
    let signed = 1_700_000_000;
    let mut request = axfr_query();
    let wire = request.try_encode().unwrap();
    let mac = compute_mac(&wire, &key, signed, 3600, 0, &[], None);
    let original_id = request.header.id;
    request
        .additionals
        .push(tsig_record(&key, signed, 3600, &mac, original_id, 0));
    let wire = request.try_encode().unwrap();
    for now in [signed, signed - 300, signed + 300] {
        match verify_wire_detailed(&wire, &key, now, None).unwrap() {
            WireVerification::Valid { tsig, .. } => {
                assert_eq!(
                    tsig.valid_until(),
                    signed + 300,
                    "재사용 창도 상한까지입니다"
                )
            }
            WireVerification::BadTime { .. } => panic!("{now}: 상한 안의 시각은 유효합니다"),
        }
    }
    for now in [signed - 301, signed + 301] {
        assert!(
            matches!(
                verify_wire_detailed(&wire, &key, now, None).unwrap(),
                WireVerification::BadTime { .. }
            ),
            "{now}: 상대의 fudge 가 넓어도 창은 300초입니다"
        );
    }
}

#[test]
fn rejects_tsig_metadata_and_rdata_malleability() {
    let k = key();
    let mut q = axfr_query();
    sign_message(&mut q, &k, 1_700_000_000, None).unwrap();

    let mut wrong_class = q.clone();
    wrong_class.additionals.last_mut().unwrap().class = DnsClass::IN;
    assert!(verify_message(&wrong_class, &k, 1_700_000_000, None).is_err());
    assert!(verify_wire(&wrong_class.try_encode().unwrap(), &k, 1_700_000_000, None).is_err());

    let mut wrong_ttl = q.clone();
    wrong_ttl.additionals.last_mut().unwrap().ttl = 1;
    assert!(verify_message(&wrong_ttl, &k, 1_700_000_000, None).is_err());
    assert!(verify_wire(&wrong_ttl.try_encode().unwrap(), &k, 1_700_000_000, None).is_err());

    let mut trailing_rdata = q;
    match &mut trailing_rdata.additionals.last_mut().unwrap().rdata {
        RData::Unknown(TSIG_TYPE, raw) => raw.push(0),
        _ => panic!("TSIG RDATA가 아닙니다"),
    }
    assert!(verify_message(&trailing_rdata, &k, 1_700_000_000, None).is_err());
    assert!(verify_wire(
        &trailing_rdata.try_encode().unwrap(),
        &k,
        1_700_000_000,
        None
    )
    .is_err());
}

#[test]
fn response_mac_chains_request_mac() {
    let k = key();
    let mut q = axfr_query();
    sign_message(&mut q, &k, 1_700_000_000, None).unwrap();
    let (_, req_mac) = verify_message(&q, &k, 1_700_000_000, None).unwrap();

    let mut resp = axfr_query();
    resp.header.response = true;
    sign_message(&mut resp, &k, 1_700_000_000, Some(&req_mac)).unwrap();

    assert_eq!(
        verify_message(&resp, &k, 1_700_000_000, None).unwrap_err(),
        TsigError::BadSig
    );
    verify_message(&resp, &k, 1_700_000_000, Some(&req_mac)).expect("연쇄 검증");
    let wire = resp.try_encode().unwrap();
    verify_wire(&wire, &k, 1_700_000_000, Some(&req_mac)).expect("와이어 연쇄 검증");
}

#[test]
fn response_preserves_forwarded_request_original_id() {
    let key = key();
    let now = 1_700_000_000;
    let mut request = axfr_query();
    let request_mac = sign_message(&mut request, &key, now, None).unwrap();
    let original_id = request.header.id;
    request.header.id = 0x9876;
    let request_wire = request.try_encode().unwrap();
    let verified = match verify_wire_detailed(&request_wire, &key, now, None).unwrap() {
        WireVerification::Valid { tsig, .. } => tsig,
        WireVerification::BadTime { .. } => panic!("요청 시간이 유효합니다"),
    };

    let mut response = axfr_query();
    response.header.id = request.header.id;
    response.header.response = true;
    sign_response_message(&mut response, &key, now, &verified).unwrap();
    assert_eq!(response_data(&response).unwrap().original_id(), original_id);
    verify_wire(
        &response.try_encode().unwrap(),
        &key,
        now,
        Some(&request_mac),
    )
    .expect("forwarded ID 응답 MAC");
}

#[test]
fn a_signature_takes_the_room_its_key_says() {
    let now = 1_700_000_000;
    for name in ["k", "a.much.longer.transfer-key.example"] {
        let key = TsigKey::new(Name::from_str(name).unwrap(), vec![7; 32]).unwrap();
        let mut request = axfr_query();
        sign_message(&mut request, &key, now, None).unwrap();
        let wire = request.try_encode().unwrap();
        let Ok(WireVerification::Valid { tsig, .. }) = verify_wire_detailed(&wire, &key, now, None)
        else {
            panic!("방금 서명한 요청입니다");
        };
        let mut writer = Writer::new();
        writer.push_bytes(&axfr_query().try_encode().unwrap());
        let unsigned = writer.buf.len();
        sign_response_wire(&mut writer, &key, now, &tsig).unwrap();
        assert_eq!(writer.buf.len() - unsigned, key.signature_bytes(), "{name}");
    }
}

#[test]
fn b64_roundtrip() {
    assert_eq!(b64_decode("aGVsbG8=").unwrap(), b"hello");
    assert_eq!(b64_decode("aGVsbG8h").unwrap(), b"hello!");
    assert!(b64_decode("!!!").is_none());
}

#[test]
fn multi_envelope_chain_sign_verify() {
    let key = TsigKey::new(
        Name::from_str("xfer-key").unwrap(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let now = 1_700_000_000u64;

    let mut req = Message::query(7, Name::from_str("big.test").unwrap(), RecordType(252));
    let req_mac = sign_message(&mut req, &key, now, None).unwrap();

    let mk = |ttl: u32| {
        let mut m = Message::default();
        m.header.id = 7;
        m.header.response = true;
        m.answers.push(Record::new(
            Name::from_str("a.big.test").unwrap(),
            ttl,
            RData::A(std::net::Ipv4Addr::new(10, 0, 0, 1)),
        ));
        m
    };
    let mut e1 = mk(1);
    let mac1 = sign_message(&mut e1, &key, now, Some(&req_mac)).unwrap();
    let mut e2 = mk(2);
    let mac2 = sign_subsequent(&mut e2, &key, now, &mac1).unwrap();
    let mut e3 = mk(3);
    let _mac3 = sign_subsequent(&mut e3, &key, now, &mac2).unwrap();

    let (_, v1) = verify_wire(&e1.try_encode().unwrap(), &key, now, Some(&req_mac)).expect("e1");
    let (_, v2) = verify_wire_subsequent(&e2.try_encode().unwrap(), &key, now, &v1).expect("e2");
    let (_, v3) = verify_wire_subsequent(&e3.try_encode().unwrap(), &key, now, &v2).expect("e3");
    assert_eq!(v1, mac1);
    assert_eq!(v2, mac2);

    assert!(matches!(
        verify_wire_subsequent(&e3.try_encode().unwrap(), &key, now, &v1),
        Err(TsigError::BadSig)
    ));
    let _ = v3;
}
