use super::*;

fn header(kind: HandshakeType, len: usize) -> Vec<u8> {
    let len = u32::try_from(len).unwrap().to_be_bytes();
    vec![kind.0, len[1], len[2], len[3]]
}

#[test]
/// A type the read does not take fails on its first byte, and a length past what the type
/// allows on the four header bytes, so the reader never buffers toward either; a length at the
/// limit waits for its body.
fn a_refused_message_fails_before_its_body() {
    let mut other_type = HandshakeReader::new();
    other_type.feed(&[HandshakeType::Certificate.0]).unwrap();
    assert_eq!(
        other_type.next_message(&[HandshakeType::Finished]),
        Err(TlsError::UnexpectedMessage),
        "받지 않는 종류의 첫 바이트를 받아들였습니다"
    );

    for (kind, longest) in [
        (HandshakeType::ClientHello, 131_396),
        (HandshakeType::Finished, 48),
        (HandshakeType::KeyUpdate, 1),
        (HandshakeType::ServerHelloDone, 0),
    ] {
        let mut at_limit = HandshakeReader::new();
        at_limit.feed(&header(kind, longest)).unwrap();
        assert_eq!(
            at_limit
                .next_message(&[kind])
                .map(|message| message.is_some()),
            Ok(longest == 0),
            "{kind:?}: 상한 안의 길이를 거절했습니다"
        );

        let mut past_limit = HandshakeReader::new();
        past_limit.feed(&header(kind, longest + 1)).unwrap();
        assert_eq!(
            past_limit.next_message(&[kind]),
            Err(TlsError::Decode),
            "{kind:?}: 상한을 넘는 길이를 받아들였습니다"
        );
    }
}

#[test]
/// Even the longest Certificate the length field allows holds only what the budget gives, and
/// a message taken whole gives its room back.
fn a_message_still_arriving_holds_only_what_its_budget_gives() {
    let budget = Arc::new(Budget::new(64 * 1024));
    let mut reader = HandshakeReader::drawing_on(budget.clone());
    reader
        .feed(&header(HandshakeType::Certificate, 0xff_ffff))
        .unwrap();
    assert_eq!(reader.next_message(&[HandshakeType::Certificate]), Ok(None));
    let record = [0; crate::record::MAX_FRAGMENT];
    let refused = (0..0xff_ffff / record.len()).find_map(|_| reader.feed(&record).err());
    assert_eq!(
        refused,
        Some(TlsError::Internal),
        "예산이 주지 않은 만큼 메시지를 모았습니다"
    );
    assert!(budget.used() <= budget.limit());
    drop(reader);
    assert_eq!(budget.used(), 0, "읽기를 버려도 몫이 남았습니다");

    let mut reader = HandshakeReader::drawing_on(budget.clone());
    reader.feed(&header(HandshakeType::KeyUpdate, 1)).unwrap();
    reader.feed(&[0]).unwrap();
    assert!(budget.used() > 0);
    assert!(reader
        .next_message(&[HandshakeType::KeyUpdate])
        .unwrap()
        .is_some());
    assert_eq!(
        budget.used(),
        0,
        "다 꺼낸 메시지의 몫을 돌려주지 않았습니다"
    );
}
