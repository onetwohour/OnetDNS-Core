use std::sync::Arc;

use onetdns_dnssec::tsig::{sign_message, verify_wire_detailed, TsigKey, WireVerification};
use onetdns_proto::{Message, Name, RecordType, Writer};
use onetdns_runtime::Transport;

use super::{unix_now, write_signed, SeenSignatures, SignatureUse};

#[test]
fn an_answer_with_no_room_for_its_signature_is_not_sent() {
    let key = TsigKey::new(Name::from_str("k").unwrap(), vec![7; 32]).unwrap();
    let mut request = Message::query(7, Name::from_str("a.example").unwrap(), RecordType::A);
    sign_message(&mut request, &key, unix_now(), None).unwrap();
    let wire = request.try_encode().unwrap();
    let verified = verify_wire_detailed(&wire, &key, unix_now(), None);
    let Ok(WireVerification::Valid { tsig, .. }) = verified else {
        panic!("방금 서명한 요청입니다");
    };
    let signature = key.signature_bytes();
    let signer = (Arc::new(key), tsig);
    let mut answer = request.clone();
    answer.additionals.clear();
    answer.header.response = true;
    let mut writer = Writer::new();
    for room in [0, 1, 11, 12, 100] {
        writer.limit_to(signature + room);
        let signed = write_signed(Transport::Do53Tcp, &request, &answer, &signer, &mut writer);
        assert_eq!(signed.is_empty(), room < 12, "{room}");
        assert!(signed.len() <= signature + room, "{room}");
    }
}

#[test]
fn a_signature_stays_refused_until_it_expires() {
    let mut seen = SeenSignatures::with_cap(4);
    assert_eq!(seen.note(b"first", 100, 40), SignatureUse::First);
    assert_eq!(
        seen.note(b"first", 100, 100),
        SignatureUse::Replayed,
        "유효 시간의 마지막 초에 다시 쓴 서명을 받았습니다"
    );
    assert_eq!(seen.note(b"other", 100, 100), SignatureUse::First);
    assert_eq!(
        seen.note(b"first", 100, 101),
        SignatureUse::First,
        "끝난 서명을 잊지 않았습니다"
    );
}

#[test]
fn a_full_record_turns_new_signatures_away_and_forgets_none() {
    let mut seen = SeenSignatures::with_cap(2);
    assert_eq!(seen.note(b"soon", 100, 0), SignatureUse::First);
    assert_eq!(seen.note(b"late", 200, 0), SignatureUse::First);
    assert_eq!(
        seen.note(b"new", 300, 50),
        SignatureUse::NoRoom,
        "다 찬 기록이 새 서명을 받았습니다"
    );
    assert_eq!(
        seen.note(b"soon", 100, 50),
        SignatureUse::Replayed,
        "자리를 내려고 아직 유효한 서명을 잊었습니다"
    );
    assert_eq!(
        seen.note(b"new", 300, 101),
        SignatureUse::First,
        "끝난 서명의 자리를 새 서명에 내주지 않았습니다"
    );
    assert_eq!(seen.note(b"late", 200, 101), SignatureUse::Replayed);
}
