use super::{SeenSignatures, SignatureUse};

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
