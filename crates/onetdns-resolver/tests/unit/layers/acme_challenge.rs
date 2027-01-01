use super::*;

use crate::layers::testing::{query, Mock};
use crate::testing::over;

#[test]
fn a_pending_challenge_is_answered_with_authority() {
    let name = "_acme-challenge.layer-test.example";
    publish(name, "proof");
    let layer = over(Mock::new(1, 0), AcmeChallengeLayer);
    let response = layer.resolve(&query(name, RecordType::TXT)).unwrap();
    withdraw(&format!("{}.", name.to_ascii_uppercase()));

    assert!(response.header.authoritative);
    assert_eq!(
        response.answers[0].rdata,
        RData::Txt(vec![b"proof".to_vec()])
    );
    let passed = layer.resolve(&query(name, RecordType::TXT)).unwrap();
    assert!(
        !passed.header.authoritative,
        "nothing pending reaches the inner resolver"
    );
}

#[test]
fn the_challenge_label_is_matched_in_any_case() {
    let name = "_acme-challenge.case-test.example";
    publish(name, "proof");
    let layer = over(Mock::new(1, 0), AcmeChallengeLayer);
    let query = query("_ACME-Challenge.Case-Test.Example", RecordType::TXT);
    let response = layer.resolve(&query).unwrap();
    withdraw(name);

    assert!(
        response.header.authoritative,
        "대소문자가 다른 질의에도 답해야 합니다"
    );
}
