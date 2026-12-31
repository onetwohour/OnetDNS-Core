use super::*;
use crate::native::backend::Resolver;
use crate::resolver::layers::testing::{query, Mock};
use crate::resolver::testing::over;

#[test]
fn a_pending_challenge_is_answered_with_authority() {
    let name = "_acme-challenge.layer-test.example";
    crate::tls_material::acme::set_dns01(name, "proof");
    let layer = over(Mock::new(1, 0), AcmeChallengeLayer);
    let response = layer.resolve(&query(name, RecordType::TXT)).unwrap();
    crate::tls_material::acme::clear_dns01(name);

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
    crate::tls_material::acme::set_dns01(name, "proof");
    let layer = over(Mock::new(1, 0), AcmeChallengeLayer);
    let query = query("_ACME-Challenge.Case-Test.Example", RecordType::TXT);
    let response = layer.resolve(&query).unwrap();
    crate::tls_material::acme::clear_dns01(name);

    assert!(
        response.header.authoritative,
        "대소문자가 다른 질의에도 답해야 합니다"
    );
}
