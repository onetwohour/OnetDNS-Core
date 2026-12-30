use super::*;

#[test]
fn ignored_domain_suffix_match() {
    let matches = |name: &str, d: &str| {
        IgnoredNames::new(&[d.to_string()])
            .matches(Name::from_str(name).unwrap().as_uncompressed_wire())
    };
    assert!(matches("a.b.tracking.test.", "tracking.test"));
    assert!(matches("tracking.test", "tracking.test"));
    assert!(!matches("nottracking.test", "tracking.test"));
    assert!(
        matches("A.B.Tracking.TEST", " Tracking.Test. "),
        "목록 항목의 대소문자, 끝의 점(.), 앞뒤 공백은 미리 정규화되어 판정을 바꾸지 않아야 합니다"
    );
    assert!(matches(".", ""), "빈 항목은 루트와 일치해야 합니다");
    let dotted = Name::from_labels(vec![b"tracking".to_vec(), b"test.".to_vec()]).unwrap();
    assert!(
        IgnoredNames::new(&[dotted.to_string()]).matches(dotted.as_uncompressed_wire()),
        "끝 라벨이 마침표로 끝나는 이름을 다시 읽지 못했습니다: {dotted}"
    );
    assert!(
        !matches("tracking.test", ""),
        "빈 항목은 루트에만 일치해야 합니다"
    );
}
