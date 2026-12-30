use super::*;

#[test]
/// A name whose label holds a dot is not the name of separate labels, nor under their parent.
fn a_static_name_keeps_its_labels() {
    let mut zone = StaticZone::new("corp.test");
    zone.insert("a.b.corp.test", RewriteTarget::Records(Vec::new()))
        .unwrap();
    zone.insert("x\\.y.corp.test", RewriteTarget::Records(Vec::new()))
        .unwrap();
    assert!(matches!(
        zone.answer("a.b.corp.test"),
        StaticAnswer::Data(_)
    ));
    assert!(matches!(
        zone.answer("a\\.b.corp.test"),
        StaticAnswer::NxDomain
    ));
    assert!(matches!(
        zone.answer("x\\.y.corp.test"),
        StaticAnswer::Data(_)
    ));
    assert!(
        matches!(zone.answer("y.corp.test"), StaticAnswer::NxDomain),
        "레이블 안의 점을 경계로 보고 상위 이름을 만들었습니다"
    );
    assert!(zone
        .insert("x\\.y.other.test", RewriteTarget::Records(Vec::new()))
        .is_err());
}
