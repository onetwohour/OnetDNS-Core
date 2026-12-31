use super::*;
use crate::native::backend::Resolver;
use crate::resolver::layers::testing::{query, Mock};
use crate::resolver::testing::over;

#[test]
fn any_answers_every_fixed_address() {
    let table = LocalAddressTable::new(
        &[("router.lan".into(), Ipv4Addr::new(192, 168, 0, 1))],
        &[("router.lan".into(), "fd00::1".parse().unwrap())],
        Arc::new(std::sync::atomic::AtomicU32::new(60)),
    )
    .unwrap();
    let layer = over(
        Mock::new(7, 0),
        LocalAddressLayer::new(Arc::new(table), None),
    );
    let answer = |qtype| layer.resolve(&query("router.lan", qtype)).unwrap();
    let any = answer(RecordType::ANY);
    assert_eq!(
        any.answers.len(),
        2,
        "ANY 가 고정 주소를 모두 답하지 않았습니다"
    );
    assert!(
        any.authorities.is_empty(),
        "주소가 있는데 부정 SOA 가 붙었습니다"
    );
    assert_eq!(answer(RecordType::TXT).authorities.len(), 1);
}
