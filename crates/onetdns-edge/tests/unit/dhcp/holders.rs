use super::*;

#[test]
fn an_address_names_the_device_of_its_lease_only_when_one_device_holds_it() {
    let tv = [0x02, 0, 0, 0, 0, 1];
    let phone = [0x02, 0, 0, 0, 0, 2];
    let holders: LeaseHolders = [
        ([10, 0, 0, 5], tv),
        ([10, 0, 0, 6], phone),
        ([10, 0, 0, 6], tv),
        ([10, 0, 0, 7], [0xff; 6]),
    ]
    .into_iter()
    .map(|(ip, mac)| (Ipv4Addr::from(ip), mac))
    .collect();
    let at = |ip: &str| holders.holder(ip.parse().unwrap());
    assert_eq!(at("10.0.0.5"), Some(MacText::new(tv)));
    assert_eq!(
        at("10.0.0.6"),
        None,
        "두 기기가 임대한 주소는 어느 쪽으로도 보지 않아야 합니다"
    );
    assert_eq!(
        at("10.0.0.7"),
        None,
        "브로드캐스트 주소는 기기를 가리키지 않습니다"
    );
    assert_eq!(at("10.0.0.8"), None);
}
