use super::*;

impl Departed {
    pub(crate) fn len(&self) -> usize {
        self.by_mac.len()
    }
}

fn lease(last: u8, expiry: u64, hostname: Option<&str>) -> Lease {
    Lease {
        mac: [0xda, 0, 0, 0, 0, last],
        ip: 0,
        expiry,
        hostname: hostname.map(str::to_owned),
        changed: 0,
    }
}

fn kept(departed: &Departed) -> Vec<u8> {
    let mut kept: Vec<u8> = departed.by_mac.keys().map(|mac| mac[5]).collect();
    kept.sort_unstable();
    assert_eq!(kept.len(), departed.order.len());
    kept
}

#[test]
fn only_a_named_made_up_address_is_kept() {
    let mut departed = Departed::new(8);
    departed.note(&lease(1, 10, None), 20);
    let mut vendor = lease(2, 10, Some("printer"));
    vendor.mac[0] = 0xb8;
    departed.note(&vendor, 20);
    assert!(kept(&departed).is_empty());
}

#[test]
fn the_oldest_goes_first_when_the_range_holds_fewer() {
    let mut departed = Departed::new(2);
    for (last, ended) in [(1, 30), (2, 10), (3, 20)] {
        departed.note(&lease(last, ended, Some("phone")), 100);
    }
    assert_eq!(
        kept(&departed),
        [1, 3],
        "가장 먼저 끝난 임대부터 잊어야 합니다"
    );

    departed.note(&lease(3, 40, Some("phone")), 100);
    departed.note(&lease(4, 35, Some("phone")), 100);
    assert_eq!(
        kept(&departed),
        [3, 4],
        "다시 끝난 주소는 끝난 시각이 새로 바뀌어야 합니다"
    );

    departed.returned([0xda, 0, 0, 0, 0, 3]);
    assert_eq!(kept(&departed), [4]);
    departed.set_limit(0);
    assert!(kept(&departed).is_empty());
}
