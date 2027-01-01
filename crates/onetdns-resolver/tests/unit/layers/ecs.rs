use super::*;

use onetdns_proto::{Name, RecordType, EDNS_PADDING};

fn asked() -> Message {
    Message::query(1, Name::from_str("x.test").unwrap(), RecordType::A)
}

#[test]
fn the_subnet_goes_out_cut_to_its_prefix() {
    let subnets: [(&str, &[u8]); 2] = [
        ("203.0.113.5", &[0, 1, 24, 0, 203, 0, 113]),
        (
            "2001:db8:1:2::5",
            &[0, 2, 56, 0, 0x20, 0x01, 0x0d, 0xb8, 0, 1, 0],
        ),
    ];
    for (address, sent) in subnets {
        let layer = EcsLayer::new(address.parse().unwrap());
        let marked = layer.with_subnet(&asked()).unwrap();
        assert_eq!(marked.option(EDNS_CLIENT_SUBNET), Some(sent));
    }
}

#[test]
fn the_clients_own_subnet_never_goes_out() {
    let mut request = asked();
    let options = &mut request.edns.get_or_insert_default().options;
    options.push(EDNS_CLIENT_SUBNET, &[0, 1, 32, 0, 198, 51, 100, 7]);
    options.push(EDNS_PADDING, &[0; 3]);
    let codes = |layer: EcsLayer| {
        let marked = layer.with_subnet(&request).unwrap();
        let options = marked.edns.unwrap().options;
        options.iter().map(|(code, _)| code).collect::<Vec<_>>()
    };
    let ours = EcsLayer::new("203.0.113.5".parse().unwrap());
    assert_eq!(codes(ours), [EDNS_PADDING, EDNS_CLIENT_SUBNET]);
    assert_eq!(codes(EcsLayer::strip()), [EDNS_PADDING]);
    assert!(EcsLayer::strip()
        .with_subnet(&asked())
        .unwrap()
        .edns
        .is_none());
}

#[test]
fn a_query_with_no_room_for_the_subnet_is_not_asked_without_it() {
    let layer = EcsLayer::new("203.0.113.5".parse().unwrap());
    let with_padding = |len| {
        let mut request = asked();
        let options = &mut request.edns.get_or_insert_default().options;
        assert!(options.push(EDNS_PADDING, &vec![0; len]));
        layer.with_subnet(&request)
    };
    let longest = usize::from(u16::MAX) - 4 - (4 + 7);
    let marked = with_padding(longest).unwrap();
    assert!(marked.option(EDNS_CLIENT_SUBNET).is_some());
    assert!(with_padding(longest + 1).is_none());
}
