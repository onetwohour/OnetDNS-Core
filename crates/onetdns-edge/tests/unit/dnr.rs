use super::*;

/// `doh1.example.com.` from the RFC 9463 example, 18 bytes.
const ADN: &[u8] = b"\x04doh1\x07example\x03com\x00";
/// alpn h2, port 443, dohpath `/q{?dns}`; 25 bytes.
const DOH_PARAMS: &[u8] = b"\x00\x01\x00\x03\x02h2\x00\x03\x00\x02\x01\xbb\x00\x07\x00\x08/q{?dns}";
/// alpn h2, port 443, dohpath `/{?dns}`; 24 bytes.
const SHORT_DOH_PARAMS: &[u8] =
    b"\x00\x01\x00\x03\x02h2\x00\x03\x00\x02\x01\xbb\x00\x07\x00\x07/{?dns}";

fn instance<A>(addrs: Vec<A>) -> Instance<A> {
    Instance {
        priority: 1,
        adn: Box::from(ADN),
        addrs,
        params: Box::from(DOH_PARAMS),
    }
}

#[test]
fn new_writes_each_parameter_as_key_length_value() {
    let params = [
        (1, Box::from(&b"\x02h2"[..])),
        (3, Box::from(&443u16.to_be_bytes()[..])),
        (7, Box::from(&b"/q{?dns}"[..])),
    ];
    let built = Instance::new(1, ADN, vec![Ipv4Addr::LOCALHOST], &params).unwrap();
    assert_eq!(built, instance(vec![Ipv4Addr::LOCALHOST]));

    let long = [(7, vec![0u8; 65_536].into_boxed_slice())];
    assert!(Instance::<Ipv4Addr>::new(1, ADN, Vec::new(), &long).is_none());
}

#[test]
fn dhcp4_instance_bytes() {
    let wire = instance(vec![
        Ipv4Addr::new(192, 168, 1, 10),
        Ipv4Addr::new(10, 0, 0, 1),
    ])
    .dhcp4()
    .unwrap();
    let mut expected = vec![0, 0, 0, 1, 18];
    expected.extend_from_slice(ADN);
    expected.extend_from_slice(&[8, 192, 168, 1, 10, 10, 0, 0, 1]);
    expected.extend_from_slice(DOH_PARAMS);
    let len = (expected.len() - 2) as u16;
    expected[..2].copy_from_slice(&len.to_be_bytes());
    assert_eq!(wire, expected);
    assert_eq!(usize::from(len), 4 + ADN.len() + 8 + DOH_PARAMS.len());
}

#[test]
fn dhcp4_address_length_fits_one_byte() {
    let addrs = |count: u8| {
        (0..count)
            .map(|i| Ipv4Addr::new(10, 0, 0, i))
            .collect::<Vec<_>>()
    };
    let fits = instance(addrs(63))
        .dhcp4()
        .expect("252바이트는 한 바이트 길이에 들어감");
    assert_eq!(fits[2 + 2 + 1 + ADN.len()], 252);
    assert!(
        instance(addrs(64)).dhcp4().is_none(),
        "256바이트는 들어가지 않음"
    );
}

#[test]
fn dhcp6_option_bytes() {
    let addr: Ipv6Addr = "fd00::53".parse().unwrap();
    let value = instance(vec![addr]).dhcp6().unwrap();
    let mut expected = vec![0, 1, 0, 18];
    expected.extend_from_slice(ADN);
    expected.extend_from_slice(&[0, 16]);
    expected.extend_from_slice(&addr.octets());
    expected.extend_from_slice(DOH_PARAMS);
    assert_eq!(value, expected);
    assert_eq!(value.len(), 6 + ADN.len() + 16 + DOH_PARAMS.len());
}

fn v6_addrs(count: u16) -> Vec<Ipv6Addr> {
    (0..count)
        .map(|i| Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, i))
        .collect()
}

#[test]
fn dhcp6_option_length_fits_two_bytes() {
    // 6 + 18 + 16n + 25 bytes must stay within 65,535.
    assert_eq!(instance(v6_addrs(4092)).dhcp6().unwrap().len(), 65_521);
    assert!(instance(v6_addrs(4093)).dhcp6().is_none());
}

#[test]
fn ra_option_bytes_are_padded_to_eight() {
    let addr: Ipv6Addr = "fd00::53".parse().unwrap();
    let option = instance(vec![addr]).ra(1_800).unwrap();
    let mut expected = vec![144, 10, 0, 1, 0, 0, 0x07, 0x08, 0, 18];
    expected.extend_from_slice(ADN);
    expected.extend_from_slice(&[0, 16]);
    expected.extend_from_slice(&addr.octets());
    expected.extend_from_slice(&[0, 25]);
    expected.extend_from_slice(DOH_PARAMS);
    assert_eq!(expected.len(), 73);
    expected.extend_from_slice(&[0; 7]);
    assert_eq!(option, expected);

    // A body of whole units gets no padding.
    let mut exact = instance(vec![addr]);
    exact.params = Box::from(SHORT_DOH_PARAMS);
    let option = exact.ra(1_800).unwrap();
    assert_eq!((option.len(), option[1]), (72, 9));
    assert_eq!(&option[48..], SHORT_DOH_PARAMS);
}

#[test]
fn ra_option_length_fits_one_byte_of_units() {
    // 57 + 16n bytes must round up to at most 255 units of 8 bytes.
    let largest = instance(v6_addrs(123)).ra(0).unwrap();
    assert_eq!((largest.len(), largest[1]), (2_032, 254));
    assert!(instance(v6_addrs(124)).ra(0).is_none());
}
