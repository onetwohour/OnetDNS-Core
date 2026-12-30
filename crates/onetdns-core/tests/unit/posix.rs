use super::*;

#[test]
fn an_address_comes_back_whole_from_the_form_the_os_takes() {
    let v4: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let v6 = SocketAddrV6::new("2001:db8::1".parse().unwrap(), 5353, 7, 3).into();
    for addr in [v4, v6] {
        assert_eq!(address(&sockaddr(addr).0), Some(addr));
    }
}
