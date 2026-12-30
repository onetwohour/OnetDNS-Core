use super::*;

#[test]
fn windows_arp_row_abi_matches_ip_helper() {
    assert_eq!(std::mem::size_of::<MibIpNetRow>(), 24);
    assert_eq!(std::mem::align_of::<MibIpNetRow>(), 4);
    assert_eq!(std::mem::size_of::<MibIpAddrRow>(), 24);
    assert_eq!(std::mem::align_of::<MibIpAddrRow>(), 4);
    assert_eq!(std::mem::offset_of!(MibIpNetTable, rows), 4);
    assert_eq!(std::mem::offset_of!(MibIpAddrTable, rows), 4);
}

#[test]
fn windows_server_interface_selection_roundtrips_socket_option() {
    let socket = onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let raw = socket.as_raw_socket();
    let before = current_interface(raw).unwrap();
    let interface = interface_for(Ipv4Addr::LOCALHOST).unwrap();
    {
        let _guard = select_interface(&socket, interface).unwrap();
        assert_eq!(current_interface(raw).unwrap(), interface);
    }
    assert_eq!(current_interface(raw).unwrap(), before);
}
