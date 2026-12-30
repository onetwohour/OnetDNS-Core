use super::*;

#[cfg(target_os = "linux")]
#[test]
/// A wrong index sends the OFFER away from the client, or fails the send on a device without a
/// default route.
fn broadcast_interface_is_the_one_holding_the_server_address() {
    // SAFETY: The literal is NUL-terminated.
    let loopback = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
    assert_ne!(loopback, 0);
    assert_eq!(
        linux::interface_index(Ipv4Addr::LOCALHOST).unwrap(),
        loopback
    );
    assert_eq!(
        linux::interface_index(Ipv4Addr::new(192, 0, 2, 254))
            .unwrap_err()
            .kind(),
        io::ErrorKind::AddrNotAvailable
    );
}

#[test]
fn ethernet_ipv4_udp_frame_has_valid_headers_and_checksums() {
    let source_mac = [0x02, 1, 2, 3, 4, 5];
    let target_mac = [0x02, 6, 7, 8, 9, 10];
    let server_ip = Ipv4Addr::new(192, 0, 2, 1);
    let target_ip = Ipv4Addr::new(192, 0, 2, 100);
    let payload = [1, 2, 3, 4, 5];
    let frame = build_frame(source_mac, target_mac, server_ip, 67, target_ip, &payload).unwrap();

    assert_eq!(&frame[..6], &target_mac);
    assert_eq!(&frame[6..12], &source_mac);
    assert_eq!(&frame[12..14], &0x0800u16.to_be_bytes());
    let ip = &frame[14..34];
    assert_eq!(ip[0], 0x45);
    assert_eq!(checksum(&[ip]), 0);
    assert_eq!(&ip[12..16], &server_ip.octets());
    assert_eq!(&ip[16..20], &target_ip.octets());
    let udp = &frame[34..];
    assert_eq!(&udp[..2], &67u16.to_be_bytes());
    assert_eq!(&udp[2..4], &68u16.to_be_bytes());
    assert_eq!(&udp[8..], &payload);
    let source_octets = server_ip.octets();
    let target_octets = target_ip.octets();
    let udp_len = u16::try_from(udp.len()).unwrap();
    let udp_len_bytes = udp_len.to_be_bytes();
    assert_eq!(
        checksum(&[
            &source_octets,
            &target_octets,
            &[0, 17],
            &udp_len_bytes,
            udp,
        ]),
        0
    );
}
