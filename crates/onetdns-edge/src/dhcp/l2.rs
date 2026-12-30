//! Answers DHCPv4 clients that have no address yet, straight to their chaddr. Linux sends the
//! Ethernet, IP, and UDP frame itself and never touches the kernel neighbor table. Windows has no
//! raw Ethernet send API, so IP Helper pins the target's ARP entry for the duration of the send.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

use std::io;
use std::net::{Ipv4Addr, UdpSocket};

/// IP unicast to the client's chaddr, before it has an address.
pub fn send_initial_unicast(
    socket: &UdpSocket,
    server_ip: Ipv4Addr,
    server_port: u16,
    target_ip: Ipv4Addr,
    target_mac: [u8; 6],
    payload: &[u8],
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = socket;
        linux::send(server_ip, server_port, target_ip, target_mac, payload)
    }
    #[cfg(windows)]
    {
        let _ = server_port;
        windows::send(socket, server_ip, target_ip, target_mac, payload)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (
            socket,
            server_ip,
            server_port,
            target_ip,
            target_mac,
            payload,
        );
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "This operating system has no DHCPv4 L2 unicast sender",
        ))
    }
}

/// A socket bound to 0.0.0.0 receives broadcasts from every interface, and answering them would
/// reach devices on networks this server does not serve. Their addresses are outside its range, so
/// they get a NAK and drop the address they were using.
///
/// On Windows, a socket bound to the server address receives broadcasts arriving on that interface,
/// so it binds there. On Linux, a socket bound to the server address misses broadcasts, so it binds
/// to 0.0.0.0 and reads the arrival interface with each request.
pub fn bind_server_socket(server_ip: Ipv4Addr, port: u16) -> io::Result<UdpSocket> {
    #[cfg(windows)]
    let socket = onetdns_core::udp::bind((server_ip, port))?;
    #[cfg(not(windows))]
    let socket = onetdns_core::udp::bind((Ipv4Addr::UNSPECIFIED, port))?;
    #[cfg(target_os = "linux")]
    linux::report_arrival_interface(&socket)?;
    #[cfg(not(windows))]
    let _ = server_ip;
    Ok(socket)
}

/// The interface index is None where the platform cannot tell. Fails with WouldBlock or TimedOut
/// when nothing arrives in time.
pub fn recv_request(
    socket: &UdpSocket,
    wait: onetdns_core::udp::RecvWait,
    buf: &mut [u8],
) -> io::Result<(usize, Option<u32>)> {
    #[cfg(target_os = "linux")]
    {
        let _ = wait;
        linux::recv_with_interface(socket, buf, 0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        wait.recv_from(socket, buf).map(|(n, _)| (n, None))
    }
}

/// Like `recv_request`, but fails with `WouldBlock` at once when nothing is queued.
pub fn try_recv_request(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, Option<u32>)> {
    #[cfg(target_os = "linux")]
    {
        linux::recv_with_interface(socket, buf, libc::MSG_DONTWAIT)
    }
    #[cfg(not(target_os = "linux"))]
    {
        if !onetdns_core::poll::readable(socket, std::time::Duration::ZERO)? {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        socket.recv_from(buf).map(|(n, _)| (n, None))
    }
}

/// Index of the interface holding the server address; None where the platform cannot tell.
pub fn served_interface(server_ip: Ipv4Addr) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        linux::interface_index(server_ip).ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = server_ip;
        None
    }
}

/// Sent to 255.255.255.255 from a socket bound to 0.0.0.0, the kernel picks the way out from the
/// routing table: a LAN-only device without a default route fails the send, and a device with both
/// WAN and LAN sends the OFFER out the default route, away from the client.
///
/// Linux sends it out the interface holding the server address. Windows binds the socket to the
/// server address, so it leaves through that interface. When the address is not local, the
/// interface cannot carry broadcasts, or on other systems, the kernel chooses.
pub fn send_broadcast(
    socket: &UdpSocket,
    server_ip: Ipv4Addr,
    port: u16,
    payload: &[u8],
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if let Ok(index) = linux::interface_index(server_ip) {
        if linux::send_on_interface(socket, index, server_ip, port, payload).is_ok() {
            return Ok(());
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = server_ip;
    socket
        .send_to(payload, (Ipv4Addr::BROADCAST, port))
        .map(|_| ())
}

#[cfg(any(target_os = "linux", test))]
/// Ones' complement checksum, for the IPv4 header and the UDP pseudo-header.
fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    let mut high = None;
    for part in parts {
        for &byte in *part {
            if let Some(first) = high.take() {
                sum = sum.wrapping_add(u32::from(u16::from_be_bytes([first, byte])));
            } else {
                high = Some(byte);
            }
        }
    }
    if let Some(first) = high {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([first, 0])));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).expect("The checksum fits in 16 bits after the carry fold")
}

#[cfg(any(target_os = "linux", test))]
/// Ethernet II, IPv4, and UDP.
fn build_frame(
    source_mac: [u8; 6],
    target_mac: [u8; 6],
    server_ip: Ipv4Addr,
    server_port: u16,
    target_ip: Ipv4Addr,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    const ETHERNET_LEN: usize = 14;
    const IPV4_LEN: usize = 20;
    const UDP_LEN: usize = 8;
    let udp_len = UDP_LEN
        .checked_add(payload.len())
        .and_then(|length| u16::try_from(length).ok())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "DHCP UDP reply is too large")
        })?;
    let ip_len = u16::try_from(IPV4_LEN + usize::from(udp_len))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "DHCP IPv4 reply is too large"))?;
    let mut frame = vec![0u8; ETHERNET_LEN + usize::from(ip_len)];

    frame[..6].copy_from_slice(&target_mac);
    frame[6..12].copy_from_slice(&source_mac);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());

    let ip = &mut frame[ETHERNET_LEN..ETHERNET_LEN + IPV4_LEN];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&ip_len.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&server_ip.octets());
    ip[16..20].copy_from_slice(&target_ip.octets());
    let ip_checksum = checksum(&[ip]);
    ip[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    let udp_start = ETHERNET_LEN + IPV4_LEN;
    let udp = &mut frame[udp_start..];
    udp[..2].copy_from_slice(&server_port.to_be_bytes());
    udp[2..4].copy_from_slice(&68u16.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    udp[UDP_LEN..].copy_from_slice(payload);
    let source_octets = server_ip.octets();
    let target_octets = target_ip.octets();
    let udp_len_bytes = udp_len.to_be_bytes();
    let udp_checksum = checksum(&[
        &source_octets,
        &target_octets,
        &[0, 17],
        &udp_len_bytes,
        udp,
    ]);
    udp[6..8].copy_from_slice(
        &if udp_checksum == 0 {
            0xffffu16
        } else {
            udp_checksum
        }
        .to_be_bytes(),
    );
    Ok(frame)
}

#[cfg(test)]
#[path = "../../tests/unit/dhcp/l2.rs"]
mod tests;
