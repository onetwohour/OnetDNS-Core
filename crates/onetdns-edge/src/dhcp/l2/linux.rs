use super::*;
use std::ffi::CStr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

pub(super) fn interface_index(server_ip: Ipv4Addr) -> io::Result<u32> {
    interface_name(&Addrs::load()?, server_ip).map(|(_, index)| index)
}

/// Makes each received datagram report its arrival interface.
pub(super) fn report_arrival_interface(socket: &UdpSocket) -> io::Result<()> {
    let on: libc::c_int = 1;
    // SAFETY: `on` is an int alive for the call, and its exact length is passed.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_PKTINFO,
            (&raw const on).cast(),
            libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
                .expect("The size of int fits in socklen_t"),
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Ends with WouldBlock or TimedOut at the socket receive timeout.
pub(super) fn recv_with_interface(
    socket: &UdpSocket,
    buf: &mut [u8],
    flags: libc::c_int,
) -> io::Result<(usize, Option<u32>)> {
    let info_len = u32::try_from(std::mem::size_of::<libc::in_pktinfo>())
        .expect("The size of in_pktinfo fits in u32");
    // SAFETY: CMSG_SPACE only computes a length.
    let space = unsafe { libc::CMSG_SPACE(info_len) } as usize;
    // Aligned for cmsghdr and larger than CMSG_SPACE(in_pktinfo) on every Linux ABI.
    let mut control = [0u64; 8];
    assert!(space <= std::mem::size_of_val(&control));
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // SAFETY: All-zero bits are a valid initial msghdr.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &raw mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = space as _;
    // SAFETY: The buffers and control data `message` points to live for the whole call.
    let received = unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut message, flags) };
    let len = usize::try_from(received).map_err(|_| io::Error::last_os_error())?;
    let mut interface = None;
    // SAFETY: Kernel-filled control data is walked only with the CMSG macros, within
    // msg_controllen.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&raw const message);
        while !header.is_null() {
            if (*header).cmsg_level == libc::IPPROTO_IP && (*header).cmsg_type == libc::IP_PKTINFO {
                let info =
                    std::ptr::read_unaligned(libc::CMSG_DATA(header).cast::<libc::in_pktinfo>());
                interface = u32::try_from(info.ipi_ifindex).ok();
            }
            header = libc::CMSG_NXTHDR(&raw const message, header);
        }
    }
    Ok((len, interface))
}

/// The IP_PKTINFO interface index picks the way out, so no broadcast route is needed. The
/// source address is the server address.
pub(super) fn send_on_interface(
    socket: &UdpSocket,
    index: u32,
    server_ip: Ipv4Addr,
    port: u16,
    payload: &[u8],
) -> io::Result<()> {
    // SAFETY: All-zero bits are a valid initial sockaddr_in.
    let mut destination: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    destination.sin_family = libc::AF_INET as libc::sa_family_t;
    destination.sin_port = port.to_be();
    destination.sin_addr.s_addr = u32::from_ne_bytes(Ipv4Addr::BROADCAST.octets());
    let info = libc::in_pktinfo {
        ipi_ifindex: i32::try_from(index).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "Interface index is too large")
        })?,
        ipi_spec_dst: libc::in_addr {
            s_addr: u32::from_ne_bytes(server_ip.octets()),
        },
        ipi_addr: libc::in_addr { s_addr: 0 },
    };
    let info_len = u32::try_from(std::mem::size_of::<libc::in_pktinfo>())
        .expect("The size of in_pktinfo fits in u32");
    // SAFETY: CMSG_SPACE only computes a length.
    let space = unsafe { libc::CMSG_SPACE(info_len) } as usize;
    // Aligned for cmsghdr and larger than CMSG_SPACE(in_pktinfo) on every Linux ABI.
    let mut control = [0u64; 8];
    assert!(space <= std::mem::size_of_val(&control));
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    };
    // SAFETY: All-zero bits are a valid initial msghdr.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_name = (&raw mut destination).cast();
    message.msg_namelen = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_in>())
        .expect("The size of sockaddr_in fits in socklen_t");
    message.msg_iov = &raw mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = space as _;
    // SAFETY: `control` was sized with CMSG_SPACE, so the first header and its data fit.
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&raw const message);
        (*header).cmsg_level = libc::IPPROTO_IP;
        (*header).cmsg_type = libc::IP_PKTINFO;
        (*header).cmsg_len = libc::CMSG_LEN(info_len) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(header).cast::<libc::in_pktinfo>(), info);
    }
    // SAFETY: The address, buffer, and control data `message` points to live for the whole
    // call.
    let sent = unsafe { libc::sendmsg(socket.as_raw_fd(), &raw const message, 0) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    if usize::try_from(sent).ok() != Some(payload.len()) {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "DHCP broadcast was only partly sent",
        ));
    }
    Ok(())
}

/// The list from getifaddrs, freed once on drop.
struct Addrs(*mut libc::ifaddrs);

impl Addrs {
    fn load() -> io::Result<Self> {
        let mut head = std::ptr::null_mut();
        // SAFETY: `head` is an out pointer libc fills; on success, Drop frees it once.
        if unsafe { libc::getifaddrs(&mut head) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(head))
    }

    /// Nodes are valid only while the list lives.
    fn iter(&self) -> impl Iterator<Item = &libc::ifaddrs> + '_ {
        let mut cursor = self.0;
        std::iter::from_fn(move || {
            if cursor.is_null() {
                return None;
            }
            // SAFETY: getifaddrs nodes stay valid until the list is freed.
            let item = unsafe { &*cursor };
            cursor = item.ifa_next;
            Some(item)
        })
    }
}

impl Drop for Addrs {
    fn drop(&mut self) {
        // SAFETY: Frees the list a successful getifaddrs returned, exactly once.
        unsafe { libc::freeifaddrs(self.0) };
    }
}

fn interface_name(addrs: &Addrs, server_ip: Ipv4Addr) -> io::Result<(std::ffi::CString, u32)> {
    let name = addrs
        .iter()
        .find(|item| {
            !item.ifa_addr.is_null()
                // SAFETY: sa_family is in the header every sockaddr variant shares.
                && unsafe { (*item.ifa_addr).sa_family } == libc::AF_INET as libc::sa_family_t
                // SAFETY: The family was checked to be AF_INET.
                && unsafe { (*item.ifa_addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr }
                    .to_ne_bytes()
                    == server_ip.octets()
        })
        // SAFETY: ifa_name is NUL-terminated per the getifaddrs contract.
        .map(|item| unsafe { CStr::from_ptr(item.ifa_name) }.to_owned())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("DHCP server address {server_ip} is not on any local interface"),
            )
        })?;
    // SAFETY: `name` is NUL-terminated, and libc only reads it.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((name, index))
}

/// Index and MAC of the Ethernet interface holding the server address.
fn interface(server_ip: Ipv4Addr) -> io::Result<(u32, [u8; 6])> {
    let addrs = Addrs::load()?;
    let (name, index) = interface_name(&addrs, server_ip)?;
    for item in addrs.iter() {
        if !item.ifa_addr.is_null()
            // SAFETY: Reads only the common sockaddr header.
            && unsafe { (*item.ifa_addr).sa_family } == libc::AF_PACKET as libc::sa_family_t
            // SAFETY: Both pointers are valid NUL-terminated interface names.
            && unsafe { libc::strcmp(item.ifa_name, name.as_ptr()) } == 0
        {
            // SAFETY: The family was checked to be AF_PACKET.
            let link = unsafe { &*item.ifa_addr.cast::<libc::sockaddr_ll>() };
            if link.sll_halen >= 6 {
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&link.sll_addr[..6]);
                if onetdns_core::mac::names_device(mac) {
                    return Ok((index, mac));
                }
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        format!(
            "Could not find the Ethernet MAC of DHCP interface {}",
            name.to_string_lossy()
        ),
    ))
}

pub(super) fn send(
    server_ip: Ipv4Addr,
    server_port: u16,
    target_ip: Ipv4Addr,
    target_mac: [u8; 6],
    payload: &[u8],
) -> io::Result<()> {
    const ETH_P_IP: u16 = 0x0800;
    let (interface_index, source_mac) = interface(server_ip)?;
    let frame = build_frame(
        source_mac,
        target_mac,
        server_ip,
        server_port,
        target_ip,
        payload,
    )?;
    // SAFETY: The arguments are the integer values the Linux AF_PACKET socket call takes.
    let raw = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            i32::from(ETH_P_IP.to_be()),
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Takes sole ownership of the fd a successful socket call returned.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: All-zero bits are a valid initial sockaddr_ll.
    let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    address.sll_family = libc::AF_PACKET as u16;
    address.sll_protocol = ETH_P_IP.to_be();
    address.sll_ifindex = i32::try_from(interface_index)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Interface index is too large"))?;
    address.sll_halen = 6;
    address.sll_addr[..6].copy_from_slice(&target_mac);
    // SAFETY: `frame` and the sockaddr_ll live for the call, and each length is its real size.
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            frame.as_ptr().cast(),
            frame.len(),
            0,
            (&raw const address).cast::<libc::sockaddr>(),
            libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_ll>())
                .expect("The size of sockaddr_ll fits in socklen_t"),
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    if usize::try_from(sent).ok() != Some(frame.len()) {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "DHCP Ethernet frame was only partly sent",
        ));
    }
    Ok(())
}
