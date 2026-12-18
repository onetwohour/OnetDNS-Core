//! The system neighbor table: the hardware address behind each IPv4 and IPv6 neighbor, read from
//! the kernel without running a program.

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;

use onetdns_core::mac::MacText;

/// Bounds memory on large networks.
const MAX_NEIGHBORS: usize = 65_536;

/// The device behind each address. None marks an address two links give different hardware
/// addresses, which names no device: link-local addresses repeat across links.
pub(super) type Neighbors = HashMap<IpAddr, Option<MacText>>;

pub(super) fn read() -> io::Result<Neighbors> {
    let mut table = Table::default();
    system::read(&mut table)?;
    Ok(table.0)
}

#[derive(Default)]
struct Table(Neighbors);

impl Table {
    fn add(&mut self, ip: IpAddr, hardware: &[u8]) {
        let Some(mac) = device(hardware) else {
            return;
        };
        let full = self.0.len() >= MAX_NEIGHBORS;
        match self.0.entry(ip) {
            Entry::Occupied(mut known) => {
                if *known.get() != Some(mac) {
                    known.insert(None);
                }
            }
            Entry::Vacant(slot) if !full => {
                slot.insert(Some(mac));
            }
            Entry::Vacant(_) => {}
        }
    }
}

/// Only a unicast six-byte hardware address names a device.
fn device(hardware: &[u8]) -> Option<MacText> {
    let mac = <[u8; 6]>::try_from(hardware).ok()?;
    // The low bit of the first octet marks a group address: broadcast or multicast.
    (mac != [0; 6] && mac[0] & 1 == 0).then(|| MacText::new(mac))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) use system::Changes;

/// Darwin and Windows do not report changes to the table, so it is read on a timer there.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(super) enum Changes {}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
impl Changes {
    pub(super) fn subscribe() -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(super) fn wait(
        &self,
        _: &Neighbors,
        _: &std::sync::atomic::AtomicBool,
    ) -> io::Result<bool> {
        match *self {}
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod system {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use onetdns_core::poll::{self, AsSocket, Bell, Interest};

    use super::{netlink, Neighbors, Table};

    /// A netlink header and an ndmsg.
    const REQUEST_LEN: usize = 28;
    const RTM_GETNEIGH: u16 = 30;
    const NLM_F_REQUEST: u16 = 0x1;
    const NLM_F_DUMP: u16 = 0x300;
    /// The kernel puts at most 32 KiB in one datagram of a dump.
    const REPLY_BYTES: usize = 32 * 1024;
    /// The group the kernel reports neighbor changes to.
    const RTMGRP_NEIGH: u32 = 1 << 2;

    /// The kernel's reports of changes to the table.
    pub(in super::super) struct Changes {
        socket: OwnedFd,
        /// Rung when the stop signal is raised.
        bell: Bell,
    }

    impl Changes {
        pub(in super::super) fn subscribe() -> io::Result<Self> {
            let socket = open()?;
            // SAFETY: all-zero bits are a valid sockaddr_nl; port 0 lets the kernel pick one.
            let mut local: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            local.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            local.nl_groups = RTMGRP_NEIGH;
            // SAFETY: local outlives the call and its size goes with it.
            let bound = unsafe {
                libc::bind(
                    socket.as_raw_fd(),
                    (&raw const local).cast(),
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if bound != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                socket,
                bell: Bell::new()?,
            })
        }

        /// Returns false once a report may change what a read of the table gives, against
        /// `known`; true once `stop` is raised. Reports already queued are read first.
        pub(in super::super) fn wait(
            &self,
            known: &Neighbors,
            stop: &AtomicBool,
        ) -> io::Result<bool> {
            let _sleeper = crate::threads::Sleeper::bell(self.bell.addr(), &[stop]);
            loop {
                if self.changed(known)? {
                    return Ok(false);
                }
                if stop.load(Ordering::Acquire) {
                    return Ok(true);
                }
                let watched: [(&dyn AsSocket, Interest); 2] = [
                    (self.bell.socket(), Interest::Read),
                    (&self.socket, Interest::Read),
                ];
                poll::any_ready(watched, Duration::MAX)?;
                self.bell.drain();
            }
        }

        /// Reads the queued reports up to the first that may change what `known` names. Reports
        /// the socket had no room for may have.
        fn changed(&self, known: &Neighbors) -> io::Result<bool> {
            let mut report = [0u8; REPLY_BYTES];
            loop {
                match receive(&self.socket, &mut report, libc::MSG_DONTWAIT) {
                    Ok((len, 0)) => {
                        if netlink::changes(&report[..len], known) {
                            return Ok(true);
                        }
                    }
                    Ok(_) => {}
                    Err(error) => match error.raw_os_error() {
                        Some(libc::ENOBUFS) => return Ok(true),
                        Some(libc::EAGAIN) => return Ok(false),
                        Some(libc::EINTR) => {}
                        _ => return Err(error),
                    },
                }
            }
        }
    }

    pub(super) fn open() -> io::Result<OwnedFd> {
        // SAFETY: socket takes no pointers; the result is checked before use.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is a descriptor this function just opened and nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    pub(super) fn send(socket: &OwnedFd, request: &[u8]) -> io::Result<()> {
        // SAFETY: all-zero bits are a valid sockaddr_nl; port 0 is the kernel.
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: request and kernel outlive the call and their lengths go with them.
        let sent = unsafe {
            libc::sendto(
                socket.as_raw_fd(),
                request.as_ptr().cast(),
                request.len(),
                0,
                (&raw const kernel).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// One datagram, and the port that sent it: the kernel's is 0.
    pub(super) fn receive(
        socket: &OwnedFd,
        buf: &mut [u8],
        flags: libc::c_int,
    ) -> io::Result<(usize, u32)> {
        // SAFETY: all-zero bits are a valid sockaddr_nl.
        let mut from: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut from_len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        // SAFETY: buf and from outlive the call and their lengths go with them.
        let received = unsafe {
            libc::recvfrom(
                socket.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                flags,
                (&raw mut from).cast(),
                &mut from_len,
            )
        };
        let len = usize::try_from(received).map_err(|_| io::Error::last_os_error())?;
        Ok((len, from.nl_pid))
    }

    pub(super) fn read(table: &mut Table) -> io::Result<()> {
        let socket = open()?;
        // A dump that outlasts the time between reads is stuck; giving up lets the cache stop.
        let timeout = libc::timeval {
            tv_sec: super::super::REFRESH_SECS as libc::time_t,
            tv_usec: 0,
        };
        // SAFETY: optval points to a timeval that lives for the call, and its size goes with it.
        let set = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const timeout).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if set != 0 {
            return Err(io::Error::last_os_error());
        }
        // The ndmsg family, left zero, asks for every family.
        let mut request = [0u8; REQUEST_LEN];
        request[..4].copy_from_slice(&(REQUEST_LEN as u32).to_ne_bytes());
        request[4..6].copy_from_slice(&RTM_GETNEIGH.to_ne_bytes());
        request[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        send(&socket, &request)?;
        let mut reply = [0u8; REPLY_BYTES];
        loop {
            match receive(&socket, &mut reply, 0) {
                // Only the kernel answers a dump.
                Ok((len, 0)) => {
                    if netlink::parse(&reply[..len], table)? {
                        return Ok(());
                    }
                }
                Ok(_) => {}
                // A signal interrupts a receive with a timeout even under SA_RESTART.
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    }
}

/// rtnetlink as the kernel's UAPI headers lay it out, so the parser builds and is tested anywhere.
#[cfg(any(target_os = "linux", target_os = "android", test))]
mod netlink {
    use std::io;
    use std::net::IpAddr;

    use onetdns_core::mac::MacText;

    use super::{device, Neighbors, Table, MAX_NEIGHBORS};

    const NLMSG_HDRLEN: usize = 16;
    const NDMSG_LEN: usize = 12;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const RTM_NEWNEIGH: u16 = 28;
    const RTM_DELNEIGH: u16 = 29;
    const NDA_DST: u16 = 1;
    const NDA_LLADDR: u16 = 2;
    /// The top two bits of an attribute type are flags.
    const NLA_TYPE_MASK: u16 = 0x3fff;
    const AF_INET: u8 = 2;
    const AF_INET6: u8 = 10;
    /// REACHABLE, STALE, DELAY, PROBE and PERMANENT: the states whose hardware address the kernel
    /// sends to.
    const USABLE: u16 = 0x02 | 0x04 | 0x08 | 0x10 | 0x80;

    /// Adds one datagram's neighbors; true once the dump is done.
    pub(super) fn parse(mut datagram: &[u8], table: &mut Table) -> io::Result<bool> {
        while datagram.len() >= NLMSG_HDRLEN {
            let len = u32_at(datagram, 0) as usize;
            let Some(body) = datagram.get(NLMSG_HDRLEN..len) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "The kernel sent a malformed neighbor table message",
                ));
            };
            match u16_at(datagram, 4) {
                RTM_NEWNEIGH => {
                    if let Some((ip, Some(hardware))) = neighbor(body) {
                        table.add(ip, hardware);
                    }
                }
                // Both carry a negative errno first; zero is success.
                kind @ (NLMSG_ERROR | NLMSG_DONE) => {
                    let errno = body.get(..4).map_or(0, |_| u32_at(body, 0) as i32);
                    if errno < 0 {
                        return Err(io::Error::from_raw_os_error(-errno));
                    }
                    if kind == NLMSG_DONE {
                        return Ok(true);
                    }
                }
                _ => {}
            }
            datagram = datagram.get(len.next_multiple_of(4)..).unwrap_or(&[]);
        }
        Ok(false)
    }

    /// Whether a datagram of reports may change what a read of the table gives, against `known`.
    /// A report cut short may.
    pub(super) fn changes(mut datagram: &[u8], known: &Neighbors) -> bool {
        while datagram.len() >= NLMSG_HDRLEN {
            let len = u32_at(datagram, 0) as usize;
            let Some(body) = datagram.get(NLMSG_HDRLEN..len) else {
                return true;
            };
            let kind = u16_at(datagram, 4);
            if matches!(kind, RTM_NEWNEIGH | RTM_DELNEIGH) {
                // Bridges report their forwarding entries here too, which name no address.
                if let Some((ip, hardware)) = neighbor(body) {
                    let now = hardware.filter(|_| kind == RTM_NEWNEIGH).and_then(device);
                    if alters(known, ip, now) {
                        return true;
                    }
                }
            }
            datagram = datagram.get(len.next_multiple_of(4)..).unwrap_or(&[]);
        }
        false
    }

    /// Whether `ip` now naming `now`, or no device, may change what a read names.
    fn alters(known: &Neighbors, ip: IpAddr, now: Option<MacText>) -> bool {
        match known.get(&ip) {
            // One of the links that disagreed may be gone.
            Some(None) => true,
            Some(Some(mac)) => now != Some(*mac),
            None => now.is_some() && known.len() < MAX_NEIGHBORS,
        }
    }

    /// A neighbor's address, and the hardware address the kernel sends to it, if any.
    fn neighbor(body: &[u8]) -> Option<(IpAddr, Option<&[u8]>)> {
        let header = body.get(..NDMSG_LEN)?;
        let (mut destination, mut hardware) = (None, None);
        let mut attributes = &body[NDMSG_LEN..];
        while attributes.len() >= 4 {
            let len = usize::from(u16_at(attributes, 0));
            let data = attributes.get(4..len)?;
            match u16_at(attributes, 2) & NLA_TYPE_MASK {
                NDA_DST => destination = Some(data),
                NDA_LLADDR => hardware = Some(data),
                _ => {}
            }
            attributes = attributes.get(len.next_multiple_of(4)..).unwrap_or(&[]);
        }
        let ip = match (header[0], destination?) {
            (AF_INET, &[a, b, c, d]) => IpAddr::from([a, b, c, d]),
            (AF_INET6, octets) => IpAddr::from(<[u8; 16]>::try_from(octets).ok()?),
            _ => return None,
        };
        let usable = u16_at(header, 8) & USABLE != 0;
        Some((ip, hardware.filter(|_| usable)))
    }

    fn u16_at(bytes: &[u8], at: usize) -> u16 {
        u16::from_ne_bytes([bytes[at], bytes[at + 1]])
    }

    fn u32_at(bytes: &[u8], at: usize) -> u32 {
        u32::from_ne_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
    }
}

#[cfg(target_vendor = "apple")]
mod system {
    use std::io;

    use super::{routes, Table};

    pub(super) fn read(table: &mut Table) -> io::Result<()> {
        for family in [libc::AF_INET, libc::AF_INET6] {
            let mut mib = [
                libc::CTL_NET,
                libc::PF_ROUTE,
                0,
                family,
                libc::NET_RT_FLAGS,
                libc::RTF_LLINFO,
            ];
            routes::parse(&dump(&mut mib)?, table);
        }
        Ok(())
    }

    /// The table can grow between asking its size and reading it, so a read that finds the buffer
    /// short asks again.
    fn dump(mib: &mut [libc::c_int; 6]) -> io::Result<Vec<u8>> {
        for _ in 0..3 {
            let mut len: libc::size_t = 0;
            // SAFETY: a null buffer asks only for the size, which goes to `len`.
            let sized = unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    mib.len() as libc::c_uint,
                    std::ptr::null_mut(),
                    &mut len,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if sized != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut buf = vec![0u8; len];
            // SAFETY: buf outlives the call and `len` holds its size.
            let read = unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    mib.len() as libc::c_uint,
                    buf.as_mut_ptr().cast(),
                    &mut len,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if read == 0 {
                buf.truncate(len);
                return Ok(buf);
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ENOMEM) {
                return Err(error);
            }
        }
        Err(io::Error::other(
            "The neighbor table kept growing while it was read",
        ))
    }
}

/// Routing messages as Darwin's `<net/route.h>` lays them out, so the parser builds and is tested
/// anywhere.
#[cfg(any(target_vendor = "apple", test))]
mod routes {
    use std::net::IpAddr;

    use super::Table;

    /// sizeof(struct rt_msghdr).
    const RT_MSGHDR_LEN: usize = 92;
    const RTM_ADDRS_AT: usize = 12;
    const RTA_DST: usize = 0;
    const RTA_GATEWAY: usize = 1;
    const RTAX_MAX: usize = 8;
    const AF_INET: u8 = 2;
    const AF_LINK: u8 = 18;
    const AF_INET6: u8 = 30;

    #[cfg(target_vendor = "apple")]
    const _: () = assert!(std::mem::size_of::<libc::rt_msghdr>() == RT_MSGHDR_LEN);

    pub(super) fn parse(mut dump: &[u8], table: &mut Table) {
        while dump.len() >= 2 {
            let len = usize::from(u16::from_ne_bytes([dump[0], dump[1]]));
            let Some(message) = dump.get(..len).filter(|_| len >= RT_MSGHDR_LEN) else {
                return;
            };
            entry(message, table);
            dump = &dump[len..];
        }
    }

    fn entry(message: &[u8], table: &mut Table) {
        let at = RTM_ADDRS_AT;
        let present = u32::from_ne_bytes([
            message[at],
            message[at + 1],
            message[at + 2],
            message[at + 3],
        ]);
        let mut sockaddrs = [None; RTAX_MAX];
        let mut rest = &message[RT_MSGHDR_LEN..];
        for (index, slot) in sockaddrs.iter_mut().enumerate() {
            if present & (1 << index) == 0 {
                continue;
            }
            let Some(&len) = rest.first() else {
                return;
            };
            let len = usize::from(len);
            *slot = rest.get(..len);
            // Each address is padded to four bytes, and an empty one still takes four.
            rest = rest.get(len.max(1).next_multiple_of(4)..).unwrap_or(&[]);
        }
        let (Some(Some(destination)), Some(Some(gateway))) =
            (sockaddrs.get(RTA_DST), sockaddrs.get(RTA_GATEWAY))
        else {
            return;
        };
        if let (Some(ip), Some(hardware)) = (address(destination), link_address(gateway)) {
            table.add(ip, hardware);
        }
    }

    fn address(sockaddr: &[u8]) -> Option<IpAddr> {
        match *sockaddr.get(1)? {
            AF_INET => Some(IpAddr::from(<[u8; 4]>::try_from(sockaddr.get(4..8)?).ok()?)),
            AF_INET6 => {
                let mut octets = <[u8; 16]>::try_from(sockaddr.get(8..24)?).ok()?;
                // The kernel keeps a link-local address's interface in its second 16-bit word.
                if octets[0] == 0xfe && octets[1] & 0xc0 == 0x80 {
                    octets[2] = 0;
                    octets[3] = 0;
                }
                Some(IpAddr::from(octets))
            }
            _ => None,
        }
    }

    /// The hardware address in a sockaddr_dl follows the interface name.
    fn link_address(sockaddr: &[u8]) -> Option<&[u8]> {
        if *sockaddr.get(1)? != AF_LINK {
            return None;
        }
        let name = usize::from(*sockaddr.get(5)?);
        let len = usize::from(*sockaddr.get(6)?);
        sockaddr.get(8 + name..8 + name + len)
    }
}

#[cfg(windows)]
mod system {
    use std::io;
    use std::net::IpAddr;

    use super::Table;

    const NO_ERROR: u32 = 0;
    const ERROR_NOT_FOUND: u32 = 1168;
    const AF_UNSPEC: u16 = 0;
    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 23;
    /// Probe, delay, stale, reachable and permanent: the states whose hardware address the system
    /// sends to.
    const USABLE: std::ops::RangeInclusive<i32> = 2..=6;

    #[repr(C)]
    struct MibIpNetRow2 {
        /// SOCKADDR_INET.
        address: [u8; 28],
        _interface_index: u32,
        _interface_luid: u64,
        physical_address: [u8; 32],
        physical_address_length: u32,
        state: i32,
        _flags: u8,
        _reachability_time: u32,
    }

    const _: () = assert!(std::mem::size_of::<MibIpNetRow2>() == 88);

    #[repr(C)]
    struct MibIpNetTable2 {
        count: u32,
        rows: [MibIpNetRow2; 1],
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetIpNetTable2(family: u16, table: *mut *mut MibIpNetTable2) -> u32;
        fn FreeMibTable(memory: *const std::ffi::c_void);
    }

    /// The system allocates the table; this frees it.
    struct Owned(*mut MibIpNetTable2);

    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: the pointer came from GetIpNetTable2 and is freed once.
            unsafe { FreeMibTable(self.0.cast()) };
        }
    }

    pub(super) fn read(table: &mut Table) -> io::Result<()> {
        let mut raw = std::ptr::null_mut();
        // SAFETY: on success the call stores a table the system allocated, which Owned frees.
        let status = unsafe { GetIpNetTable2(AF_UNSPEC, &mut raw) };
        if status == ERROR_NOT_FOUND {
            return Ok(());
        }
        if status != NO_ERROR {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(status).unwrap_or(i32::MAX),
            ));
        }
        let owned = Owned(raw);
        // SAFETY: the system wrote `count` rows after the header of the table it returned, which
        // stays allocated while `owned` lives.
        let rows = unsafe {
            std::slice::from_raw_parts(
                (&raw const (*owned.0).rows).cast::<MibIpNetRow2>(),
                (*owned.0).count as usize,
            )
        };
        for row in rows.iter().filter(|row| USABLE.contains(&row.state)) {
            let len = (row.physical_address_length as usize).min(row.physical_address.len());
            if let Some(ip) = address(&row.address) {
                table.add(ip, &row.physical_address[..len]);
            }
        }
        Ok(())
    }

    fn address(sockaddr: &[u8; 28]) -> Option<IpAddr> {
        match u16::from_ne_bytes([sockaddr[0], sockaddr[1]]) {
            AF_INET => Some(IpAddr::from([
                sockaddr[4],
                sockaddr[5],
                sockaddr[6],
                sockaddr[7],
            ])),
            AF_INET6 => Some(IpAddr::from(<[u8; 16]>::try_from(&sockaddr[8..24]).ok()?)),
            _ => None,
        }
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows
)))]
mod system {
    pub(super) fn read(_: &mut super::Table) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "OnetDNS cannot read the neighbor table on this system",
        ))
    }
}

#[cfg(test)]
mod tests;
