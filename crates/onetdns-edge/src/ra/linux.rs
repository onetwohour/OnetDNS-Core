use super::{valid_router_solicitation_context, RaConfig};
use std::net::Ipv6Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::raw::{c_int, c_void};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use crate::dhcp::SHUTDOWN_POLL;
use onetdns_core::Uptime;

/// Anyone on the link can trigger solicited advertisements, so failures can be just as
/// frequent; only powers of two are logged, so logging adds no load.
static SEND_FAILURES: AtomicU64 = AtomicU64::new(0);

const AF_INET6: c_int = 10;
const SOCK_RAW: c_int = 3;
const IPPROTO_ICMPV6: c_int = 58;
const IPPROTO_IPV6: c_int = 41;
const IPV6_MULTICAST_HOPS: c_int = 18;
const IPV6_MULTICAST_IF: c_int = 17;
const IPV6_ADD_MEMBERSHIP: c_int = 20;
const IPV6_RECVPKTINFO: c_int = 49;
const IPV6_PKTINFO: c_int = 50;
const IPV6_RECVHOPLIMIT: c_int = 51;
const IPV6_HOPLIMIT: c_int = 52;

#[repr(C)]
struct Iovec {
    iov_base: *mut c_void,
    iov_len: usize,
}

#[repr(C)]
struct Msghdr {
    msg_name: *mut c_void,
    msg_namelen: u32,
    msg_iov: *mut Iovec,
    msg_iovlen: usize,
    msg_control: *mut c_void,
    msg_controllen: usize,
    msg_flags: c_int,
}

#[repr(C)]
struct Cmsghdr {
    cmsg_len: usize,
    cmsg_level: c_int,
    cmsg_type: c_int,
}

#[repr(C)]
struct Ipv6Mreq {
    /// 0 lets the kernel choose.
    multiaddr: [u8; 16],
    interface: u32,
}

#[repr(C)]
#[derive(Default)]
struct SockaddrIn6 {
    sin6_family: u16,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

extern "C" {
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn setsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *const c_void,
        optlen: u32,
    ) -> c_int;
    fn sendto(
        fd: c_int,
        buf: *const c_void,
        len: usize,
        flags: c_int,
        addr: *const c_void,
        addrlen: u32,
    ) -> isize;
    fn recvmsg(fd: c_int, msg: *mut Msghdr, flags: c_int) -> isize;
}

fn cmsg_align(length: usize) -> usize {
    let align = std::mem::size_of::<usize>();
    (length + align - 1) & !(align - 1)
}

/// ff02::1 on this interface; advertisements go here.
fn all_nodes(ifindex: u32) -> [u8; 28] {
    let mut b = [0u8; 28];
    b[0..2].copy_from_slice(&(AF_INET6 as u16).to_ne_bytes());
    let mut addr = [0u8; 16];
    addr[0] = 0xff;
    addr[1] = 0x02;
    addr[15] = 0x01;
    b[8..24].copy_from_slice(&addr);
    b[24..28].copy_from_slice(&ifindex.to_ne_bytes());
    b
}

/// Receives one router solicitation and decides whether to answer it. Truncated messages or
/// control data are dropped: trusting them would pass the checks with the hop limit or
/// destination missing.
fn recv_rs(fd: c_int, cfg: &RaConfig, buf: &mut [u8]) -> bool {
    let mut source = SockaddrIn6::default();
    let mut control = [0u8; 128];
    let mut iov = Iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut msg = Msghdr {
        msg_name: (&mut source as *mut SockaddrIn6).cast(),
        msg_namelen: std::mem::size_of::<SockaddrIn6>() as u32,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: control.as_mut_ptr().cast(),
        msg_controllen: control.len(),
        msg_flags: 0,
    };
    // Never blocks, so a wakeup with nothing to read cannot hold off the next advertisement.
    let n = unsafe { recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) };
    if n <= 0
        || msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
        || source.sin6_family != AF_INET6 as u16
    {
        return false;
    }

    let mut hop_limit: Option<i32> = None;
    let mut destination: Option<Ipv6Addr> = None;
    let mut ifindex: Option<u32> = None;
    let header_len = cmsg_align(std::mem::size_of::<Cmsghdr>());
    let mut offset = 0usize;
    while offset + std::mem::size_of::<Cmsghdr>() <= msg.msg_controllen {
        let header =
            unsafe { std::ptr::read_unaligned(control.as_ptr().add(offset).cast::<Cmsghdr>()) };
        if header.cmsg_len < header_len || offset + header.cmsg_len > msg.msg_controllen {
            return false;
        }
        let data = unsafe { control.as_ptr().add(offset + header_len) };
        let data_len = header.cmsg_len - header_len;
        if header.cmsg_level == IPPROTO_IPV6
            && header.cmsg_type == IPV6_HOPLIMIT
            && data_len >= std::mem::size_of::<c_int>()
        {
            hop_limit = Some(unsafe { std::ptr::read_unaligned(data.cast::<c_int>()) });
        } else if header.cmsg_level == IPPROTO_IPV6
            && header.cmsg_type == IPV6_PKTINFO
            && data_len >= 20
        {
            let mut address = [0u8; 16];
            unsafe { std::ptr::copy_nonoverlapping(data, address.as_mut_ptr(), 16) };
            destination = Some(Ipv6Addr::from(address));
            ifindex = Some(unsafe { std::ptr::read_unaligned(data.add(16).cast::<u32>()) });
        }
        let step = cmsg_align(header.cmsg_len);
        if step == 0 {
            return false;
        }
        offset = offset.saturating_add(step);
    }

    let source_ip = Ipv6Addr::from(source.sin6_addr);
    let Some((hop_limit, destination, ifindex)) = hop_limit
        .zip(destination)
        .zip(ifindex)
        .map(|((h, d), i)| (h, d, i))
    else {
        return false;
    };
    valid_router_solicitation_context(
        &buf[..n as usize],
        source_ip,
        destination,
        hop_limit,
        ifindex,
        cfg.interface_index,
    )
}

/// The raw ICMPv6 socket, and whether it answers solicitations: without every option that
/// needs, it only advertises periodically.
pub(super) struct Socket {
    fd: OwnedFd,
    solicited: bool,
}

impl Socket {
    pub(super) fn open(interface_index: u32) -> std::io::Result<Self> {
        // SAFETY: takes no pointer; the result is checked before use.
        let fd = unsafe { socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6) };
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            return Err(std::io::Error::new(
                error.kind(),
                format!("could not open a raw ICMPv6 socket, which needs CAP_NET_RAW: {error}"),
            ));
        }
        // SAFETY: `socket` just returned this descriptor, and nothing else owns it.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let solicited = set_options(fd.as_raw_fd(), interface_index);
        if !solicited {
            onetdns_core::warn!(event = "ra.ifindex_check_failed",
                "Could not set up receive-interface checks for IPv6 router advertisements; sending periodic advertisements only, not solicited ones"
            );
        }
        Ok(Self { fd, solicited })
    }
}

/// Whether every option needed to answer solicitations is set.
fn set_options(fd: c_int, interface_index: u32) -> bool {
    let hops: c_int = 255;
    let on: c_int = 1;
    // Router solicitations go to ff02::2, which hosts with forwarding off do not join.
    let all_routers = Ipv6Mreq {
        multiaddr: [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02],
        interface: interface_index,
    };
    let mut set = set_option(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops);
    set &= set_option(fd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on);
    set &= set_option(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on);
    set &= set_option(fd, IPPROTO_IPV6, IPV6_ADD_MEMBERSHIP, &all_routers);
    if interface_index != 0 {
        set &= set_option(fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, &interface_index);
    }
    set
}

fn set_option<T>(fd: c_int, level: c_int, name: c_int, value: &T) -> bool {
    let len = std::mem::size_of::<T>() as u32;
    // SAFETY: `value` is a live reference to `len` bytes for the length of the call.
    unsafe { setsockopt(fd, level, name, (value as *const T).cast(), len) == 0 }
}

/// Sends one advertisement to every node on the link.
pub(super) fn send(socket: &Socket, pkt: &[u8], interface_index: u32) {
    let dst = all_nodes(interface_index);
    // SAFETY: both buffers are live for the length of the call.
    let n = unsafe {
        sendto(
            socket.fd.as_raw_fd(),
            pkt.as_ptr().cast(),
            pkt.len(),
            0,
            dst.as_ptr().cast(),
            dst.len() as u32,
        )
    };
    if n < 0 {
        let error = std::io::Error::last_os_error();
        let count = SEND_FAILURES.fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_power_of_two() {
            onetdns_core::warn!(event = "ra.send_failed", interface = interface_index, count = count, %error, "Failed to send IPv6 router advertisement; devices on this link will not learn this server as their DNS");
        }
    }
}

/// Once `announce` is set, advertises every interval and answers solicitations in between.
pub(super) fn run(
    socket: &Socket,
    cfg: &RaConfig,
    shutdown: &AtomicBool,
    announce: &AtomicBool,
    send: impl Fn(),
) {
    while !announce.load(Ordering::Acquire) {
        if shutdown.load(Ordering::Relaxed) {
            return;
        }
        std::thread::sleep(SHUTDOWN_POLL);
    }
    send();
    let interval = Duration::from_secs(cfg.interval);
    // Hosts age the advertised lifetimes in real time, so time spent suspended counts.
    let mut last = Uptime::now();
    let mut buf = [0u8; 1500];
    while !shutdown.load(Ordering::Relaxed) {
        let wait = next_wait(interval, last.elapsed());
        if !socket.solicited {
            std::thread::sleep(wait);
        } else if readable(socket.fd.as_raw_fd(), wait)
            && recv_rs(socket.fd.as_raw_fd(), cfg, &mut buf)
        {
            send();
        }
        if last.elapsed() >= interval {
            send();
            last = Uptime::now();
        }
    }
}

/// Never past the next periodic advertisement: the router lifetime may be no longer than the
/// interval.
fn next_wait(interval: Duration, elapsed: Duration) -> Duration {
    interval.saturating_sub(elapsed).min(SHUTDOWN_POLL)
}

/// Whether a message waits to be read, after at most `wait`.
fn readable(fd: c_int, wait: Duration) -> bool {
    let mut pending = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let millis = c_int::try_from(wait.as_micros().div_ceil(1000)).unwrap_or(c_int::MAX);
    // SAFETY: `pending` is one live pollfd for the length of the call.
    unsafe { libc::poll(&mut pending, 1, millis) > 0 }
}

#[cfg(test)]
#[path = "../../tests/unit/ra/linux.rs"]
mod tests;
