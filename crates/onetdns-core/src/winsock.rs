use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Once;

pub(crate) const SOCK_STREAM: i32 = 1;
pub(crate) const SOCK_DGRAM: i32 = 2;
pub(crate) const IPPROTO_TCP: i32 = 6;
pub(crate) const IPPROTO_UDP: i32 = 17;
pub(crate) const IPPROTO_IPV6: i32 = 41;
pub(crate) const IPV6_V6ONLY: i32 = 27;
pub(crate) const TCP_NODELAY: i32 = 1;
pub(crate) const SOL_SOCKET: i32 = 0xffff;
pub(crate) const SO_RANDOMIZE_PORT: i32 = 0x3005;
pub(crate) const SO_RCVBUF: i32 = 0x1002;
pub(crate) const SO_CONNECT_TIME: i32 = 0x700c;

const SO_LINGER: i32 = 0x0080;
const SIO_BASE_HANDLE: u32 = 0x4800_0022;
const AF_INET: i32 = 2;
const AF_INET6: i32 = 23;
const INVALID_SOCKET: usize = usize::MAX;
const WSA_FLAG_OVERLAPPED: u32 = 0x01;
const WSA_FLAG_NO_HANDLE_INHERIT: u32 = 0x80;

/// Room for a `SOCKADDR_IN6`, the larger of the two.
#[repr(C, align(8))]
struct RawSockAddr([u8; 28]);

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSASocketW(
        af: i32,
        kind: i32,
        protocol: i32,
        protocol_info: *mut core::ffi::c_void,
        group: u32,
        flags: u32,
    ) -> usize;
    fn setsockopt(socket: usize, level: i32, name: i32, value: *const u8, len: i32) -> i32;
    fn getsockopt(socket: usize, level: i32, name: i32, value: *mut u8, len: *mut i32) -> i32;
    #[link_name = "bind"]
    fn bind_socket(socket: usize, name: *const u8, len: i32) -> i32;
    #[link_name = "connect"]
    fn connect_socket(socket: usize, name: *const u8, len: i32) -> i32;
    #[link_name = "listen"]
    fn listen_socket(socket: usize, backlog: i32) -> i32;
    fn WSAIoctl(
        socket: usize,
        code: u32,
        input: *const core::ffi::c_void,
        input_len: u32,
        output: *mut core::ffi::c_void,
        output_len: u32,
        returned: *mut u32,
        overlapped: *mut core::ffi::c_void,
        completion: *mut core::ffi::c_void,
    ) -> i32;
}

/// As std opens them: overlapped, and not inherited by child processes.
#[allow(clippy::disallowed_methods)]
pub(crate) fn open(addr: &SocketAddr, kind: i32, protocol: i32) -> io::Result<usize> {
    // A raw call while std starts Winsock fails with WSASYSCALLFAILURE.
    static STARTED: Once = Once::new();
    STARTED.call_once(|| drop(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))));
    let family = if addr.is_ipv4() { AF_INET } else { AF_INET6 };
    // SAFETY: every argument is a plain value or null.
    let handle = unsafe {
        WSASocketW(
            family,
            kind,
            protocol,
            core::ptr::null_mut(),
            0,
            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    if handle == INVALID_SOCKET {
        return Err(io::Error::last_os_error());
    }
    Ok(handle)
}

pub(crate) fn set_option(socket: usize, level: i32, name: i32, value: u32) -> io::Result<()> {
    set(socket, level, name, &value)
}

pub(crate) fn get_option(socket: usize, level: i32, name: i32) -> io::Result<u32> {
    let mut value = 0u32;
    let mut len = std::mem::size_of::<u32>() as i32;
    // SAFETY: a live socket, and `value` and `len` outlive the call with `len` holding its size.
    let rc = unsafe {
        getsockopt(
            socket,
            level,
            name,
            (&mut value as *mut u32).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(value)
}

pub(crate) fn reset_on_close(socket: usize) -> io::Result<()> {
    // LINGER { l_onoff: 1, l_linger: 0 }
    set(socket, SOL_SOCKET, SO_LINGER, &[1u16, 0])
}

fn set<T>(socket: usize, level: i32, name: i32, value: &T) -> io::Result<()> {
    // SAFETY: a live socket and an option value that outlives the call.
    let rc = unsafe {
        setsockopt(
            socket,
            level,
            name,
            (value as *const T).cast(),
            std::mem::size_of::<T>() as i32,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn bind(socket: usize, addr: SocketAddr) -> io::Result<()> {
    let (raw, len) = sockaddr(addr);
    // SAFETY: `raw` holds `len` bytes of a valid socket address for this family.
    if unsafe { bind_socket(socket, raw.0.as_ptr(), len) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// On a non-blocking socket a connect in progress fails with `WSAEWOULDBLOCK`.
pub(crate) fn connect(socket: usize, addr: SocketAddr) -> io::Result<()> {
    let (raw, len) = sockaddr(addr);
    // SAFETY: as in `bind`.
    if unsafe { connect_socket(socket, raw.0.as_ptr(), len) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn sockaddr(addr: SocketAddr) -> (RawSockAddr, i32) {
    let mut raw = RawSockAddr([0; 28]);
    let len = match addr {
        SocketAddr::V4(v4) => {
            raw.0[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
            raw.0[2..4].copy_from_slice(&v4.port().to_be_bytes());
            raw.0[4..8].copy_from_slice(&v4.ip().octets());
            16
        }
        SocketAddr::V6(v6) => {
            raw.0[0..2].copy_from_slice(&(AF_INET6 as u16).to_ne_bytes());
            raw.0[2..4].copy_from_slice(&v6.port().to_be_bytes());
            raw.0[4..8].copy_from_slice(&v6.flowinfo().to_ne_bytes());
            raw.0[8..24].copy_from_slice(&v6.ip().octets());
            raw.0[24..28].copy_from_slice(&v6.scope_id().to_ne_bytes());
            28
        }
    };
    (raw, len)
}

pub(crate) fn listen(socket: usize, backlog: i32) -> io::Result<()> {
    // SAFETY: a live, bound socket.
    if unsafe { listen_socket(socket, backlog) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// For control codes that take a 4-byte input and return nothing.
pub(crate) fn ioctl(socket: usize, code: u32, value: u32) -> io::Result<()> {
    control(socket, code, &value.to_ne_bytes(), &mut [])
}

/// The socket below any layered provider, the only one that the driver knows.
pub(crate) fn base(socket: usize) -> io::Result<usize> {
    let mut base = [0; std::mem::size_of::<usize>()];
    control(socket, SIO_BASE_HANDLE, &[], &mut base)?;
    Ok(usize::from_ne_bytes(base))
}

fn control(socket: usize, code: u32, input: &[u8], output: &mut [u8]) -> io::Result<()> {
    let mut returned = 0;
    // SAFETY: both slices and the length slot outlive the call, which is not overlapped.
    let rc = unsafe {
        WSAIoctl(
            socket,
            code,
            input.as_ptr().cast(),
            input.len() as u32,
            output.as_mut_ptr().cast(),
            output.len() as u32,
            &mut returned,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
