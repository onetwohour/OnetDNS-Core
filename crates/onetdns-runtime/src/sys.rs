//! Platform-specific socket binding and CPU placement. SO_REUSEPORT is used only on Linux; other
//! platforms open one socket. CPU placement is hard affinity on Linux, an ideal processor on
//! Windows, and nothing elsewhere.

use std::io;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::time::Duration;

use onetdns_core::listen;

/// Shorter wakes up for nothing and burns CPU.
const MIN_POLL_INTERVAL: Duration = Duration::from_millis(1);

/// Longer makes shutdown and reload visibly slow.
const MAX_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Zero derives the count from the available parallelism.
pub fn worker_count(requested: usize) -> usize {
    if requested != 0 {
        return requested;
    }
    std::thread::available_parallelism().map_or(1, |n| n.get())
}

pub fn poll_interval(requested: Duration) -> Duration {
    requested.clamp(MIN_POLL_INTERVAL, MAX_POLL_INTERVAL)
}

/// Does not use the worker index as the CPU number: under containers or taskset the allowed CPUs
/// are a sparse subset, and using indexes directly would target forbidden CPUs, so pinning fails or
/// some allowed cores sit idle. `None` when the set is empty.
#[cfg(any(target_os = "linux", windows, test))]
fn allowed_cpu(mask: &[u64], worker: usize) -> Option<usize> {
    let count: usize = mask.iter().map(|word| word.count_ones() as usize).sum();
    if count == 0 {
        return None;
    }
    let mut target = worker % count;
    for (word_index, &word) in mask.iter().enumerate() {
        let mut remaining = word;
        while remaining != 0 {
            let bit = remaining.trailing_zeros() as usize;
            if target == 0 {
                return Some(word_index * 64 + bit);
            }
            target -= 1;
            remaining &= remaining - 1;
        }
    }
    None
}

/// Not one socket per worker: reuseport distribution hashes the 4-tuple, so a client with a fixed
/// source always lands on the same socket. With as many sockets as workers, that client's load is
/// tied to one worker while the rest idle; grouping sockets by CPU count and letting several
/// workers read each socket loosens that.
#[cfg(any(target_os = "linux", test))]
fn udp_socket_groups(n: usize) -> usize {
    let cpus = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1);
    n.min(cpus).max(1)
}

/// Gives each of `n` workers a handle, round-robin over the distinct sockets, so the first handle
/// of every socket comes before any second one.
pub(crate) fn fan_out_udp(groups: &[UdpSocket], n: usize) -> io::Result<Vec<UdpSocket>> {
    if groups.is_empty() {
        return Err(io::Error::other("no UDP socket to serve"));
    }
    let mut socks = Vec::with_capacity(n);
    for idx in 0..n {
        socks.push(groups[idx % groups.len()].try_clone()?);
    }
    Ok(socks)
}

/// The distinct sockets `n` UDP workers read: several in one SO_REUSEPORT group on Linux,
/// otherwise one. Port 0 does not use reuseport: each socket would get a different port.
pub fn bind_udp(addr: SocketAddr, n: usize) -> io::Result<Vec<UdpSocket>> {
    #[cfg(target_os = "linux")]
    if addr.port() != 0 {
        let group = (0..udp_socket_groups(n)).map(|_| listen::shared_udp(addr));
        if let Ok(sockets) = group.collect() {
            return Ok(sockets);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = n;
    Ok(vec![listen::udp(addr)?])
}

/// The distinct sockets `n` threads accept from: one each in one SO_REUSEPORT group on Linux,
/// otherwise one. TCP has a different 4-tuple per connection, so one listener per thread has no
/// UDP-style pinning problem.
pub fn bind_tcp(addr: SocketAddr, n: usize) -> io::Result<Vec<TcpListener>> {
    #[cfg(target_os = "linux")]
    if addr.port() != 0 {
        if let Ok(sockets) = (0..n).map(|_| listen::shared_tcp(addr)).collect() {
            return Ok(sockets);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = n;
    Ok(vec![listen::tcp(addr)?])
}

/// Fills `headers` from the first on. Returns how many datagrams came.
///
/// # Safety
///
/// What each header points to must be valid for writes, as long as the header says.
#[cfg(target_os = "linux")]
pub(crate) unsafe fn recv_many(
    socket: &UdpSocket,
    headers: &mut [libc::mmsghdr],
    flags: libc::c_int,
) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    // SAFETY: the count is that of `headers`, and the caller answers for what they point to.
    let received = unsafe {
        libc::recvmmsg(
            socket.as_raw_fd(),
            headers.as_mut_ptr(),
            headers.len() as libc::c_uint,
            flags as _,
            std::ptr::null_mut(),
        )
    };
    usize::try_from(received).map_err(|_| io::Error::last_os_error())
}

/// Waits for room in a full send buffer. `failed` gets the destination and the length of each
/// datagram that could not leave.
///
/// # Safety
///
/// Each header must name a socket address and one part, both valid for reads.
#[cfg(target_os = "linux")]
pub(crate) unsafe fn send_many(
    socket: &UdpSocket,
    mut headers: &mut [libc::mmsghdr],
    mut failed: impl FnMut(SocketAddr, usize, &io::Error),
) {
    use std::os::fd::AsRawFd;
    while !headers.is_empty() {
        // SAFETY: the count is that of `headers`, and the caller answers for what they point to.
        let sent = unsafe {
            libc::sendmmsg(
                socket.as_raw_fd(),
                headers.as_mut_ptr(),
                headers.len() as libc::c_uint,
                0,
            )
        };
        let sent = usize::try_from(sent).unwrap_or_else(|_| {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                return 0;
            }
            let header = &headers[0].msg_hdr;
            // SAFETY: the caller answers for both pointers.
            let (name, part) = unsafe { (&*header.msg_name.cast(), &*header.msg_iov) };
            if let Some(client) = onetdns_core::posix::address(name) {
                failed(client, part.iov_len, &error);
            }
            1
        });
        headers = &mut headers[sent..];
    }
}

/// `recv_from` that fails with `WouldBlock` instead of waiting. The socket stays blocking: its mode
/// is shared by every handle to it, including that of a process it was handed to.
#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn recv_from_now(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    use std::os::fd::AsRawFd;
    // SAFETY: all-zero bytes are a valid sockaddr_storage.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: `buf` and `storage` outlive the call and their sizes are passed with them.
    let received = unsafe {
        libc::recvfrom(
            socket.as_raw_fd(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            libc::MSG_DONTWAIT,
            (&mut storage as *mut libc::sockaddr_storage).cast(),
            &mut len,
        )
    };
    let received = usize::try_from(received).map_err(|_| io::Error::last_os_error())?;
    let from = onetdns_core::posix::address(&storage)
        .ok_or_else(|| io::Error::other("datagram from an address that is not IP"))?;
    Ok((received, from))
}

#[cfg(windows)]
pub(crate) fn recv_from_now(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    if !onetdns_core::poll::readable(socket, Duration::ZERO)? {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    socket.recv_from(buf)
}

/// Does nothing where unsupported. Linux pins with hard affinity and Windows only states a
/// preference; the schedulers differ, so they are not forced to the same strength.
#[allow(unused_variables)]
pub fn pin_to_core(idx: usize) {
    #[cfg(target_os = "linux")]
    linux::pin_to_core(idx);
    #[cfg(windows)]
    let _ = windows::pin_to_core(idx);
}

#[cfg(target_os = "linux")]
mod linux {
    /// Reads the inherited affinity first and picks only within it. Failures are ignored: pinning
    /// is an optimisation and the server must work without it.
    pub fn pin_to_core(idx: usize) {
        let mut allowed = [0u64; 16];
        let size = size_of_val(&allowed);
        // SAFETY: the mask is a stack array and its size is passed with it.
        if unsafe { libc::sched_getaffinity(0, size, allowed.as_mut_ptr().cast()) } < 0 {
            return;
        }
        let Some(cpu) = super::allowed_cpu(&allowed, idx) else {
            return;
        };
        let mut mask = [0u64; 16];
        mask[cpu / 64] = 1u64 << (cpu % 64);
        // SAFETY: the mask is a stack array and its size is passed with it.
        unsafe {
            libc::sched_setaffinity(0, size, mask.as_ptr().cast());
        }
    }
}

/// Declares only the calls needed instead of pulling in a crate, like the service control bindings.
#[cfg(windows)]
mod windows {
    type Handle = isize;

    pub(super) const NO_IDEAL_PROCESSOR: u32 = u32::MAX;

    unsafe extern "system" {
        fn GetCurrentThread() -> Handle;
        fn GetCurrentProcess() -> Handle;
        fn GetProcessAffinityMask(
            process: Handle,
            process_mask: *mut usize,
            system_mask: *mut usize,
        ) -> i32;
        fn SetThreadIdealProcessor(thread: Handle, ideal: u32) -> u32;
    }

    /// Returns the previous ideal processor, or `NO_IDEAL_PROCESSOR` on failure.
    pub(super) fn set_ideal_processor(ideal: u32) -> u32 {
        // SAFETY: every argument is passed by value; the call touches none of our memory.
        unsafe { SetThreadIdealProcessor(GetCurrentThread(), ideal) }
    }

    /// Picks a core within the inherited affinity and states it as a preference. Failures are
    /// ignored: this is an optimisation.
    ///
    /// Unlike Linux it does not pin hard: on machines mixing performance and efficiency cores, a
    /// worker pinned to an efficiency core could not even move and would get slower; a preference
    /// keeps cache locality and leaves the decision to the scheduler. Ideal processor numbers mean
    /// something only within the thread's processor group, so on multi-group machines only CPUs of
    /// the default group are picked. Returns the previous ideal processor; `NO_IDEAL_PROCESSOR`
    /// means nothing changed.
    pub(super) fn pin_to_core(idx: usize) -> u32 {
        let mut allowed_mask: usize = 0;
        let mut system_mask: usize = 0;
        // SAFETY: both out-parameters are stack variables; the kernel writes one word to each.
        let read = unsafe {
            GetProcessAffinityMask(GetCurrentProcess(), &mut allowed_mask, &mut system_mask)
        };
        if read == 0 {
            return NO_IDEAL_PROCESSOR;
        }
        let allowed = [allowed_mask as u64];
        let Some(cpu) = super::allowed_cpu(&allowed, idx) else {
            return NO_IDEAL_PROCESSOR;
        };
        let Ok(cpu) = u32::try_from(cpu) else {
            return NO_IDEAL_PROCESSOR;
        };
        set_ideal_processor(cpu)
    }
}

#[cfg(test)]
#[path = "../tests/unit/sys.rs"]
mod tests;
