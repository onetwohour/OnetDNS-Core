use super::*;
use crate::supervisor::channel::LINK;

/// The standard library does not reap a child it drops, so this value does.
impl From<std::process::Child> for Process {
    fn from(child: std::process::Child) -> Self {
        Process {
            pid: child.id() as libc::pid_t,
        }
    }
}

#[test]
#[cfg(target_os = "linux")]
fn memory_figures_are_read_in_kib() {
    let meminfo = "MemTotal:       16318500 kB\nMemAvailable:    9841224 kB\n";
    assert_eq!(kib(meminfo, "MemAvailable:"), Some(9_841_224));
    assert_eq!(kib(meminfo, "MemFree:"), None);
    assert_eq!(kib("VmRSS:\t  51200 kB\n", "VmRSS:"), Some(51_200));
    assert_eq!(kib("VmRSS:\t  51200 MB\n", "VmRSS:"), None);
}

#[test]
/// A link rides as the frame's one descriptor, with nothing in the payload.
fn a_link_is_the_one_descriptor_of_its_frame() {
    let us = Process {
        pid: std::process::id() as libc::pid_t,
    };
    let (ours, _) = UnixStream::pair().unwrap();
    let link = with_stream(LINK, ours, &us, &us).unwrap();
    assert_eq!((link.payload.len(), link.fds.len()), (0, 1));
    assert!(take_stream(link).is_ok());
    assert!(take_stream(Frame::new(LINK)).is_err());
}

#[test]
fn only_an_open_unix_stream_socket_is_adopted() {
    let udp = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    for named in ["", "x", "1", &udp.as_raw_fd().to_string(), "1000000"] {
        assert!(adopt(named).is_err(), "{named}");
    }
    let (ours, theirs) = UnixStream::pair().unwrap();
    let fd = OwnedFd::from(theirs);
    // SAFETY: Clears the flag on a descriptor this test owns.
    unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, 0) };
    let named = fd.as_raw_fd().to_string();
    std::mem::forget(fd);
    let adopted = adopt(&named).unwrap();
    // SAFETY: Reads the flags of a descriptor `adopted` owns.
    let flags = unsafe { libc::fcntl(adopted.as_raw_fd(), libc::F_GETFD) };
    assert_eq!(flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
    drop(ours);
}
