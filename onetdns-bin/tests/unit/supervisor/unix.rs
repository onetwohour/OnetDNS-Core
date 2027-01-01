use super::*;

use onetdns_core::test_time::WAIT;

use crate::supervisor::channel::LINK;

/// The standard library does not reap a child it drops.
impl From<std::process::Child> for Process {
    fn from(child: std::process::Child) -> Self {
        Process {
            pid: child.id() as libc::pid_t,
        }
    }
}

#[test]
fn only_a_signal_kills_a_child() {
    use std::os::unix::process::ExitStatusExt;
    assert!(was_killed(ExitStatus::from_raw(libc::SIGKILL)));
    assert!(!was_killed(ExitStatus::from_raw(1 << 8)));
}

fn this_process() -> Process {
    Process {
        pid: std::process::id() as libc::pid_t,
    }
}

#[test]
fn a_process_without_a_channel_is_not_waited_for_long() {
    let started = std::time::Instant::now();
    wait(&Signal::default(), &[], &[&this_process()], WAIT);
    assert!(started.elapsed() < WAIT);
}

#[test]
fn a_link_is_the_one_descriptor_of_its_frame() {
    let us = this_process();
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
