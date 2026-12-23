//! Opening an upstream socket with every descriptor taken. Taking them all leaves none for
//! anything else in the process, so this binary holds only this test.
#![cfg(unix)]

use std::net::{Ipv4Addr, SocketAddr};

use onetdns_core::upstream;

#[test]
fn a_host_out_of_descriptors_fails_an_upstream_socket_as_quota_exceeded() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit and setrlimit only read and write the struct passed.
    unsafe {
        assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
        limit.rlim_cur = limit.rlim_cur.min(64);
        assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
    }
    let mut held = Vec::new();
    loop {
        match std::fs::File::open("/dev/null") {
            Ok(file) => held.push(file),
            Err(error) => {
                assert_eq!(error.raw_os_error(), Some(libc::EMFILE), "{error}");
                break;
            }
        }
    }

    let source: SocketAddr = (Ipv4Addr::LOCALHOST, 0).into();
    let error = upstream::udp(source).expect_err("서술자가 없는데 소켓을 열었습니다");
    assert_eq!(
        error.kind(),
        std::io::ErrorKind::QuotaExceeded,
        "서술자가 없어 묻지 못한 것을 다른 실패로 알렸습니다: {error}"
    );

    drop(held);
    let opened: Vec<_> = (0..upstream::limit())
        .map(|_| upstream::udp(source))
        .collect::<Result<_, _>>()
        .expect("열지 못한 소켓이 자리를 돌려주지 않았습니다");
    assert_eq!(opened.len(), upstream::limit());
}
