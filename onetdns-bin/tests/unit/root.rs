#[cfg(unix)]
#[test]
fn run_raises_the_open_file_limit_to_the_hard_limit() {
    super::raise_descriptor_limit();
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit only writes the struct passed.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
        0
    );
    #[cfg(target_os = "macos")]
    let wanted = limit.rlim_max.min(10_240);
    #[cfg(not(target_os = "macos"))]
    let wanted = limit.rlim_max;
    assert_eq!(
        limit.rlim_cur, wanted,
        "열린 파일 수 한도를 올리지 않았습니다"
    );
}
