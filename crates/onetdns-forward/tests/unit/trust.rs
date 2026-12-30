use super::*;
use std::time::Duration;

use onetdns_core::poll::readable;

thread_local! {
    /// One policy a thread, so that one a test installs does not reach the tests running beside it.
    pub(super) static POLICY: onetdns_core::SnapshotCell<Policy> =
        onetdns_core::SnapshotCell::from_pointee(UNSET);
}

#[test]
fn a_server_whose_check_never_ended_is_refused_for_good() {
    let hook: RevocationHook = Arc::new(|_, _| panic!("폐기 확인이 패닉했습니다"));
    let mut clearance = Clearance::Owed(RevocationCheck(Some(hook)));
    let mut settle = || {
        let settled = clearance.settle(false, &[], "dns.test");
        if let Some(check) = clearance.checking() {
            assert!(readable(check, Duration::from_secs(10)).unwrap());
        }
        settled
    };
    assert_eq!(settle(), Ok(false));
    for _ in 0..2 {
        assert!(
            settle().is_err(),
            "확인이 끝나지 않은 서버를 통과시켰습니다"
        );
    }
}
