use super::*;
use std::time::Duration;

use onetdns_core::poll::readable;

use crate::testing::tls::ticket;

thread_local! {
    /// One a thread, so that one a test installs does not reach the tests beside it.
    pub(super) static POLICY: onetdns_core::SnapshotCell<Policy> =
        onetdns_core::SnapshotCell::from_pointee(UNSET);
}

#[test]
fn a_server_whose_check_never_ended_is_refused_for_good() {
    let hook: RevocationHook = Arc::new(|_, _| panic!("폐기 확인이 패닉했습니다"));
    let mut clearance = Clearance::Owed(RevocationCheck(Some(hook)), "dns.test".into());
    let mut settle = || {
        let settled = clearance.settle(false, &[]);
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

#[test]
fn a_session_resumes_only_under_the_policy_it_was_made_under() {
    let under = |revocation_generation| TlsCacheScope {
        trust: [0; 32],
        revocation_generation,
        key_exchange: KeyExchangePolicy::PreferHybrid,
    };
    let kept = Resumption::default();
    let held = || [1, 2].map(|policy| kept.session(under(policy)).map(|kept| kept.ticket[0]));
    assert_eq!(held(), [None, None]);
    kept.keep(under(1), ticket(7, 1));
    assert_eq!(held(), [Some(7), None]);
    kept.keep(under(2), ticket(8, 1));
    assert_eq!(held(), [None, Some(8)]);
}
