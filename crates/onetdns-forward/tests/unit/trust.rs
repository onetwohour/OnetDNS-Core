use super::*;
use std::sync::mpsc;
use std::time::Duration;

use onetdns_core::poll::readable;
use onetdns_core::test_time::WAIT;

use crate::testing::tls::ticket;

thread_local! {
    /// One a thread, so that one a test installs does not reach the tests beside it.
    pub(super) static POLICY: onetdns_core::SnapshotCell<Policy> =
        onetdns_core::SnapshotCell::from_pointee(UNSET);
}

#[test]
fn a_server_passes_only_once_its_check_ends() {
    let (release, held) = mpsc::channel::<()>();
    let held = Mutex::new(held);
    let hook: RevocationHook = Arc::new(move |_, _| {
        let _ = held.lock_recover().recv();
        Ok(())
    });
    let mut clearance = Clearance::Owed(RevocationCheck(Some(hook)), "dns.test".into());
    for _ in 0..3 {
        let settled = clearance.settle(false, &[]);
        assert_eq!(settled, Ok(false), "확인이 끝나기 전에 통과시켰습니다");
    }
    let Clearance::Checking(check) = &clearance else {
        panic!("확인을 시작하지 않았습니다");
    };
    let check = check.clone();
    drop(release);
    assert!(readable(&check.ended, WAIT).unwrap());
    assert_eq!(clearance.settle(false, &[]), Ok(true));
    let still = readable(&check.ended, Duration::ZERO).unwrap();
    assert!(!still, "끝난 확인이 계속 깨웁니다");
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
