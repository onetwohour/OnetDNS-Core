use super::*;

use onetdns_core::test_scratch::ScratchDir;

use crate::update::record::State;
use crate::update::trial::testing::{start, stored, swapped};
use crate::update::trial::Startup;

#[test]
fn the_held_trial_is_committed_or_reverted_once() {
    let scratch = [ScratchDir::new(), ScratchDir::new()];
    let [ready, failed] = scratch.each_ref().map(|scratch| {
        let install = swapped(scratch, State::Pending);
        move || {
            let Startup::Trial(trial) = start(install) else {
                panic!("시험을 시작해야 합니다");
            };
            hold(trial);
            install
        }
    });
    let install = ready();
    commit();
    assert_eq!(stored(install).expect("기록").state, State::Committed);
    assert!(!revert_after_error(&"bind failed"), "이미 확정한 시험");

    let install = failed();
    assert!(revert_after_error(&"bind failed"));
    assert!(!revert_after_error(&"bind failed"), "이미 되돌린 시험");
    commit();
    let record = stored(install).expect("되돌린 기록");
    assert_eq!(record.state, State::Reverted);
    assert_eq!(
        record.reason.as_deref(),
        Some("The new version stopped with an error before it became ready: bind failed")
    );
}
