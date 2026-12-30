use super::*;

#[test]
/// A snapshot past the entry keeps no term for it, so which entry applied is unknown.
fn an_entry_a_snapshot_replaced_is_undetermined() {
    assert_eq!(outcome(5, 2, 2), Ok(5));
    assert_eq!(outcome(5, 2, 3), Err(ProposalError::Discarded));
    assert!(matches!(
        outcome(5, 2, 0),
        Err(ProposalError::Undetermined(_))
    ));
}

#[test]
fn last_pending_proposal_wakes_apply_progress() {
    let proposals = Proposals::new();
    let progress = Progress::default();
    let first = proposals.begin(&progress).unwrap();
    let last = proposals.begin(&progress).unwrap();

    drop(first);
    assert_eq!(proposals.pending(), 1);
    assert_eq!(progress.count(), 0, "아직 제안이 남으면 깨우지 않습니다");
    drop(last);
    assert_eq!(proposals.pending(), 0);
    assert_eq!(progress.count(), 1, "마지막 제안이 apply를 깨웁니다");

    proposals.close();
    assert!(proposals.begin(&progress).is_none());
    assert_eq!(proposals.pending(), 0);
}
