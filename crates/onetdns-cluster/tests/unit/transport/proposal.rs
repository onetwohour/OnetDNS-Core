use super::*;

#[test]
fn an_entry_a_snapshot_replaced_is_undetermined() {
    assert_eq!(outcome(5, 2, 2), Ok(5));
    assert_eq!(outcome(5, 2, 3), Err(ProposalError::Discarded));
    assert!(matches!(
        outcome(5, 2, 0),
        Err(ProposalError::Undetermined(_))
    ));
}

#[test]
fn a_proposal_waits_as_long_as_the_commits_go_on() {
    let start = Instant::now();
    let nearly = PROPOSAL_TIMEOUT - Duration::from_secs(1);
    let mut patience = Patience::new(0, start);
    assert_eq!(
        patience.left(0, start + nearly),
        Some(Duration::from_secs(1))
    );
    assert_eq!(patience.left(1, start + nearly), Some(PROPOSAL_TIMEOUT));
    let end = start + nearly + PROPOSAL_TIMEOUT;
    assert_eq!(patience.left(1, end), Some(Duration::ZERO));
    assert_eq!(patience.left(1, end + Duration::from_millis(1)), None);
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
