use super::*;

/// Compacts after a few entries.
impl Default for Config {
    fn default() -> Self {
        Self {
            snapshot_log_bytes: 256,
            ..Self::new(testing::MAX_ENTRY_BYTES)
        }
    }
}

#[test]
/// Otherwise a node could impersonate another.
fn message_identity_must_match_transport_sender() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());

    assert!(node
        .step(
            2,
            Msg::RequestVote {
                term: 99,
                candidate: 3,
                last_log_index: 0,
                last_log_term: 0,
            },
        )
        .is_empty());
    assert_eq!(node.term(), 0);
}
