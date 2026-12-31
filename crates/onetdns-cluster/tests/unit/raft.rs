use super::*;

impl Default for Config {
    fn default() -> Self {
        Self {
            capacity: testing::CAPACITY,
            part_bytes: testing::PART,
            ..Self::new(0)
        }
    }
}

#[test]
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

#[test]
fn the_copies_a_node_can_hold_fit_the_memory_it_was_given() {
    let memory = 10_000_000;
    let (states, snapshots, applying, frames) = (2, 2, 1, 1);
    let copies = states + snapshots + applying + frames + LOG_COPIES;
    let cfg = Config::new(memory);
    let spare = memory - copies * cfg.capacity - cfg.part_bytes;
    assert!(spare < copies, "{spare}바이트를 쓰지 않는다");
    assert_eq!(Config::new(PART_BYTES - 1).capacity, 0);
}
