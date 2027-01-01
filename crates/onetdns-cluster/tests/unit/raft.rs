use super::*;

use crate::transport::PART_BYTES;

impl Default for Config {
    fn default() -> Self {
        Self {
            capacity: testing::CAPACITY,
            part_bytes: testing::PART,
            ..Self::new(0, PART_BYTES)
        }
    }
}

#[test]
fn only_a_listed_node_is_heard() {
    let request = Msg::RequestVote {
        term: 9,
        last_log_index: 0,
        last_log_term: 0,
    };
    for (from, term) in [(3, 9), (4, 0)] {
        let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
        let answered = !node.step(from, request.clone()).is_empty();
        assert_eq!((answered, node.term()), (term == 9, term), "노드 {from}");
    }
}

#[test]
fn the_copies_a_node_can_hold_fit_the_memory_it_was_given() {
    let memory = 10_000_000;
    let (states, snapshots, applying, frames) = (2, 2, 1, 1);
    let copies = states + snapshots + applying + frames + LOG_COPIES;
    let cfg = Config::new(memory, PART_BYTES);
    let spare = memory - copies * cfg.capacity - cfg.part_bytes;
    assert!(spare < copies, "{spare}바이트를 쓰지 않는다");
    assert_eq!(Config::new(PART_BYTES - 1, PART_BYTES).capacity, 0);
}
