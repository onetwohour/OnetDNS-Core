use super::*;
use crate::compact::testing::compact;

impl CompactDomainMap {
    fn state_count(&self) -> usize {
        self.blocks().count()
    }
}

#[test]
/// The core of minimization. Read from the end, ab and ac are ba and ca. The slots that read
/// the remaining a are the same for both branches, so they merge, and having no branch that
/// slot folds into the edge before it. Only the root and the end remain, and both edges point
/// at the same end and the same byte run.
fn equivalent_suffix_languages_share_states() {
    let map = compact(&[("ab", 1), ("ac", 2)]);
    assert_eq!(map.state_count(), 2);
    let root = map.block(0).expect("root");
    assert_eq!(root.labels.len(), 2);
    let (first_target, _, first_tail) = root.edge(0).expect("first edge");
    let (second_target, _, second_tail) = root.edge(1).expect("second edge");
    assert_eq!(first_target, second_target);
    assert_eq!(first_tail, second_tail);
    assert_eq!(map.edge_tail(first_tail), Some(b"a".as_slice()));
}

#[test]
/// The bytes one edge can carry are limited because the length fits in one byte. Removing the
/// state where folding stopped as a pass-through would leave that edge with no target; a length
/// several times the limit exercises that.
fn keys_longer_than_one_edge_can_carry_are_still_found() {
    let key = "z".repeat(MAX_EDGE_TAIL * 3 + 7);
    let map = compact(&[(key.as_str(), 4), ("other.example", 5)]);
    assert_eq!(
        map.lookup_exact(&key)
            .and_then(|found| map.source(found.index)),
        Some(4),
        "상한을 넘겨 접은 이름을 찾지 못했습니다"
    );
    assert_eq!(
        map.lookup_exact("other.example")
            .and_then(|found| map.source(found.index)),
        Some(5)
    );
    assert!(map.tail_bytes.len() > 1, "접힌 엣지가 없습니다");
    let mut encoded = Vec::new();
    map.encode_into(&mut encoded).expect("encode");
    let decoded = CompactDomainMap::decode_from(&mut encoded.as_slice()).expect("decode");
    assert_eq!(decoded.lookup_exact(&key).map(|found| found.index), Some(1));
}
