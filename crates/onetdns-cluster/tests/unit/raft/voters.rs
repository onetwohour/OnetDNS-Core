use super::*;

#[test]
fn only_running_nodes_left_after_a_removal_count_toward_the_majority() {
    let down = |stopped: &'static [NodeId]| move |id| !stopped.contains(&id);
    let five = [1, 2, 3, 4, 5];
    assert!(majority_without(&five, 5, down(&[4])));
    assert!(
        !majority_without(&five, 1, down(&[4, 5])),
        "남은 네 노드 가운데 둘만 돌면 과반이 아니다"
    );
    assert!(
        !majority_without(&[1], 1, down(&[])),
        "마지막 노드를 빼면 아무것도 남지 않는다"
    );
}
