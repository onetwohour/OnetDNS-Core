use super::*;

fn vote(term: u64) -> Msg {
    Msg::RequestVoteResp {
        term,
        granted: true,
    }
}

fn acknowledged(match_index: u64) -> Msg {
    Msg::AppendEntriesResp {
        term: 1,
        success: true,
        match_index,
    }
}

#[test]
fn the_newest_message_of_each_kind_waits() {
    let outbox = Outbox::default();
    let stopped = AtomicBool::new(false);
    for message in [vote(1), acknowledged(4), vote(2), acknowledged(5)] {
        outbox.put(message);
    }
    assert_eq!(outbox.take(&stopped), Some(vote(2)));
    assert_eq!(outbox.take(&stopped), Some(acknowledged(5)));
    outbox.put(vote(3));
    stopped.store(true, Ordering::Release);
    assert_eq!(outbox.take(&stopped), None);
}
