use super::*;
use std::net::TcpListener;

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
        capacity: 0,
        listed: 0,
    }
}

#[test]
fn the_newest_message_of_each_kind_waits() {
    let outbox = Outbox::default();
    let stopped = Signal::default();
    for message in [vote(1), acknowledged(4), vote(2), acknowledged(5)] {
        outbox.put(message);
    }
    assert_eq!(outbox.take(&stopped), Some(vote(2)));
    assert_eq!(outbox.take(&stopped), Some(acknowledged(5)));
    outbox.put(vote(3));
    stopped.raise();
    assert_eq!(outbox.take(&stopped), None);
}

#[test]
fn a_write_has_a_window_of_its_own() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let window = Duration::from_millis(300);
    let link = Link::open(listener.local_addr().unwrap(), window, &Arc::default()).unwrap();
    std::thread::sleep(window * 2);
    assert!(link.write(b"frame").is_some());
}
