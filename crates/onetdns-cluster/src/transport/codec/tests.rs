use super::*;
use crate::raft::{MAX_APPEND_ENTRIES, SNAPSHOT_CHUNK_BYTES};

#[test]
fn codec_roundtrip_all_variants() {
    let messages = vec![
        Msg::RequestVote {
            term: 7,
            candidate: 3,
            last_log_index: 5,
            last_log_term: 6,
        },
        Msg::RequestVoteResp {
            term: 7,
            granted: true,
        },
        Msg::PreVote {
            term: 8,
            candidate: 2,
            last_log_index: 5,
            last_log_term: 6,
        },
        Msg::PreVoteResp {
            term: 7,
            granted: false,
        },
        Msg::AppendEntries {
            term: 9,
            leader: 1,
            prev_log_index: 2,
            prev_log_term: 8,
            entries: vec![
                LogEntry {
                    term: 9,
                    index: 3,
                    data: b"hello".to_vec(),
                },
                LogEntry {
                    term: 9,
                    index: 4,
                    data: Vec::new(),
                },
            ],
            leader_commit: 2,
        },
        Msg::AppendEntriesResp {
            term: 9,
            success: false,
            match_index: 0,
        },
        Msg::InstallSnapshot {
            term: 10,
            leader: 1,
            last_included_index: 4_096,
            last_included_term: 9,
            offset: 262_144,
            data: b"snapshot-chunk".to_vec(),
            done: true,
        },
        Msg::InstallSnapshotResp {
            term: 10,
            last_included_index: 4_096,
            next_offset: 262_158,
            installed: false,
        },
    ];
    for message in messages {
        let encoded = encode_msg(&message);
        assert_eq!(decode_msg(&encoded), Some(message));
    }
}

#[test]
fn decode_rejects_garbage_and_non_boolean_flags() {
    assert_eq!(decode_msg(&[]), None);
    assert_eq!(decode_msg(&[99]), None);
    assert_eq!(decode_msg(&[1, 0, 0]), None);
    let mut invalid = encode_msg(&Msg::RequestVoteResp {
        term: 1,
        granted: true,
    });
    *invalid.last_mut().unwrap() = 2;
    assert_eq!(decode_msg(&invalid), None);

    let mut invalid_done = encode_msg(&Msg::InstallSnapshot {
        term: 1,
        leader: 1,
        last_included_index: 8,
        last_included_term: 1,
        offset: 0,
        data: b"state".to_vec(),
        done: true,
    });
    invalid_done[1 + 8 * 5] = 2;
    assert_eq!(decode_msg(&invalid_done), None);

    let mut invalid_installed = encode_msg(&Msg::InstallSnapshotResp {
        term: 1,
        last_included_index: 8,
        next_offset: 5,
        installed: true,
    });
    *invalid_installed.last_mut().unwrap() = 2;
    assert_eq!(decode_msg(&invalid_installed), None);
}

fn append(entries: Vec<LogEntry>) -> Msg {
    Msg::AppendEntries {
        term: 1,
        leader: 1,
        prev_log_index: 0,
        prev_log_term: 0,
        entries,
        leader_commit: 0,
    }
}

#[test]
fn a_message_cut_short_or_followed_by_more_is_refused() {
    let mut encoded = encode_msg(&append(vec![LogEntry {
        term: 1,
        index: 1,
        data: b"change".to_vec(),
    }]));
    for length in 0..encoded.len() {
        assert_eq!(decode_msg(&encoded[..length]), None, "{length}바이트");
    }
    encoded.push(0);
    assert_eq!(decode_msg(&encoded), None);
}

#[test]
fn an_entry_count_the_message_cannot_hold_is_refused() {
    let mut encoded = encode_msg(&append(Vec::new()));
    let count_at = encoded.len() - 4;
    encoded[count_at..].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(decode_msg(&encoded), None);
}

#[test]
/// The frame limit is derived from it.
fn a_full_append_is_the_longest_message() {
    let data = vec![0; MAX_APPEND_BYTES / MAX_APPEND_ENTRIES - ENTRY_HEADER_LEN];
    let entries = (1..=MAX_APPEND_ENTRIES as u64)
        .map(|index| LogEntry {
            term: 1,
            index,
            data: data.clone(),
        })
        .collect();
    assert_eq!(encode_msg(&append(entries)).len(), MAX_MESSAGE);

    let chunk = encode_msg(&Msg::InstallSnapshot {
        term: 1,
        leader: 1,
        last_included_index: 8,
        last_included_term: 1,
        offset: 0,
        data: vec![0; SNAPSHOT_CHUNK_BYTES],
        done: true,
    });
    assert!(chunk.len() < MAX_MESSAGE);
}
