use super::*;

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
}

#[test]
fn oversized_entry_is_not_encoded() {
    let message = Msg::AppendEntries {
        term: 1,
        leader: 1,
        prev_log_index: 0,
        prev_log_term: 0,
        entries: vec![LogEntry {
            term: 1,
            index: 1,
            data: vec![0; MAX_RAFT_ENTRY_BYTES + 1],
        }],
        leader_commit: 0,
    };
    assert!(try_encode_msg(&message).is_none());
}

#[test]
fn snapshot_codec_rejects_oversized_chunks_and_non_boolean_flags() {
    let oversized = Msg::InstallSnapshot {
        term: 1,
        leader: 1,
        last_included_index: 8,
        last_included_term: 1,
        offset: 0,
        data: vec![0; SNAPSHOT_CHUNK_BYTES + 1],
        done: true,
    };
    assert!(try_encode_msg(&oversized).is_none());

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
