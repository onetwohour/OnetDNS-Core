use super::*;
use crate::transport::testing::TEST_VERSION;
use crate::transport::ProposalError;

fn peer_entry(status: &str, id: NodeId) -> String {
    let marker = format!("{{\"id\":{id},");
    let start = status.rfind(&marker).expect("노드 항목");
    let end = status[start..].find('}').expect("항목 끝") + start;
    status[start..=end].to_string()
}

fn wait_for_progress(handle: &RaftHandle, timeout: Duration, condition: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    let (generation, notifier) = &*handle.progress;
    let mut observed = lock(generation);
    loop {
        if condition() {
            return true;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return false;
        }
        let current = *observed;
        observed = notifier
            .wait_timeout_while(observed, remaining, |value| *value == current)
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .0;
    }
}

#[test]
fn shutdown_drains_an_already_appended_proposal() {
    let applied = Arc::new(AtomicBool::new(false));
    let applied_in_callback = applied.clone();
    let handle = RaftServer::spawn(
        1,
        TEST_VERSION,
        TcpListener::bind("127.0.0.1:0").unwrap(),
        HashMap::new(),
        RaftNode::new(
            1,
            vec![1],
            crate::raft::Config {
                election_base: 2,
                heartbeat: 1,
            },
        ),
        10,
        vec![7; 32],
        [9; 32],
        HashMap::new(),
        Box::new(move |_| {
            std::thread::sleep(Duration::from_millis(200));
            applied_in_callback.store(true, Ordering::Release);
            Ok(())
        }),
        Box::new(|| Ok(b"test-snapshot".to_vec())),
        Box::new(|_| Ok(())),
    )
    .unwrap();
    let election_deadline = Instant::now() + Duration::from_secs(1);
    while !handle.is_leader() && Instant::now() < election_deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(handle.is_leader());

    let proposer = handle.clone();
    let proposal = std::thread::spawn(move || proposer.propose(b"change".to_vec()));
    let append_deadline = Instant::now() + Duration::from_secs(1);
    while lock(&handle.node).last_index() < 2 && Instant::now() < append_deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    handle.shutdown();

    assert_eq!(proposal.join().unwrap(), Ok(2));
    assert!(applied.load(Ordering::Acquire));
    assert_eq!(lock(&handle.node).last_applied(), 2);
}

#[test]
fn concurrent_proposals_keep_distinct_contiguous_results() {
    let applied = Arc::new(Mutex::new(Vec::new()));
    let applied_in_callback = applied.clone();
    let handle = RaftServer::spawn(
        1,
        TEST_VERSION,
        TcpListener::bind("127.0.0.1:0").unwrap(),
        HashMap::new(),
        RaftNode::new(
            1,
            vec![1],
            crate::raft::Config {
                election_base: 2,
                heartbeat: 1,
            },
        ),
        10,
        vec![7; 32],
        [9; 32],
        HashMap::new(),
        Box::new(move |data| {
            lock(&applied_in_callback).push(data.to_vec());
            Ok(())
        }),
        Box::new(|| Ok(b"test-snapshot".to_vec())),
        Box::new(|_| Ok(())),
    )
    .unwrap();
    let election_deadline = Instant::now() + Duration::from_secs(1);
    while !handle.is_leader() && Instant::now() < election_deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(handle.is_leader());

    let start = Arc::new(std::sync::Barrier::new(33));
    let mut proposals = Vec::new();
    for id in 0..32 {
        let handle = handle.clone();
        let start = start.clone();
        proposals.push(std::thread::spawn(move || {
            start.wait();
            handle.propose(format!("change-{id}").into_bytes())
        }));
    }
    start.wait();
    let mut indexes: Vec<u64> = proposals
        .into_iter()
        .map(|proposal| proposal.join().unwrap().unwrap())
        .collect();
    indexes.sort_unstable();

    assert_eq!(indexes, (2..=33).collect::<Vec<_>>());
    assert_eq!(lock(&applied).len(), 32);
    handle.shutdown();
}

#[test]
fn applied_state_is_snapshotted_and_log_prefix_is_reclaimed() {
    let applied = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let apply_state = applied.clone();
    let snapshot_state = applied.clone();
    let handle = RaftServer::spawn(
        1,
        TEST_VERSION,
        TcpListener::bind("127.0.0.1:0").unwrap(),
        HashMap::new(),
        RaftNode::new(
            1,
            vec![1],
            crate::raft::Config {
                election_base: 2,
                heartbeat: 1,
            },
        ),
        10,
        vec![7; 32],
        [9; 32],
        HashMap::new(),
        Box::new(move |data| {
            lock(&apply_state).push(data.to_vec());
            Ok(())
        }),
        Box::new(move || {
            let state = lock(&snapshot_state);
            let mut snapshot = Vec::new();
            for value in state.iter() {
                snapshot.extend_from_slice(value);
                snapshot.push(0);
            }
            Ok(snapshot)
        }),
        Box::new(|_| Ok(())),
    )
    .unwrap();
    let election_deadline = Instant::now() + Duration::from_secs(1);
    while !handle.is_leader() && Instant::now() < election_deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(handle.is_leader());

    for index in 0..10 {
        handle
            .propose(format!("change-{index}").into_bytes())
            .unwrap();
    }
    let compact_deadline = Instant::now() + Duration::from_secs(1);
    while lock(&handle.node).snapshot().is_none() && Instant::now() < compact_deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    let node = lock(&handle.node);
    let snapshot = node.snapshot().expect("적용 임계치에서 자동 스냅샷");
    assert!(snapshot.index >= crate::raft::SNAPSHOT_LOG_THRESHOLD);
    assert!(!snapshot.data.is_empty());
    assert!(
        node.retained_log_len() < node.last_index() as usize,
        "적용된 접두사 메모리 회수"
    );
    drop(node);
    let status = handle.status_json("Native", 1);
    assert!(status.contains("\"snapshot_index\":"));
    assert!(status.contains("\"retained_log_entries\":"));
    handle.shutdown();
}

#[test]
fn offline_follower_recovers_state_through_authenticated_snapshot_transport() {
    let stop_all = |handles: &[RaftHandle]| {
        for handle in handles {
            handle.accepting_proposals.store(false, Ordering::Release);
            handle.shutdown.store(true, Ordering::Release);
            signal_progress(&handle.progress);
        }
        for handle in handles {
            join_threads(&handle.threads);
        }
    };
    // Node 3 starts late, but its listener is bound up front so no other socket takes the
    // announced address. Frames that arrive before node 3 starts wait in the backlog.
    let listeners = [(); 3].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
    let addresses = listeners
        .each_ref()
        .map(|listener| listener.local_addr().unwrap());
    let [first, second, third] = listeners;

    let ids = vec![1, 2, 3];
    let seeds = [[41u8; 32], [42u8; 32], [43u8; 32]];
    let public = seeds.map(|seed| SigningKey::from_bytes(&seed).verifying_key().to_bytes());
    let states: Vec<_> = (0..3)
        .map(|_| Arc::new(Mutex::new(Vec::<u8>::new())))
        .collect();
    let spawn_node = |index: usize, listener: TcpListener| {
        let self_id = ids[index];
        let peers = ids
            .iter()
            .enumerate()
            .filter(|(peer, _)| *peer != index)
            .map(|(peer, id)| (*id, addresses[peer].to_string()))
            .collect();
        let peer_keys = ids
            .iter()
            .enumerate()
            .filter(|(peer, _)| *peer != index)
            .map(|(peer, id)| (*id, public[peer]))
            .collect();
        let apply_state = states[index].clone();
        let snapshot_state = states[index].clone();
        let install_state = states[index].clone();
        RaftServer::spawn(
            self_id,
            TEST_VERSION,
            listener,
            peers,
            RaftNode::new(
                self_id,
                ids.clone(),
                crate::raft::Config {
                    election_base: 20,
                    heartbeat: 2,
                },
            ),
            10,
            vec![7; 32],
            seeds[index],
            peer_keys,
            Box::new(move |data| {
                lock(&apply_state).extend_from_slice(data);
                Ok(())
            }),
            Box::new(move || Ok(lock(&snapshot_state).clone())),
            Box::new(move |snapshot| {
                *lock(&install_state) = snapshot.to_vec();
                Ok(())
            }),
        )
        .unwrap()
    };

    let mut handles = vec![spawn_node(0, first), spawn_node(1, second)];
    let election_deadline = Instant::now() + Duration::from_secs(5);
    let leader = loop {
        if let Some(index) = handles.iter().position(RaftHandle::is_leader) {
            break Some(index);
        }
        if Instant::now() >= election_deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let Some(leader) = leader else {
        stop_all(&handles);
        panic!("2/3 정족수 리더 선출 실패");
    };
    let follower = 1 - leader;
    let observed_deadline = Instant::now() + Duration::from_secs(2);
    let (leader_view, follower_view) = loop {
        let leader_view = handles[leader].status_json("Native", 1);
        let follower_view = handles[follower].status_json("Native", 1);
        let settled = peer_entry(&leader_view, ids[follower]).contains("\"healthy\":true")
            && peer_entry(&follower_view, ids[leader]).contains("\"healthy\":true")
            && peer_entry(&follower_view, ids[leader]).contains("\"role\":\"leader\"");
        if settled || Instant::now() >= observed_deadline {
            break (leader_view, follower_view);
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let expectations = [
        (peer_entry(&leader_view, ids[follower]), "\"healthy\":true"),
        (peer_entry(&leader_view, ids[2]), "\"healthy\":false"),
        (peer_entry(&follower_view, ids[leader]), "\"healthy\":true"),
        (
            peer_entry(&follower_view, ids[leader]),
            "\"role\":\"leader\"",
        ),
        (peer_entry(&follower_view, ids[2]), "\"healthy\":null"),
    ];
    if let Some((entry, wanted)) = expectations
        .iter()
        .find(|(entry, wanted)| !entry.contains(wanted))
    {
        let message = format!("{entry}에 {wanted}가 있어야 합니다");
        stop_all(&handles);
        panic!("{message}");
    }
    let start = Arc::new(std::sync::Barrier::new(13));
    let proposals: Vec<_> = (0..12)
        .map(|index| {
            let handle = handles[leader].clone();
            let start = start.clone();
            std::thread::spawn(move || {
                start.wait();
                handle.propose(format!("change-{index};").into_bytes())
            })
        })
        .collect();
    start.wait();
    let proposal_results: Vec<_> = proposals
        .into_iter()
        .map(|proposal| proposal.join().unwrap())
        .collect();
    if proposal_results.iter().any(Result::is_err) {
        stop_all(&handles);
        panic!("스냅샷 전 동시 제안 실패: {proposal_results:?}");
    }
    let expected = lock(&states[leader]).clone();
    assert!(!expected.is_empty());
    if !wait_for_progress(&handles[leader], Duration::from_secs(2), || {
        lock(&handles[leader].node).snapshot().is_some()
    }) {
        stop_all(&handles);
        panic!("리더 로그 스냅샷 생성 실패");
    }

    handles.push(spawn_node(2, third));
    let caught_up = wait_for_progress(&handles[2], Duration::from_secs(5), || {
        lock(&states[2]).as_slice() == expected.as_slice()
            && lock(&handles[2].node).last_applied() == lock(&handles[leader].node).last_applied()
    });
    let follower_snapshot = lock(&handles[2].node).snapshot_index();
    let follower_state = lock(&states[2]).clone();

    stop_all(&handles);
    assert!(caught_up, "offline follower 스냅샷 catch-up 제한 시간 초과");
    assert!(follower_snapshot > 0);
    assert_eq!(follower_state.as_slice(), expected.as_slice());
}

#[test]
/// Otherwise a healthy cluster would elect a new leader.
fn slow_state_machine_application_does_not_starve_heartbeats() {
    let listeners = [(); 3].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
    let addresses = listeners
        .each_ref()
        .map(|listener| listener.local_addr().unwrap());

    let seeds = [[11u8; 32], [22u8; 32], [33u8; 32]];
    let public = seeds.map(|seed| SigningKey::from_bytes(&seed).verifying_key().to_bytes());
    let ids = vec![1, 2, 3];
    let apply_started = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();
    for (index, listener) in listeners.into_iter().enumerate() {
        let self_id = ids[index];
        let peers = ids
            .iter()
            .enumerate()
            .filter(|(peer, _)| *peer != index)
            .map(|(peer, id)| (*id, addresses[peer].to_string()))
            .collect();
        let peer_keys = ids
            .iter()
            .enumerate()
            .filter(|(peer, _)| *peer != index)
            .map(|(peer, id)| (*id, public[peer]))
            .collect();
        let started = apply_started.clone();
        handles.push(
            RaftServer::spawn(
                self_id,
                TEST_VERSION,
                listener,
                peers,
                RaftNode::new(
                    self_id,
                    ids.clone(),
                    crate::raft::Config {
                        election_base: 10,
                        heartbeat: 1,
                    },
                ),
                10,
                vec![7; 32],
                seeds[index],
                peer_keys,
                Box::new(move |_| {
                    started.store(true, Ordering::Release);
                    std::thread::sleep(Duration::from_millis(300));
                    Ok(())
                }),
                Box::new(|| Ok(b"test-snapshot".to_vec())),
                Box::new(|_| Ok(())),
            )
            .unwrap(),
        );
    }

    let election_deadline = Instant::now() + Duration::from_secs(3);
    let leader_index = loop {
        let leaders: Vec<_> = handles
            .iter()
            .enumerate()
            .filter(|(_, handle)| handle.is_leader())
            .map(|(index, _)| index)
            .collect();
        if leaders.len() == 1 {
            let leader = ids[leaders[0]];
            if handles
                .iter()
                .all(|handle| lock(&handle.node).leader() == Some(leader))
            {
                break Some(leaders[0]);
            }
        }
        if Instant::now() >= election_deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let Some(leader_index) = leader_index else {
        for handle in &handles {
            handle.shutdown();
        }
        panic!("3노드 리더가 수렴하지 않았습니다");
    };
    let initial_term = lock(&handles[leader_index].node).term();
    let proposer = handles[leader_index].clone();
    let proposal = std::thread::spawn(move || proposer.propose(b"slow-apply".to_vec()));
    let apply_deadline = Instant::now() + Duration::from_secs(2);
    while !apply_started.load(Ordering::Acquire) && Instant::now() < apply_deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(220));

    let terms: Vec<_> = handles
        .iter()
        .map(|handle| lock(&handle.node).term())
        .collect();
    let leaders: Vec<_> = handles
        .iter()
        .map(|handle| lock(&handle.node).leader())
        .collect();
    let proposal_result = proposal.join().unwrap();
    for handle in &handles {
        handle.shutdown();
    }

    assert!(apply_started.load(Ordering::Acquire));
    assert!(proposal_result.is_ok(), "{proposal_result:?}");
    assert!(terms.iter().all(|term| *term == initial_term), "{terms:?}");
    assert!(
        leaders
            .iter()
            .all(|leader| *leader == Some(ids[leader_index])),
        "{leaders:?}"
    );
}

#[test]
/// Retrying would apply the entries before it again and could pass once the cause is gone, on a
/// node that already reported itself stopped.
fn an_entry_that_fails_to_apply_is_not_applied_again() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_in_callback = calls.clone();
    let handle = RaftServer::spawn(
        1,
        TEST_VERSION,
        TcpListener::bind("127.0.0.1:0").unwrap(),
        HashMap::new(),
        RaftNode::new(
            1,
            vec![1],
            crate::raft::Config {
                election_base: 2,
                heartbeat: 1,
            },
        ),
        10,
        vec![7; 32],
        [9; 32],
        HashMap::new(),
        Box::new(move |_| {
            calls_in_callback.fetch_add(1, Ordering::Relaxed);
            Err("refused".into())
        }),
        Box::new(|| Ok(b"test-snapshot".to_vec())),
        Box::new(|_| Ok(())),
    )
    .unwrap();
    let election_deadline = Instant::now() + Duration::from_secs(1);
    while !handle.is_leader() && Instant::now() < election_deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let proposal = handle.propose(b"change".to_vec());
    std::thread::sleep(Duration::from_millis(200));
    handle.shutdown();

    assert_eq!(
        proposal,
        Err(ProposalError::Undetermined(
            "Could not apply Raft log entry 2: refused".into()
        ))
    );
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[test]
fn proposal_after_shutdown_is_rejected_immediately() {
    let handle = RaftServer::spawn(
        1,
        TEST_VERSION,
        TcpListener::bind("127.0.0.1:0").unwrap(),
        HashMap::new(),
        RaftNode::new(
            1,
            vec![1],
            crate::raft::Config {
                election_base: 2,
                heartbeat: 1,
            },
        ),
        10,
        vec![7; 32],
        [9; 32],
        HashMap::new(),
        Box::new(|_| Ok(())),
        Box::new(|| Ok(b"test-snapshot".to_vec())),
        Box::new(|_| Ok(())),
    )
    .unwrap();
    handle.shutdown();

    let started = Instant::now();
    assert_eq!(
        handle.propose(b"change".to_vec()),
        Err(ProposalError::Rejected(
            "Cannot propose a change to a stopped Raft node".into()
        ))
    );
    assert!(started.elapsed() < Duration::from_millis(100));
}

#[test]
fn spawn_rejects_versions_peers_would_refuse() {
    let long: &'static str = "1".repeat(65).leak();
    for version in ["", "1.0 0", "1.0\n0", "1.0.0é", long] {
        let started = RaftServer::spawn(
            1,
            version,
            TcpListener::bind("127.0.0.1:0").unwrap(),
            HashMap::new(),
            RaftNode::new(
                1,
                vec![1],
                crate::raft::Config {
                    election_base: 2,
                    heartbeat: 1,
                },
            ),
            10,
            vec![7; 32],
            [9; 32],
            HashMap::new(),
            Box::new(|_| Ok(())),
            Box::new(|| Ok(Vec::new())),
            Box::new(|_| Ok(())),
        );
        if let Ok(handle) = started {
            handle.shutdown();
            panic!("{version:?} 로는 시작하지 않아야 합니다");
        }
    }
}

#[test]
/// Nodes 1 and 2 share a version, elect a leader and commit a change. Node 3 runs another
/// version: its frames pass authentication but are dropped, so it learns no leader and applies
/// nothing. Each side still records the other's version.
fn nodes_with_a_different_version_are_kept_out_of_the_cluster() {
    let listeners = [(); 3].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
    let addresses = listeners
        .each_ref()
        .map(|listener| listener.local_addr().unwrap());

    let ids: Vec<NodeId> = vec![1, 2, 3];
    let versions = [TEST_VERSION, TEST_VERSION, "2.0.0"];
    let seeds = [[51u8; 32], [52u8; 32], [53u8; 32]];
    let public = seeds.map(|seed| SigningKey::from_bytes(&seed).verifying_key().to_bytes());
    let states: Vec<_> = (0..3)
        .map(|_| Arc::new(Mutex::new(Vec::<u8>::new())))
        .collect();
    let handles: Vec<RaftHandle> = listeners
        .into_iter()
        .enumerate()
        .map(|(index, listener)| {
            let peers = ids
                .iter()
                .enumerate()
                .filter(|(peer, _)| *peer != index)
                .map(|(peer, id)| (*id, addresses[peer].to_string()))
                .collect();
            let peer_keys = ids
                .iter()
                .enumerate()
                .filter(|(peer, _)| *peer != index)
                .map(|(peer, id)| (*id, public[peer]))
                .collect();
            let apply_state = states[index].clone();
            RaftServer::spawn(
                ids[index],
                versions[index],
                listener,
                peers,
                RaftNode::new(
                    ids[index],
                    ids.clone(),
                    crate::raft::Config {
                        election_base: 10,
                        heartbeat: 1,
                    },
                ),
                10,
                vec![7; 32],
                seeds[index],
                peer_keys,
                Box::new(move |data| {
                    lock(&apply_state).extend_from_slice(data);
                    Ok(())
                }),
                Box::new(|| Ok(Vec::new())),
                Box::new(|_| Ok(())),
            )
            .unwrap()
        })
        .collect();
    let stop_all = || {
        for handle in &handles {
            handle.shutdown();
        }
    };

    let deadline = Instant::now() + Duration::from_secs(5);
    let leader = loop {
        if let Some(leader) = handles[..2].iter().position(RaftHandle::is_leader) {
            let follower = 1 - leader;
            let settled = handles[follower].leader() == Some(ids[leader])
                && peer_entry(&handles[leader].status_json("Native", 1), 3)
                    .contains("\"version\":\"2.0.0\"")
                && peer_entry(&handles[follower].status_json("Native", 1), 3)
                    .contains("\"version\":\"2.0.0\"")
                && peer_entry(&handles[2].status_json("Native", 1), ids[leader])
                    .contains("\"version\":\"1.0.0\"");
            if settled {
                break Some(leader);
            }
        }
        if Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let Some(leader) = leader else {
        let views: Vec<_> = handles
            .iter()
            .map(|handle| handle.status_json("Native", 1))
            .collect();
        stop_all();
        panic!("같은 버전의 두 노드가 리더를 뽑고 서로의 버전을 알아야 합니다: {views:?}");
    };
    let follower = 1 - leader;

    let proposal = handles[leader].propose(b"change".to_vec());
    let applied = wait_for_progress(&handles[follower], Duration::from_secs(2), || {
        lock(&states[follower]).as_slice() == b"change"
    });
    let leader_view = handles[leader].status_json("Native", 1);
    let outsider_view = handles[2].status_json("Native", 1);
    let outsider_leader = handles[2].leader();
    let outsider_applied = lock(&handles[2].node).last_applied();
    let outsider_state = lock(&states[2]).clone();
    stop_all();

    assert_eq!(proposal, Ok(2));
    assert!(applied, "같은 버전의 팔로워에 적용되어야 합니다");
    assert_eq!(outsider_leader, None, "버전이 다른 노드는 리더를 모릅니다");
    assert_eq!(outsider_applied, 0);
    assert!(outsider_state.is_empty());
    assert!(
        leader_view.contains("\"version\":\"1.0.0\"},\"peers\""),
        "{leader_view}"
    );
    assert!(
        peer_entry(&leader_view, ids[follower]).contains("\"version\":\"1.0.0\""),
        "{leader_view}"
    );
    assert!(
        peer_entry(&leader_view, 3).contains("\"version\":\"2.0.0\""),
        "{leader_view}"
    );
    assert!(
        outsider_view.contains("\"version\":\"2.0.0\"},\"peers\""),
        "{outsider_view}"
    );
}
