use super::*;
use onetdns_core::test_scratch::ScratchDir;

/// The lines of the state a running process hands to its successor.
const CARRIED_LINES: &str = concat!(
    r#"{"next_event_id":"3","seconds":{"end":["1700000000"],"queries":["3"],"blocked":["1"],"latency_sum_us":["240"],"latency_count":["2"],"cache_hits":["1"],"cache_lookups":["2"]},"minutes":{"end":["1699999980"],"queries":["3"],"blocked":["1"],"latency_sum_us":["240"],"latency_count":["2"],"cache_hits":["1"],"cache_lookups":["2"]}}"#,
    "\n",
    r#"{"metrics":{"total":"3","resolved":"2","blocked":"1","rewritten":"0","denied":"0","refused":"0","throttled":"0","servfail":"0","latency_sum_us":"240","latency_count":"2","cache_hits":"1","cache_lookups":"2","dropped_log_events":"0","dropped_stat_events":"0","dropped_stream_events":"0","dropped_store_events":"4","persist_failures":"0","by_transport":{"do53-udp":"0","do53-tcp":"0","dot":"0","doh":"3","doh3":"0","doq":"0","dnscrypt":"0"}},"top":{"domains":[["a.example.","2"],["b.example.","1"]],"blocked":[["a.example.","1"]],"clients":[["192.0.2.1","3"]]}}"#,
    "\n",
);

/// `lines`, then a record of each name, each after its ID.
fn carried(lines: &str, records: &[(u64, &str)]) -> Vec<u8> {
    let mut state = lines.as_bytes().to_vec();
    for (id, name) in records {
        state.extend_from_slice(&id.to_le_bytes());
        let name = Name::from_str(name).unwrap();
        crate::querylog::record::encode(
            &mut state,
            &crate::querylog::record::Entry {
                ts_us: 1_700_000_000_000_000,
                latency_us: 120,
                transport: Transport::DoH,
                action: crate::metrics::Action::Resolved,
                client: "192.0.2.1".parse().unwrap(),
                qname: Some(name.as_uncompressed_wire()),
                qtype: None,
                stat: false,
                diag: &crate::querylog::record::EventDiag::default(),
            },
        );
    }
    state
}

fn carried_example() -> Vec<u8> {
    carried(CARRIED_LINES, &[(1, "a.example"), (2, "b.example")])
}

#[test]
fn the_carried_state_format_reads_its_example() {
    let carried = decode_carried(&carried_example()).unwrap();
    assert_eq!(carried.recent.next_id(), 3);
    let totals = carried.saved.totals;
    assert_eq!((totals.total, totals.blocked), (3, 1));
    assert_eq!(totals.dropped_store_events, 4);
    assert_eq!(totals.by_transport, [0, 0, 0, 3, 0, 0, 0]);
    let name = |n: &str| Name::from_str(n).unwrap();
    assert_eq!(carried.saved.domains.get(&name("a.example.")), Some(&2));
    assert_eq!(carried.saved.blocked.get(&name("a.example.")), Some(&1));
    assert_eq!(
        carried.saved.clients.get(&"192.0.2.1".parse().unwrap()),
        Some(&3)
    );
    let records: Vec<(u64, Option<Name>)> = carried
        .recent
        .iter()
        .map(|(id, record)| (id, record.name()))
        .collect();
    assert_eq!(
        records,
        [(1, Some(name("a.example."))), (2, Some(name("b.example.")))]
    );
    assert_eq!(carried.seconds.len(), 1);
    assert_eq!(carried.seconds[0].end_sec, 1_700_000_000);
    assert_eq!(carried.seconds[0].queries, 3);
    assert_eq!(carried.minutes[0].end_sec, 1_699_999_980);
    assert_eq!(carried.minutes[0].cache_lookups, 2);
}

#[test]
fn a_carried_state_with_a_malformed_value_is_rejected_whole() {
    let records = [(1, "a.example"), (2, "b.example")];
    let with_lines = |lines: String| carried(&lines, &records);
    let example = carried_example();
    let broken = [
        with_lines(CARRIED_LINES.replace(r#""next_event_id":"3""#, r#""next_event_id":"2""#)),
        with_lines(CARRIED_LINES.replace(r#""next_event_id":"3""#, r#""next_event_id":3"#)),
        carried(CARRIED_LINES, &[(2, "a.example"), (2, "b.example")]),
        with_lines(CARRIED_LINES.replace(
            r#""minutes":{"end":["1699999980"]"#,
            r#""minutes":{"end":["1800000000","1700000000"]},"old":{"end":["1699999980"]"#,
        )),
        with_lines(CARRIED_LINES.replace(
            r#""cache_lookups":["2"]}}"#,
            r#""cache_lookups":["2","2"]}}"#,
        )),
        with_lines(CARRIED_LINES.replace(r#""seconds":{"#, r#""seconds":[],"old":{"#)),
        with_lines(CARRIED_LINES.replace(r#""by_transport":{"#, r#""by_transport":["3"],"old":{"#)),
        with_lines(CARRIED_LINES.replace(r#"["b.example.","1"]"#, r#"["b.example.",1]"#)),
        CARRIED_LINES.trim_end_matches('\n').as_bytes().to_vec(),
        example[..example.len() - 1].to_vec(),
        [&example[..], b"\n"].concat(),
    ];
    for (index, state) in broken.iter().enumerate() {
        assert_ne!(*state, example, "case {index} did not change the example");
        assert!(decode_carried(state).is_err(), "case {index} was accepted");
    }
}

#[test]
/// What a later release adds and an earlier one lacks: a reader skips names it does not know
/// and reads missing ones as zero or empty.
fn a_carried_state_reads_names_it_does_not_know_and_misses() {
    let records = [(1, "a.example"), (2, "b.example")];
    let example = decode_carried(&carried_example()).unwrap();
    let read = |lines: String| decode_carried(&carried(&lines, &records)).unwrap();

    let later = read(
        CARRIED_LINES
            .replace(r#"{"next_event_id""#, r#"{"new":{"a":[1]},"next_event_id""#)
            .replace(
                r#""cache_lookups":["2"]}"#,
                r#""cache_lookups":["2"],"new":["9","9"]}"#,
            )
            .replace(r#"{"metrics":{"#, r#"{"new":"9","metrics":{"new":"9","#)
            .replace(r#""doh":"3""#, r#""doh":"3","new":"9""#)
            .replace(r#""clients":"#, r#""new":[["9","9"]],"clients":"#),
    );
    assert_eq!(later.saved, example.saved);
    assert_eq!(later.seconds, example.seconds);
    assert_eq!(later.minutes, example.minutes);
    assert_eq!(later.recent.next_id(), example.recent.next_id());

    let mut later_record = carried_example();
    crate::querylog::testing::give_later_action(
        &mut later_record[CARRIED_LINES.len() + ID_BYTES..],
    );
    let later_record = decode_carried(&later_record).unwrap();
    assert_eq!(
        later_record
            .recent
            .iter()
            .map(|(id, _)| id)
            .collect::<Vec<_>>(),
        [2],
        "이 버전이 모르는 값을 가진 레코드는 빼야 합니다"
    );
    assert_eq!(later_record.recent.next_id(), example.recent.next_id());

    let earlier = read(
        CARRIED_LINES
            .replace(r#""dropped_store_events":"4","#, "")
            .replace(r#""dot":"0","doh":"3","#, "")
            .replace(r#","top":{"#, r#","old":{"#)
            .replace(r#""seconds":{"#, r#""old":{"#)
            .replace(r#""latency_count":["2"],"#, ""),
    );
    assert_eq!(earlier.saved.totals.total, 3);
    assert_eq!(earlier.saved.totals.dropped_store_events, 0);
    assert_eq!(earlier.saved.totals.by_transport, [0; Transport::COUNT]);
    assert!(earlier.saved.domains.is_empty());
    assert!(earlier.seconds.is_empty());
    assert_eq!(earlier.minutes[0].latency_count, 0);
    assert_eq!(earlier.minutes[0].queries, 3);
}

#[test]
/// A release that keeps a longer history hands over more intervals than this one holds.
fn a_longer_history_keeps_its_newest_intervals() {
    let ends: Vec<String> = (0..crate::metrics::MAX_SECONDS + 2)
        .map(|end| format!("\"{}\"", 1_700_000_000 + end))
        .collect();
    let lines = format!("{{\"seconds\":{{\"end\":[{}]}}}}\n{{}}\n", ends.join(","));
    let carried = decode_carried(lines.as_bytes()).unwrap();
    assert_eq!(carried.seconds.len(), crate::metrics::MAX_SECONDS);
    assert_eq!(
        carried.seconds[0].end_sec, 1_700_000_002,
        "가장 오래된 구간부터 빼야 합니다"
    );
}

#[test]
/// A query log the frame cannot take whole keeps its newest records.
fn carried_records_past_the_room_leave_out_the_oldest() {
    let state = carried_example();
    let lines = CARRIED_LINES.len();
    let carried = decode_carried(&state).unwrap();
    let second =
        state.len() - lines - (ID_BYTES + carried.recent.iter().next().unwrap().1.bytes().len());
    let reencode = |max_bytes| {
        let mut out = CARRIED_LINES.as_bytes().to_vec();
        write_records(&mut out, &carried.recent, max_bytes - lines);
        decode_carried(&out)
            .unwrap()
            .recent
            .iter()
            .map(|(id, _)| id)
            .collect::<Vec<_>>()
    };
    assert_eq!(reencode(state.len()), [1, 2]);
    assert_eq!(
        reencode(state.len() - 1),
        [2],
        "가장 오래된 레코드부터 빼야 합니다"
    );
    assert_eq!(reencode(lines + second), [2]);
    assert_eq!(reencode(lines + second - 1), Vec::<u64>::new());
}

#[test]
/// A release that keeps longer top lists writes files this one still reads.
fn top_lists_past_the_cap_load_trimmed() {
    let dir = ScratchDir::new();
    let path = dir.join("past-cap-stats-test.json");
    let cap = crate::metrics::TOP_CAP;
    let name = |index: usize| Name::from_str(&format!("d{index}.test.")).unwrap();
    let mut top = TopCounters::default();
    for index in 0..cap + 500 {
        top.domains.insert(name(index), index as u64);
    }
    save_stats(&path, Totals::default(), &top, None).unwrap();
    let mut loaded = TopCounters::default();
    load_stats(&path, &Metrics::default(), &mut loaded, None).unwrap();
    assert_eq!(loaded.domains.len(), cap, "상한까지만 남아야 합니다");
    assert!(
        loaded.domains.contains_key(&name(cap + 499)),
        "가장 많이 물은 이름이 남아야 합니다"
    );
    assert!(
        !loaded.domains.contains_key(&name(0)),
        "가장 적게 물은 이름은 잘려야 합니다"
    );
}

#[test]
fn atomic_write_creates_missing_parent_directories() {
    let scratch = ScratchDir::new();
    let root = scratch.join("persist-dir-test");
    let path = root.join("nested").join("stats.json");
    atomic_write(&path, b"ok").unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"ok");
}

#[cfg(unix)]
#[test]
fn atomic_write_tightens_existing_sensitive_file_permissions() {
    let dir = ScratchDir::new();
    use std::os::unix::fs::PermissionsExt;

    let path = dir.join("persist-permissions.jsonl");
    std::fs::write(&path, b"old").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

    atomic_write(&path, b"new").unwrap();

    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[cfg(windows)]
#[test]
fn atomic_write_leaves_only_the_owner_acl_on_windows() {
    let dir = ScratchDir::new();
    let path = dir.join("persist-acl.jsonl");
    std::fs::write(&path, b"old").unwrap();

    atomic_write(&path, b"new").unwrap();

    assert_eq!(
        onetdns_core::fs::access_rules(&path).unwrap(),
        onetdns_core::fs::private_rules(&path).unwrap()
    );
}

#[test]
/// Each counter comes back as itself, which catches one that `COUNTERS` leaves out or reads
/// for another.
fn stats_roundtrip() {
    let dir = ScratchDir::new();
    let path = dir.join("stats-test.json");
    let mut totals = Totals::default();
    for (value, counter) in (1..).zip(totals.counters()) {
        *counter = value;
    }
    let m = Metrics::default();
    m.carry(totals);
    let mut top = TopCounters::default();
    top.domains
        .insert(Name::from_str("a.example.").expect("테스트용 이름"), 9);
    top.blocked
        .insert(Name::from_str("ads.example.").expect("테스트용 이름"), 4);
    let clients = [("10.0.0.1", 3), ("10.0.0.1/24", 2)]
        .map(|(client, count)| (client.parse().expect("테스트용 주소"), count));
    top.clients.extend(clients);
    save_stats(&path, m.snapshot(), &top, None).unwrap();

    let m2 = Metrics::default();
    let mut top2 = TopCounters::default();
    load_stats(&path, &m2, &mut top2, None).unwrap();
    assert_eq!(m2.snapshot(), totals);
    assert_eq!(
        top2.domains
            .get(&Name::from_str("a.example.").expect("테스트용 이름")),
        Some(&9)
    );
    assert_eq!(
        top2.blocked
            .get(&Name::from_str("ads.example.").expect("테스트용 이름")),
        Some(&4)
    );
    assert_eq!(top2.clients, top.clients);
}

#[test]
fn stats_larger_than_http_json_limit_roundtrip() {
    let dir = ScratchDir::new();
    let path = dir.join("large-stats-test.json");
    let m = Metrics::default();
    let mut top = TopCounters::default();
    for index in 0..8_000 {
        let label = "a".repeat(60);
        let key = format!("{index:05}.{label}.{label}.example.");
        top.domains.insert(
            Name::from_str(&key).expect("테스트용 이름"),
            index as u64 + 1,
        );
    }
    save_stats(&path, m.snapshot(), &top, None).unwrap();
    assert!(std::fs::metadata(&path).unwrap().len() > 1024 * 1024);

    let mut loaded = TopCounters::default();
    load_stats(&path, &Metrics::default(), &mut loaded, None).unwrap();
    let label = "a".repeat(60);
    let key = format!("{:05}.{label}.{label}.example.", 7_999);
    assert_eq!(
        loaded
            .domains
            .get(&Name::from_str(&key).expect("테스트용 이름")),
        Some(&8_000)
    );
}

#[test]
/// Query names decide how long the top lists get; a file that does not read back loses the
/// statistics at the next start.
fn the_longest_top_lists_read_back() {
    let dir = ScratchDir::new();
    let path = dir.join("longest-stats-test.json");
    let cap = crate::metrics::TOP_CAP;
    let mut top = TopCounters::default();
    for index in 0..cap {
        // Every byte prints as `\DDD`, the longest form, and none is an upper-case letter, as
        // the live lists hold names in lower case.
        let mut first = vec![1u8; 63];
        for (byte, shift) in first.iter_mut().zip([14, 7, 0]) {
            *byte = 0x80 | ((index >> shift) & 0x7f) as u8;
        }
        let labels = vec![first, vec![1; 63], vec![1; 63], vec![1; 61]];
        let name = Name::from_labels(labels).unwrap();
        top.domains.insert(name.clone(), u64::MAX);
        top.blocked.insert(name, u64::MAX);
        // A network of two addresses prints longer than one address.
        let client = std::net::Ipv6Addr::from(u128::MAX - 2 * index as u128);
        let client = format!("{client}/127").parse().unwrap();
        top.clients.insert(client, u64::MAX);
    }
    save_stats(&path, Totals::default(), &top, None).unwrap();
    let size = std::fs::metadata(&path).unwrap().len();
    let mut loaded = TopCounters::default();
    load_stats(&path, &Metrics::default(), &mut loaded, None).unwrap();
    assert!(size <= MAX_STATS_LINE as u64, "{size} > {MAX_STATS_LINE}");
    assert_eq!(loaded.domains.len(), cap);
    assert_eq!(loaded.blocked.len(), cap);
    assert_eq!(loaded.clients.len(), cap);
}

#[test]
fn stats_roundtrip_preserves_values_above_json_safe_integer() {
    let dir = ScratchDir::new();
    let path = dir.join("large-counter-test.json");
    let metrics = Metrics::default();
    let expected = 9_007_199_254_740_993u64;
    metrics.carry(Totals {
        total: expected,
        ..Totals::default()
    });
    save_stats(&path, metrics.snapshot(), &TopCounters::default(), None).unwrap();

    let restored = Metrics::default();
    load_stats(&path, &restored, &mut TopCounters::default(), None).unwrap();
    assert_eq!(restored.snapshot().total, expected);
}

#[test]
fn the_stats_line_skips_unknown_names_and_rejects_malformed_known_ones() {
    let current = stats_json(Totals::default(), &TopCounters::default(), None);
    let parse = |text: &str| parse_stats(&json::parse(text).unwrap());
    for read in [
        current.clone(),
        "{}".to_string(),
        current.replacen("{", r#"{"new":0,"#, 1),
        current.replacen(r#""total":"0","#, "", 1),
        current.replacen(r#""by_transport":{"#, r#""by_transport":{"new":"1","#, 1),
        current.replacen(r#""by_transport":{"#, r#""old":{"#, 1),
        current.replacen(r#""top":{"#, r#""old":{"#, 1),
        current.replacen(r#""clients":[]"#, r#""clients":[],"new":[1]"#, 1),
    ] {
        assert_eq!(parse(&read), Ok(SavedStats::default()), "{read}");
    }
    for malformed in [
        "[]".to_string(),
        current.replacen(r#""total":"0""#, r#""total":0"#, 1),
        current.replacen(r#""total":"0""#, r#""total":"-1""#, 1),
        current.replacen(r#""metrics":{"#, r#""metrics":[],"old":{"#, 1),
        current.replacen(r#""by_transport":{"#, r#""by_transport":[],"old":{"#, 1),
        current.replacen(r#""clients":[]"#, r#""clients":{}"#, 1),
        current.replacen("{", r#"{"handover":7,"#, 1),
    ] {
        assert!(parse(&malformed).is_err(), "{malformed}");
    }
    let marked = stats_json(Totals::default(), &TopCounters::default(), Some(u64::MAX));
    assert_eq!(
        parse(&marked).map(|saved| saved.handover),
        Ok(Some(u64::MAX))
    );
}

#[test]
/// The stats file the process handing over could not read goes over with the mark its
/// successor's saves carry.
fn an_unread_stats_file_goes_over_with_its_mark() {
    let line = stats_json(Totals::default(), &TopCounters::default(), None);
    let none = VecDeque::new();
    for read in [false, true] {
        let unread = UnreadStats {
            path: PathBuf::from("dir/stats \"x\".json"),
            handover: u64::MAX,
            read,
        };
        let state = encode_carried(&line, Some(&unread), None, 0, &none, &none, usize::MAX);
        let got = decode_carried(&state).unwrap().unread.unwrap();
        assert_eq!(
            (got.path, got.handover, got.read),
            (unread.path, u64::MAX, read)
        );
    }

    let header = r#"{"next_event_id":"3","#;
    let marked = |unread: &str| CARRIED_LINES.replacen(header, &format!("{header}{unread},"), 1);
    let records = [(1, "a.example"), (2, "b.example")];
    for broken in [
        r#""unread_stats":{"path":"s.json","handover":7}"#,
        r#""unread_stats":{"path":"s.json"}"#,
        r#""unread_stats":{"path":1,"handover":"7"}"#,
        r#""unread_stats":{"path":"s.json","handover":"7","read":1}"#,
    ] {
        let state = carried(&marked(broken), &records);
        assert!(decode_carried(&state).is_err(), "{broken}");
    }
}

#[test]
fn invalid_stats_file_is_not_partially_applied() {
    let dir = ScratchDir::new();
    let path = dir.join("invalid-stats-test.json");
    std::fs::write(
        &path,
        br#"{"metrics":{"total":99,"blocked":-1},"top":{"domains":[["bad.example",4]]}}"#,
    )
    .unwrap();

    let metrics = Metrics::default();
    let kept = Totals {
        total: 7,
        blocked: 3,
        ..Totals::default()
    };
    metrics.carry(kept);
    let mut top = TopCounters::default();
    top.domains
        .insert(Name::from_str("kept.example.").expect("테스트용 이름"), 2);
    load_stats(&path, &metrics, &mut top, None).unwrap();

    assert_eq!(metrics.snapshot(), kept);
    assert_eq!(
        top.domains
            .get(&Name::from_str("kept.example.").expect("테스트용 이름")),
        Some(&2)
    );
    assert!(!top
        .domains
        .contains_key(&Name::from_str("bad.example.").expect("테스트용 이름")));
}
