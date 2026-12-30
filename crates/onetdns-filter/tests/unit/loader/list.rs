use super::*;
use std::net::IpAddr;

use onetdns_core::test_alloc::{kept, peak};
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::{BlockResponse, ClientInfo, FilterEngine, Transport};
use onetdns_proto::{Name, RecordType};

use crate::engine::BlockEngine;
use crate::loader::{load_parts_with_store, NoRoom, SubscriptionSource};

const LIST_A: &str = "\
! Title: list a
||ads.example^
||shared.example^
0.0.0.0 hosts-block.example other-host.example
0.0.0.0 .
192.0.2.7 rewrite-host.example
||typed.example^$dnstype=AAAA
||except.example^$dnstype=~A|~MX
||important.example^$important
/^regex[0-9]+\\.example$/
||rewrite.example^$dnsrewrite=192.0.2.9
||refused.example^$dnsrewrite=REFUSED
||nx.example^$dnsrewrite=NXDOMAIN
/^nx[0-9]+\\.example$/$dnsrewrite=NXDOMAIN
||typed-allow.example^
||hosts-allow.example^
||client.example^$client=192.168.1.0/24
||cancel-me.example^
||cross-cancel.example^
@@||allowed-in-block.example^
||Mixed.Case.Example^
||weird.example^$app=org.example
";

const LIST_B: &str = "\
||shared.example^
||b-only.example^
||cancel-me.example^$badfilter
||typed.example^$dnstype=AAAA
||mx.example^$dnstype=MX
||cross-cancel.example^
||except.example^$dnstype=~MX|~A
/^regex[0-9]+\\.example$/$badfilter
";

const LIST_B_CHANGED: &str = "\
||shared.example^
||b-new.example^
||cancel-me.example^$badfilter
||typed.example^$dnstype=AAAA
||mx.example^$dnstype=MX
||cross-cancel.example^
||txt-from-b.example^$dnstype=TXT
";

const LIST_C: &str = "\
||allowed.example^
||ads.example^
||allowed.example^$important
||refused.example^$dnsrewrite=REFUSED
||rewrite.example^$dnsrewrite
/^nx1\\.example$/$dnsrewrite=NXDOMAIN
||typed-allow.example^$dnstype=TXT
||shared.example^$dnstype=~A|~AAAA
/^regex[0-9]+\\.example$/$dnstype=MX
192.0.2.8 hosts-allow.example
";

const LIST_D: &str = "\
# onetdns-fetched: 1
||sub.example^
||cross-cancel.example^$badfilter
||user-cancelled.example^$badfilter
||nodata.example^$dnsrewrite=NODATA
||drop.example^$dnsrewrite=NORESPONSE
";

const EXTRA_BLOCK: &[&str] = &[
    "||user.example^",
    "||shared.example^",
    "||user-cancelled.example^",
    "||ads.example^$dnstype=TXT",
    "||mx.example^$dnstype=MX",
];
const EXTRA_ALLOW: &[&str] = &["||user-allow.example^", "||b-only.example^"];

/// What the bin adds after the lists: a cancelled name added back and a name a list already has.
fn tail(parts: &mut EngineParts) -> std::io::Result<()> {
    parts.refuse.add_suffix("cross-cancel.example");
    parts.block.add_suffix("cross-cancel.example");
    parts.block.add_suffix("tail.example");
    parts.block.add_suffix("ads.example");
    parts.refuse.add_exact("user-cancelled.example");
    Ok(())
}

/// Every list in one pass, as loading worked before lists were parsed one at a time.
fn load_in_one_pass(lists: &[(&str, bool, &str)]) -> EngineParts {
    let mut acc = Accum::new();
    for (name, allow, text) in lists {
        acc.register_source(name.to_string());
        for line in text.lines() {
            parse_line(line, &mut acc, *allow);
        }
    }
    acc.cur_source = crate::engine::NO_SOURCE;
    for rule in EXTRA_BLOCK {
        parse_line(rule, &mut acc, false);
    }
    for rule in EXTRA_ALLOW {
        parse_line(rule, &mut acc, true);
    }
    apply_badfilter(&mut acc);
    let mut parts = acc.parts;
    tail(&mut parts).unwrap();
    parts
}

#[derive(Default)]
struct MemoryStore {
    files: std::collections::HashMap<[u8; 32], Vec<u8>>,
    hits: usize,
    saves: usize,
}

impl ParsedListStore for MemoryStore {
    fn load(&mut self, rules: &[u8; 32]) -> Option<ParsedList> {
        let mut file = std::io::Cursor::new(self.files.get(rules)?);
        let list = crate::cache::read_parsed_list(&mut file, *rules).ok()?;
        self.hits += 1;
        Some(list)
    }

    fn save(&mut self, rules: &[u8; 32], list: &ParsedList) {
        let mut file = std::io::Cursor::new(Vec::new());
        crate::cache::write_parsed_list(list, *rules, &mut file).unwrap();
        self.files.insert(*rules, file.into_inner());
        self.saves += 1;
    }
}

struct ListFiles {
    dir: ScratchDir,
}

impl ListFiles {
    fn new() -> Self {
        Self {
            dir: ScratchDir::new(),
        }
    }

    fn write(&self, name: &str, text: &str) -> std::path::PathBuf {
        let path = self.dir.join(name);
        std::fs::write(&path, text).unwrap();
        path
    }
}

/// Loads block files `a` and `b`, allow file `c`, and subscription `d` from a file, the way the
/// bin does.
fn load_from_files(
    files: &ListFiles,
    b_text: &str,
    store: Option<&mut dyn ParsedListStore>,
) -> EngineParts {
    let a = files.write("a.txt", LIST_A);
    let b = files.write("b.txt", b_text);
    let c = files.write("c.txt", LIST_C);
    let d = files.write("d.list", LIST_D);
    load_parts_with_store(
        &[a, b],
        &[c],
        &[SubscriptionSource {
            name: "https://lists.example/d.txt",
            path: &d,
        }],
        usize::MAX,
        EXTRA_BLOCK,
        EXTRA_ALLOW,
        store,
        &|| false,
        tail,
    )
    .unwrap()
}

fn reference(files: &ListFiles, b_text: &str) -> EngineParts {
    let path = |name: &str| files.dir.join(name).display().to_string();
    load_in_one_pass(&[
        (&path("a.txt"), false, LIST_A),
        (&path("b.txt"), false, b_text),
        (&path("c.txt"), true, LIST_C),
        ("https://lists.example/d.txt", false, LIST_D),
    ])
}

/// Every rule with its list, and the verdict, explanation, and counts for each probe.
#[expect(clippy::too_many_lines)]
fn describe(parts: EngineParts) -> Vec<String> {
    let source = |id: u32| parts.sources.get(id as usize).cloned();
    let set = |label: String, set: &DomainSet| {
        let entries: Vec<_> = set
            .entries()
            .into_iter()
            .map(|(exact, key, id)| (exact, key, source(id)))
            .collect();
        format!("{label}: {entries:?}")
    };
    let mut out = vec![
        set("block".into(), &parts.block),
        set("allow".into(), &parts.allow),
        set("block_important".into(), &parts.block_important),
        set("allow_important".into(), &parts.allow_important),
        set("refuse".into(), &parts.refuse),
        set("no_response".into(), &parts.no_response),
        set("rewrite_refuse".into(), &parts.rewrite_refuse),
        set("rewrite_nodata".into(), &parts.rewrite_nodata),
        set("rewrite_nxdomain".into(), &parts.rewrite_nxdomain),
    ];
    for (rtype, typed) in &parts.typed_block {
        out.push(set(format!("typed {rtype:?}"), typed));
    }
    for (types, typed) in &parts.typed_block_except {
        out.push(set(format!("typed except {types:?}"), typed));
    }
    for (rtype, typed) in &parts.typed_allow {
        out.push(set(format!("typed allow {rtype:?}"), typed));
    }
    for (types, typed) in &parts.typed_allow_except {
        out.push(set(format!("typed allow except {types:?}"), typed));
    }
    let mut rewrites: Vec<_> = parts
        .rewrites
        .exact
        .iter()
        .map(|(name, target)| format!("= {name} {target:?}"))
        .chain(
            parts
                .rewrites
                .suffix
                .iter()
                .map(|(name, target)| format!("* {name} {target:?}")),
        )
        .chain(
            parts
                .rewrites
                .rules
                .iter()
                .map(|(name, targets)| format!("rule {name} {targets:?}")),
        )
        .collect();
    rewrites.sort();
    out.push(format!("rewrites: {rewrites:?}"));
    out.push(format!(
        "rewrite exceptions: {:?}",
        parts.rewrite_exceptions
    ));
    out.push(format!(
        "regex: {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?}",
        parts.regex_block,
        parts.regex_allow,
        parts.regex_block_important,
        parts.regex_allow_important,
        parts.regex_refuse,
        parts.regex_nodata,
        parts.regex_no_response,
        parts.regex_nxdomain,
        parts.regex_rewrites,
        parts.regex_typed_block,
        parts.regex_typed_block_except,
        parts.regex_typed_allow,
        parts.regex_typed_allow_except,
    ));
    out.push(format!("clients: {:?}", parts.client_rules));
    out.push(format!("sources: {:?}", parts.sources));

    let probes: Vec<String> = [LIST_A, LIST_B, LIST_B_CHANGED, LIST_C, LIST_D]
        .iter()
        .flat_map(|text| text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-')))
        .chain(EXTRA_BLOCK.iter().copied())
        .chain(EXTRA_ALLOW.iter().copied())
        .chain(["tail.example", "regex12.example", "nothing.example"])
        .map(|token| token.trim_matches(|c: char| !c.is_ascii_alphanumeric()))
        .filter(|token| token.contains('.') && token.parse::<IpAddr>().is_err())
        .flat_map(|token| [token.to_string(), format!("deep.{token}")])
        .collect();
    let engine = BlockEngine::new(parts, BlockResponse::NxDomain);
    out.push(format!("report: {}", engine.load_report().to_json()));
    out.push(format!(
        "counts: {} {} {:?}",
        engine.block_count(),
        engine.allow_count(),
        engine.source_stats()
    ));
    for address in ["127.0.0.1", "192.168.1.5"] {
        let client = ClientInfo {
            source_ip: address.parse().unwrap(),
            client_id: None,
            transport: Transport::Do53Udp,
            authenticated: false,
        };
        for probe in &probes {
            let Ok(name) = Name::from_str(probe) else {
                continue;
            };
            for rtype in [
                RecordType::A,
                RecordType::AAAA,
                RecordType::MX,
                RecordType::TXT,
                RecordType::HTTPS,
            ] {
                out.push(format!(
                    "{address} {probe} {rtype:?}: {:?} {:?}",
                    engine.verdict(&name, rtype, &client),
                    engine.explain(&name, rtype, &client)
                ));
            }
        }
    }
    out
}

fn assert_same(actual: EngineParts, expected: EngineParts) {
    let (actual, expected) = (describe(actual), describe(expected));
    assert_eq!(actual.len(), expected.len());
    for (actual, expected) in actual.iter().zip(&expected) {
        assert_eq!(actual, expected);
    }
}

#[test]
/// Each list is parsed on its own and merged; the result must be what one pass over every list
/// gives, down to which list each rule is credited to.
fn lists_parsed_one_by_one_match_a_single_pass() {
    let files = ListFiles::new();
    let parts = load_from_files(&files, LIST_B, None);
    assert_same(parts, reference(&files, LIST_B));
}

#[test]
fn stored_lists_build_the_same_engine_as_parsing_them() {
    let files = ListFiles::new();
    let mut store = MemoryStore::default();
    let cold = load_from_files(&files, LIST_B, Some(&mut store));
    assert_eq!((store.hits, store.saves), (0, 4));
    assert_same(cold, reference(&files, LIST_B));

    let warm = load_from_files(&files, LIST_B, Some(&mut store));
    assert_eq!((store.hits, store.saves), (4, 4));
    assert_same(warm, reference(&files, LIST_B));
}

#[test]
/// Only the changed list is parsed again, and the engine matches a full rebuild.
fn changing_one_list_reparses_only_that_list() {
    let files = ListFiles::new();
    let mut store = MemoryStore::default();
    load_from_files(&files, LIST_B, Some(&mut store));
    assert_eq!((store.hits, store.saves), (0, 4));

    let parts = load_from_files(&files, LIST_B_CHANGED, Some(&mut store));
    assert_eq!((store.hits, store.saves), (3, 5));
    assert_same(parts, reference(&files, LIST_B_CHANGED));
}

#[test]
fn comment_changes_keep_the_stored_list() {
    let files = ListFiles::new();
    let mut store = MemoryStore::default();
    load_from_files(&files, LIST_B, Some(&mut store));
    let commented = format!("! Updated: today\n{LIST_B}\n# trailing note\n   \n");
    load_from_files(&files, &commented, Some(&mut store));
    assert_eq!((store.hits, store.saves), (4, 4));

    let reordered: String = LIST_B
        .lines()
        .rev()
        .map(|line| format!("{line}\n"))
        .collect();
    load_from_files(&files, &reordered, Some(&mut store));
    assert_eq!((store.hits, store.saves), (7, 5));
}

#[test]
fn the_same_rules_as_block_and_allow_are_stored_apart() {
    let files = ListFiles::new();
    let mut store = MemoryStore::default();
    let path = files.write("same.txt", "||same.example^\n");
    let empty = &[] as &[std::path::PathBuf];
    let parts = load_parts_with_store(
        std::slice::from_ref(&path),
        std::slice::from_ref(&path),
        &[],
        usize::MAX,
        &[],
        &[],
        Some(&mut store),
        &|| false,
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!((store.hits, store.saves), (0, 2));
    assert_eq!(parts.block.len(), 1);
    assert_eq!(parts.allow.len(), 1);
    load_parts_with_store(
        empty,
        std::slice::from_ref(&path),
        &[],
        usize::MAX,
        &[],
        &[],
        Some(&mut store),
        &|| false,
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(store.hits, 1);
}

#[test]
/// The build that stopped it reads those lists from the store instead of parsing them again.
fn a_stopped_build_fails_and_keeps_the_lists_it_parsed() {
    let files = ListFiles::new();
    let mut store = MemoryStore::default();
    let lists = [
        files.write("first.txt", "||first.example^\n"),
        files.write("second.txt", "||second.example^\n"),
    ];
    let no_lists = &[] as &[std::path::PathBuf];
    let asked = std::cell::Cell::new(0);
    let after_first_list = || {
        asked.set(asked.get() + 1);
        asked.get() > 1
    };
    let error = load_parts_with_store(
        &lists,
        no_lists,
        &[],
        usize::MAX,
        &[],
        &[],
        Some(&mut store),
        &after_first_list,
        |_| Ok(()),
    )
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::Interrupted);
    assert_eq!(
        store.saves, 1,
        "멈추기 전에 파싱한 목록이 저장되지 않았습니다"
    );

    let parts = load_parts_with_store(
        &lists,
        no_lists,
        &[],
        usize::MAX,
        &[],
        &[],
        Some(&mut store),
        &|| false,
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(store.hits, 1, "멈춘 빌드가 파싱한 목록을 다시 파싱했습니다");
    assert_eq!(parts.block.len(), 2);
}

fn parse_within(room: usize, text: &str) -> std::io::Result<Option<ParsedList>> {
    ParsedList::parse(false, room, |on_line| {
        text.lines().for_each(on_line);
        Ok(())
    })
}

#[test]
fn a_parsed_list_counts_what_it_holds() {
    let plain: String = (0..5000).map(|i| format!("||name{i}.example^\n")).collect();
    let typed: String = (1..400)
        .map(|i| format!("||name{i}.example^$dnstype=TYPE{i}\n"))
        .collect();
    let deferred: String = (0..5000)
        .map(|i| format!("/^name{i}\\.example$/\n"))
        .collect();
    for text in [plain, typed, deferred] {
        let kept = kept(|| parse_within(usize::MAX, &text).unwrap());
        let held = parse_within(usize::MAX, &text).unwrap().unwrap().held();
        assert!(
            held <= kept && kept - held < kept / 4,
            "{held} 바이트로 셌지만 {kept} 바이트를 쥡니다"
        );
        let whole = peak(|| parse_within(usize::MAX, &text));
        let refused = peak(|| assert!(parse_within(held / 2, &text).unwrap().is_none()));
        assert!(
            refused < whole,
            "거절한 목록이 끝까지 읽은 목록만큼 메모리를 썼습니다: {refused}, {whole}"
        );
    }
}

#[test]
fn a_list_that_the_ones_before_it_leave_no_room_for_is_not_loaded() {
    let files = ListFiles::new();
    let path = files.write("a.txt", LIST_A);
    let mut memory = MemoryStore::default();
    let mut store: Option<&mut dyn ParsedListStore> = Some(&mut memory);
    let load = |room, store: &mut _| load_list(&path, false, "blocklist", room, store).unwrap();
    assert!(load(0, &mut None).is_none());
    assert!(load(0, &mut store).is_none());
    assert!(load(usize::MAX, &mut store).is_some());
    let stored = load(usize::MAX, &mut store).unwrap().held();
    assert!(load(stored, &mut store).is_some());
    assert!(load(stored - 1, &mut store).is_none());
    assert_eq!((memory.hits, memory.saves), (3, 1));
}

#[test]
fn of_subscriptions_that_do_not_fit_together_the_largest_is_named() {
    let files = ListFiles::new();
    let names = |count: usize, prefix: &str| -> String {
        let names = (0..count).map(|i| format!("||{prefix}{i}.example^\n"));
        names.collect()
    };
    let small = files.write("small.txt", &names(50, "small"));
    let large = files.write("large.txt", &names(500, "large"));
    let mut memory = MemoryStore::default();
    let mut held = |path: &std::path::Path| {
        let mut store: Option<&mut dyn ParsedListStore> = Some(&mut memory);
        load_list(path, false, "blocklist", usize::MAX, &mut store).unwrap();
        let stored = load_list(path, false, "blocklist", usize::MAX, &mut store).unwrap();
        stored.unwrap().held()
    };
    let (few, many) = (held(&small), held(&large));
    let mut load = |file: &std::path::Path, lists: [&std::path::Path; 2], room| {
        let lists = lists.map(|path| SubscriptionSource { name: "list", path });
        let no_files = &[] as &[std::path::PathBuf];
        let (block, allow) = (&[], &[]);
        load_parts_with_store(
            &[file],
            no_files,
            &lists,
            room,
            block,
            allow,
            Some(&mut memory),
            &|| false,
            |_| Ok(()),
        )
        .map(|parts| parts.block.len())
        .map_err(|error| NoRoom::of(&error).unwrap().subscription)
    };
    let room = few + many + few;
    assert_eq!(load(&small, [&large, &small], room), Ok(550));
    assert_eq!(load(&small, [&large, &small], room - 1), Err(Some(0)));
    assert_eq!(load(&small, [&small, &large], room), Ok(550));
    assert_eq!(load(&small, [&small, &large], room - 1), Err(Some(1)));
    assert_eq!(load(&large, [&small, &small], many - 1), Err(None));
}

#[test]
/// A damaged entry is not used; the list is parsed again and the entry replaced.
fn corrupted_stored_list_falls_back_to_parsing() {
    let files = ListFiles::new();
    let mut store = MemoryStore::default();
    load_from_files(&files, LIST_B, Some(&mut store));
    for file in store.files.values_mut() {
        let middle = file.len() / 2;
        file[middle] ^= 0x40;
    }
    let parts = load_from_files(&files, LIST_B, Some(&mut store));
    assert_eq!((store.hits, store.saves), (0, 8));
    assert_same(parts, reference(&files, LIST_B));

    load_from_files(&files, LIST_B, Some(&mut store));
    assert_eq!(store.hits, 4);
}
