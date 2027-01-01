use super::*;
use crate::engine::testing::{branching_names, client, least_room};
use crate::loader::testing::zone_of_addresses;
use crate::loader::RpzZones;
use std::net::IpAddr;

use onetdns_core::test_alloc::{kept, peak};
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::{BlockResponse, ClientInfo};
use onetdns_proto::{Name, RecordType};

use crate::engine::BlockEngine;
use crate::loader::{load_parts, FilterSources, Subscription};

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

fn add_config_rules(parts: &mut EngineParts) {
    parts.refuse.add_suffix("cross-cancel.example");
    parts.block.add_suffix("cross-cancel.example");
    parts.block.add_suffix("tail.example");
    parts.block.add_suffix("ads.example");
    parts.refuse.add_exact("user-cancelled.example");
}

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
    let mut parts = acc.into_parts();
    add_config_rules(&mut parts);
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

fn subscription<'a>(name: &'a str, path: &'a std::path::Path) -> Subscription<'a> {
    Subscription {
        name,
        path,
        is_rpz: false,
    }
}

fn load_from_files(
    files: &ListFiles,
    b_text: &str,
    store: Option<&mut dyn ParsedListStore>,
) -> EngineParts {
    let a = files.write("a.txt", LIST_A);
    let b = files.write("b.txt", b_text);
    let c = files.write("c.txt", LIST_C);
    let d = files.write("d.list", LIST_D);
    let sources = FilterSources {
        blocklists: &[a, b],
        allowlists: &[c],
        subscriptions: &[subscription("https://lists.example/d.txt", &d)],
        block_rules: EXTRA_BLOCK,
        allow_rules: EXTRA_ALLOW,
        ..FilterSources::default()
    };
    let mut parts = load_parts(&sources, usize::MAX, store, &|| false).unwrap();
    add_config_rules(&mut parts);
    parts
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

fn described_names(parts: &EngineParts) -> Vec<String> {
    let source = |id: u32| parts.sources.get(id as usize).cloned();
    let sets = [
        ("block", &parts.block),
        ("allow", &parts.allow),
        ("block_important", &parts.block_important),
        ("allow_important", &parts.allow_important),
        ("refuse", &parts.refuse),
        ("no_response", &parts.no_response),
        ("rewrite_refuse", &parts.rewrite_refuse),
        ("rewrite_nodata", &parts.rewrite_nodata),
        ("rewrite_nxdomain", &parts.rewrite_nxdomain),
    ];
    let sets = sets.into_iter().map(|(label, set)| {
        let entries = set.entries().into_iter();
        let entries: Vec<_> = entries
            .map(|(exact, key, id)| (exact, key, source(id)))
            .collect();
        format!("{label}: {entries:?}")
    });
    let mut out: Vec<_> = sets.collect();
    for (label, names) in [("block", &parts.typed_block), ("allow", &parts.typed_allow)] {
        for (name, types) in names.entries() {
            let listed = types.listed.iter();
            let listed = listed.map(|(rtype, id)| (rtype, id.map(source)));
            let listed: Vec<_> = listed.collect();
            let others = types.others.map(source);
            out.push(format!("typed {label}: {name} {listed:?} {others:?}"));
        }
    }
    out
}

fn described_rules(parts: &EngineParts) -> Vec<String> {
    let rewrites = &parts.rewrites;
    let exact = rewrites
        .exact
        .iter()
        .map(|(name, target)| format!("= {name} {target:?}"));
    let suffix = rewrites
        .suffix
        .iter()
        .map(|(name, target)| format!("* {name} {target:?}"));
    let rules = rewrites
        .rules
        .iter()
        .map(|(name, targets)| format!("rule {name} {targets:?}"));
    let mut rewrites: Vec<_> = exact.chain(suffix).chain(rules).collect();
    rewrites.sort();
    vec![
        format!("rewrites: {rewrites:?}"),
        format!("rewrite exceptions: {:?}", parts.rewrite_exceptions),
        format!("regexes: {:?}", parts.regexes),
        format!("clients: {:?}", parts.client_rules),
        format!("sources: {:?}", parts.sources),
    ]
}

fn listed_names() -> Vec<Name> {
    [LIST_A, LIST_B, LIST_B_CHANGED, LIST_C, LIST_D]
        .iter()
        .flat_map(|text| text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-')))
        .chain(EXTRA_BLOCK.iter().copied())
        .chain(EXTRA_ALLOW.iter().copied())
        .chain(["tail.example", "regex12.example", "nothing.example"])
        .map(|token| token.trim_matches(|c: char| !c.is_ascii_alphanumeric()))
        .filter(|token| token.contains('.') && token.parse::<IpAddr>().is_err())
        .flat_map(|token| [token.to_string(), format!("deep.{token}")])
        .filter_map(|name| Name::from_str(&name).ok())
        .collect()
}

fn described_verdicts(engine: &BlockEngine) -> Vec<String> {
    let mut out = Vec::new();
    for address in ["127.0.0.1", "192.168.1.5"] {
        let client = ClientInfo {
            source_ip: address.parse().unwrap(),
            ..client()
        };
        for name in &listed_names() {
            for rtype in [
                RecordType::A,
                RecordType::AAAA,
                RecordType::MX,
                RecordType::TXT,
                RecordType::HTTPS,
            ] {
                out.push(format!(
                    "{address} {name} {rtype:?}: {:?} {:?}",
                    engine.verdict(name, rtype, &client),
                    engine.explain(name, rtype, &client)
                ));
            }
        }
    }
    out
}

fn describe(parts: EngineParts) -> Vec<String> {
    let mut out = described_names(&parts);
    out.extend(described_rules(&parts));
    let engine = BlockEngine::new(parts, BlockResponse::NxDomain);
    out.push(format!("report: {}", engine.load_report().to_json()));
    out.push(format!(
        "counts: {} {} {:?}",
        engine.block_count(),
        engine.allow_count(),
        engine.source_stats()
    ));
    out.extend(described_verdicts(&engine));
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
    let both = FilterSources {
        blocklists: std::slice::from_ref(&path),
        allowlists: std::slice::from_ref(&path),
        ..FilterSources::default()
    };
    let parts = load_parts(&both, usize::MAX, Some(&mut store), &|| false).unwrap();
    assert_eq!((store.hits, store.saves), (0, 2));
    assert_eq!(parts.block.len(), 1);
    assert_eq!(parts.allow.len(), 1);
    let allowed = FilterSources {
        blocklists: &[],
        ..both
    };
    load_parts(&allowed, usize::MAX, Some(&mut store), &|| false).unwrap();
    assert_eq!(store.hits, 1);
}

#[test]
fn a_stopped_build_fails_and_keeps_the_lists_it_parsed() {
    let files = ListFiles::new();
    let mut store = MemoryStore::default();
    let lists = [
        files.write("first.txt", "||first.example^\n"),
        files.write("second.txt", "||second.example^\n"),
    ];
    let sources = FilterSources {
        blocklists: &lists,
        ..FilterSources::default()
    };
    let asked = std::cell::Cell::new(0);
    let after_first_list = || {
        asked.set(asked.get() + 1);
        asked.get() > 1
    };
    let stopped = load_parts(&sources, usize::MAX, Some(&mut store), &after_first_list);
    let error = stopped.unwrap_err().error;
    assert_eq!(error.kind(), std::io::ErrorKind::Interrupted);
    assert_eq!(
        store.saves, 1,
        "멈추기 전에 파싱한 목록이 저장되지 않았습니다"
    );

    let parts = load_parts(&sources, usize::MAX, Some(&mut store), &|| false).unwrap();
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
    let typed_except: String = (1..400)
        .map(|i| {
            let types: Vec<String> = (i..i + 100).map(|n| format!("~TYPE{n}")).collect();
            format!("||name{i}.example^$dnstype={}\n", types.join("|"))
        })
        .collect();
    let unsupported: String = (0..5000)
        .map(|i| format!("||name.example^$modifier{i}\n"))
        .collect();
    for (text, most) in [
        (plain, 1),
        (typed, 1),
        (typed_except, 1),
        (deferred, 1),
        (unsupported, 2),
    ] {
        let kept = kept(|| parse_within(usize::MAX, &text).unwrap());
        let list = parse_within(usize::MAX, &text).unwrap().unwrap();
        let typed: usize = list.typed.iter().map(Vec::len).sum();
        let blocks = list.other_lines.len() + list.sets.len() + typed;
        let (held, most_overhead) = (list.held(), 32 * blocks);
        assert!(
            held <= most * kept + most_overhead && held >= kept,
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

const FRONTS: [&str; 4] = [
    "||a.example^",
    "||a.example^$dnsrewrite=192.0.2.1",
    "||a.example^$dnsrewrite=192.0.2.1,badfilter",
    "||a.example^$modifier",
];

fn longest_line() -> String {
    format!("||long.example^$denyallow={}", "a|".repeat(5000))
}

#[test]
fn a_line_is_parsed_only_in_the_room_the_ones_before_it_leave() {
    let least = |lines: &[&str]| {
        let text = lines.join("\n");
        least_room(|room| parse_within(room, &text).unwrap().is_some())
    };
    let long = longest_line();
    let needed = long.len() * PARSED_PER_BYTE;
    assert_eq!(least(&[&long]), needed);
    for front in FRONTS {
        assert_eq!(least(&[&long, front]), needed, "{front}");
        let mut acc = Accum::new();
        acc.defer_others = true;
        parse_line(front, &mut acc, false);
        let line = match acc.deferred_line {
            true => memory::queue_entry_bytes::<String>() + front.len(),
            false => 0,
        };
        assert_eq!(least(&[front, &long]), acc.held() + line + needed);
    }
    let typed = "a.b$dnstype=~A";
    let mut acc = Accum::new();
    parse_line(typed, &mut acc, false);
    assert!(acc.held() > typed.len() * PARSED_PER_BYTE);
    assert_eq!(least(&[typed]), acc.held());
}

#[test]
fn a_line_of_a_later_list_takes_only_the_room_the_lists_leave() {
    let list = |text: &str| parse_within(usize::MAX, text).unwrap().unwrap();
    let long = longest_line();
    for front in FRONTS {
        let least = least_room(|room| {
            let lists = [front, &long].map(|text| (String::new(), false, list(text)));
            let combined = combine(lists.into(), &[], &[], room, &|| false);
            combined.unwrap().is_some()
        });
        let mut acc = Accum::new();
        list(front)
            .other_lines
            .iter()
            .for_each(|line| parse_line(line, &mut acc, false));
        let mut names = NameRules::default();
        list(front).added_by(0, &mut names);
        let before = names.held() + acc.held() + list(front).report.held();
        let needed = long.len() * PARSED_PER_BYTE;
        assert_eq!(least, before + list(&long).held() + needed, "{front}");
    }
}

#[test]
fn rules_of_the_config_for_record_types_stay_on_their_side() {
    let block = ["||block.example^$dnstype=A"];
    let allow = ["||allow.example^$dnstype=A"];
    let combined = combine(Vec::new(), &block, &allow, usize::MAX, &|| false);
    let (parts, _) = combined.unwrap().unwrap();
    let sides = [parts.typed_block, parts.typed_allow];
    let names = sides.map(|side| side.entries().into_iter().map(|(name, _)| name).collect());
    let names: [Vec<String>; 2] = names;
    assert_eq!(names, [["block.example"], ["allow.example"]]);
}

#[test]
fn combined_lists_count_every_set_and_rule() {
    let names = |prefix: &str, suffix: &str| -> String {
        let names = (0..5000).map(|i| format!("||{prefix}{i}.example^{suffix}\n"));
        names.collect()
    };
    let text = [
        names("plain", ""),
        names("important", "$important"),
        names("typed", "$dnstype=AAAA"),
        names("rewritten", "$dnsrewrite=192.0.2.1"),
    ];
    let text = text.concat();
    let combined = |room| {
        let list = parse_within(usize::MAX, &text).unwrap().unwrap();
        let lists = vec![("list".to_string(), false, list)];
        combine(lists, &[], &[], room, &|| false).unwrap()
    };
    let (parts, held) = combined(usize::MAX).unwrap();
    let sets = [&parts.block, &parts.block_important];
    let sets: usize = sets.iter().map(|set| set.storage_bytes()).sum();
    let sets = sets + parts.typed_block.storage_bytes();
    let mut acc = Accum::new();
    let rewrites = text.lines().filter(|line| line.contains("rewrite="));
    rewrites.for_each(|line| parse_line(line, &mut acc, false));
    let list = parse_within(usize::MAX, &text).unwrap().unwrap();
    let rules = acc.rules_held + list.report.held();
    assert_eq!(held, sets + rules);
    assert!(combined(held - 1).is_none());
}

#[test]
fn rules_outside_the_sets_count_the_most_they_can_hold() {
    let rules: [(&str, fn(usize, &str) -> String); 11] = [
        ("dnsrewrite", |i, text| {
            format!("||name{i}{text}.example^$dnsrewrite=192.0.2.1")
        }),
        ("dnsrewrite to a name", |i, text| {
            format!("||name{i}.example^$dnsrewrite=other{i}{text}.example")
        }),
        ("hosts", |i, text| {
            format!("192.0.2.1 name{i}{text}.example")
        }),
        ("exception", |i, text| {
            format!("@@||name{i}{text}.example^$dnsrewrite=NXDOMAIN")
        }),
        ("exception to a name", |i, text| {
            format!("@@||name{i}.example^$dnsrewrite=other{i}{text}.example")
        }),
        ("client domain", |i, text| {
            format!("||name{i}{text}.example^$client=192.0.2.1")
        }),
        ("client", |i, text| {
            format!("||name{i}.example^$client=phone{i}{text}|192.0.2.1")
        }),
        ("ctag", |i, text| {
            format!("||name{i}.example^$ctag=tv{i}{text}")
        }),
        ("denyallow", |i, text| {
            format!("||name{i}.example^$denyallow=a{i}{text}.b|c.d")
        }),
        ("badfilter", |i, text| {
            format!("||name{i}{text}.example^$badfilter")
        }),
        ("modifier", |i, text| {
            format!("||name.example^$modifier{i}{text}")
        }),
    ];
    let longer = [".", &"a".repeat(31)].concat().repeat(4);
    for (kind, rule) in rules {
        let [(counted, kept), (counted_longer, kept_longer)] = ["", &longer].map(|text| {
            let lines: Vec<String> = (0..=1 << 10).map(|i| rule(i, text)).collect();
            let mut counted = 0;
            let kept = kept(|| {
                let mut acc = Accum::new();
                for line in &lines {
                    parse_line(line, &mut acc, false);
                }
                counted = acc.held();
                let cancels = std::mem::take(&mut acc.cancels);
                (
                    cancels,
                    BlockEngine::new(acc.into_parts(), BlockResponse::NxDomain),
                )
            });
            (counted, kept)
        });
        assert!(
            kept <= counted && counted < 4 * kept,
            "{kind}: {counted} 바이트로 셌지만 {kept} 바이트를 쥡니다"
        );
        let (counted, kept) = (counted_longer - counted, kept_longer - kept);
        assert!(
            longer.len() << 10 <= kept && kept <= counted,
            "{kind}: 길어진 만큼 {counted} 바이트로 셌지만 {kept} 바이트를 더 쥡니다"
        );
    }
}

#[test]
fn every_part_of_a_rule_counts_by_its_length() {
    const MORE: usize = 1024;
    let text = "a".repeat(1 + MORE);
    let label = "abc.def.ghi.jkl.";
    let name = format!("{}a.b", label.repeat(12));
    let types = |sign: &str| {
        let types = (0..=MORE).map(|n| format!("{sign}TYPE{}", 1 + n));
        types.collect::<Vec<_>>().join("|")
    };
    let (only, except) = (types(""), types("~"));
    let types = MORE * size_of::<RecordType>();
    let names = vec!["x"; 1 + MORE].join("|");
    for (short, long, more) in [
        ("/a/", format!("/{text}/"), MORE),
        ("/a/$dnstype=A", format!("/a/$dnstype={only}"), types),
        ("/a/$dnstype=~A", format!("/a/$dnstype={except}"), types),
        ("@@/a/$dnstype=A", format!("@@/a/$dnstype={only}"), types),
        ("@@/a/$dnstype=~A", format!("@@/a/$dnstype={except}"), types),
        ("a.b$dnstype=~A", format!("a.b$dnstype={except}"), types),
        ("@@a.b$dnstype=~A", format!("@@a.b$dnstype={except}"), types),
        (
            "/a/$dnsrewrite=a.b",
            format!("/a/$dnsrewrite={name}"),
            12 * label.len(),
        ),
        (
            "@@/a/$dnsrewrite=a.b",
            format!("@@/a/$dnsrewrite={name}"),
            12 * label.len(),
        ),
        (
            "a.b$client=::1",
            format!("{name}$client=::1"),
            2 * 12 * label.len(),
        ),
        ("/a/$client=::1", format!("/{text}/$client=::1"), MORE),
        (
            "a.b$client=::1,dnstype=A",
            format!("a.b$client=::1,dnstype={only}"),
            types,
        ),
        (
            "a.b$client=::1,dnsrewrite=a.b",
            format!("a.b$client=::1,dnsrewrite={name}"),
            12 * label.len(),
        ),
        (
            "a.b$denyallow=x",
            format!("a.b$denyallow={names}"),
            MORE * (size_of::<String>() + heap_block(1)),
        ),
    ] {
        for end in ["", ",badfilter"] {
            let [short, long] = [short, &long].map(|rule| {
                let mut acc = Accum::new();
                let end = if rule.contains('$') { end } else { "" };
                parse_line(&format!("{rule}{end}"), &mut acc, false);
                assert_eq!(acc.parts.report.rules_skipped, 0);
                acc.held()
            });
            assert!(long - short >= more, "{short} {long} {more}");
        }
    }
}

#[test]
fn a_rule_that_could_outgrow_the_room_is_not_parsed() {
    let parts = "a|".repeat(100_000);
    let room = parts.len() * 40;
    for rule in [
        format!("||a.example^$denyallow={parts}"),
        format!("||a.example^$ctag={parts}"),
        format!("||a.example^$client={parts}"),
        format!("||a.example^$dnstype={parts}"),
    ] {
        let mut fits = true;
        let refused = peak(|| fits = parse_within(room, &rule).unwrap().is_some());
        assert!(!fits && refused < room, "{} {refused}", &rule[..24]);
        let whole = peak(|| assert!(parse_within(usize::MAX, &rule).unwrap().is_some()));
        assert!(
            whole < rule.len() * PARSED_PER_BYTE,
            "{} {whole}",
            &rule[..24]
        );
    }
}

#[test]
fn a_list_whose_rules_outgrow_the_room_is_not_combined() {
    let files = ListFiles::new();
    let rules: String = (0..3000)
        .map(|i| format!("||name{i}.example^$dnsrewrite=192.0.2.1\n"))
        .collect();
    let path = files.write("rules.txt", &rules);
    let list = || {
        load_list(&path, false, "blocklist", usize::MAX, &mut None)
            .unwrap()
            .unwrap()
    };
    let held = list().held();
    let combined = |room, own: &[&str]| {
        let lists = vec![("list".to_string(), false, list())];
        combine(lists, own, &[], room, &|| false)
            .unwrap()
            .map(|(_, held)| held)
    };
    let taken = combined(usize::MAX, &[]).unwrap();
    assert!(taken > 2 * held, "{taken} {held}");
    assert_eq!(combined(2 * (held + taken), &[]), Some(taken));
    assert_eq!(combined(held + taken / 2, &[]), None);
    let own = format!("||own.example^$denyallow={}", "a.b|".repeat(100_000));
    let with_own = combined(usize::MAX, &[&own]).unwrap();
    assert_eq!(combined(with_own - 1, &[&own]), None);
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
        let sources = FilterSources {
            blocklists: &[file.to_path_buf()],
            subscriptions: &lists.map(|path| subscription("list", path)),
            ..FilterSources::default()
        };
        load_parts(&sources, room, Some(&mut memory), &|| false)
            .map(|parts| parts.block.len())
            .map_err(|error| error.subscription)
    };
    let lists = few + many + few;
    for (order, largest) in [([&*large, &*small], 0), ([&*small, &*large], 1)] {
        assert_eq!(load(&small, order, usize::MAX), Ok(550));
        for too_little in [lists, lists - 1] {
            assert_eq!(load(&small, order, too_little), Err(Some(largest)));
        }
    }
    assert_eq!(load(&large, [&small, &small], many - 1), Err(None));
}

#[test]
fn a_file_that_the_ones_before_it_leave_no_room_for_ends_the_build() {
    let files = ListFiles::new();
    let names = |prefix: &str| -> String {
        let names = (0..500).map(|i| format!("||{prefix}{i}.example^\n"));
        names.collect()
    };
    let [first, second] = ["first", "second"].map(|name| files.write(name, &names(name)));
    let small = files.write("small", "||small.example^\n");
    let broken = files.dir.join("broken");
    std::fs::write(&broken, [0xff]).unwrap();
    let read = |path: &std::path::Path| {
        let list = load_list(path, false, "blocklist", usize::MAX, &mut None).unwrap();
        list.unwrap().held()
    };
    let fails = |files: &[&std::path::Path], subscriptions: &[&std::path::Path], room| {
        let files: Vec<_> = files.iter().map(|path| path.to_path_buf()).collect();
        let subscriptions = subscriptions.iter().map(|path| subscription("list", path));
        let sources = FilterSources {
            blocklists: &files,
            subscriptions: &subscriptions.collect::<Vec<_>>(),
            ..FilterSources::default()
        };
        let error = load_parts(&sources, room, None, &|| false).unwrap_err();
        (error.subscription, error.error.kind())
    };
    let alone = least_room(|room| {
        let list = load_list(&second, false, "blocklist", room, &mut None);
        list.unwrap().is_some()
    });
    let room = alone + read(&first) - 1;
    let full = std::io::ErrorKind::OutOfMemory;
    assert_eq!(fails(&[&first, &second], &[&small], room), (None, full));
    assert_eq!(
        fails(&[], &[&first, &second, &broken], room),
        (Some(1), full)
    );
}

#[test]
fn a_filter_without_rules_needs_no_room() {
    let parts = combine(vec![], &[], &[], 0, &|| false).unwrap();
    assert_eq!(
        parts.map(|(parts, held)| (parts.held(), held)),
        Some((0, 0))
    );
    let parts = load_parts(&FilterSources::default(), 0, None, &|| false);
    assert_eq!(parts.unwrap().held(), 0);
}

#[test]
fn zones_take_only_the_room_the_lists_leave() {
    let files = ListFiles::new();
    let names = branching_names(1 << 12).map(|name| format!("||{name}.example^\n"));
    let list = files.write("list.txt", &names.collect::<String>());
    let plain = branching_names(1 << 9).map(|name| format!("{name} CNAME .\n"));
    let mut memory = MemoryStore::default();
    let mut store: Option<&mut dyn ParsedListStore> = Some(&mut memory);
    let parsed = load_list(&list, false, "blocklist", usize::MAX, &mut store).unwrap();
    let lists = vec![("list".to_string(), false, parsed.unwrap())];
    let combined = combine(lists, &[], &[], usize::MAX, &|| false).unwrap();
    let held = combined.unwrap().1;

    for (zone, grows) in [
        (plain.collect::<String>(), false),
        (zone_of_addresses(""), true),
    ] {
        let read = || {
            let mut zones = RpzZones::default();
            zones.read_text(&zone);
            zones
        };
        let built = least_room(|room| {
            let built = read().build(&mut EngineParts::default(), room);
            built.is_some()
        });
        assert_eq!(built > read().held(), grows);
        let zone = [files.write("zone.rpz", &zone)];
        let sources = FilterSources {
            blocklists: std::slice::from_ref(&list),
            rpz_files: &zone,
            ..FilterSources::default()
        };
        let whole =
            least_room(|room| load_parts(&sources, room, Some(&mut memory), &|| false).is_ok());
        assert_eq!(whole, held + built.max(read().held()));
    }
}

#[test]
fn a_zone_is_read_only_in_the_room_the_lists_leave() {
    let files = ListFiles::new();
    let zone = |owners: usize| -> String {
        let owners = (0..owners).map(|i| format!("name{i}.example CNAME .\n"));
        owners.collect()
    };
    let list = files.write("list.txt", "||listed.example^\n");
    let small = files.write("small.rpz", &zone(50));
    let large = files.write("large.rpz", &zone(50_000));
    let load = |rpz_files: &[std::path::PathBuf], feeds: &[&std::path::Path], room| {
        let feeds = feeds.iter().map(|path| Subscription {
            name: "zone",
            path,
            is_rpz: true,
        });
        let listed = [subscription("list", &list)];
        let sources = FilterSources {
            rpz_files,
            subscriptions: &listed.into_iter().chain(feeds).collect::<Vec<_>>(),
            ..FilterSources::default()
        };
        load_parts(&sources, room, None, &|| false)
            .map(|parts| (parts.block.len(), parts.rpz_qnames.len()))
            .map_err(|error| error.subscription)
    };
    let room = 256 << 10;
    assert_eq!(load(&[], &[&small, &small], room), Ok((1, 50)));
    assert_eq!(load(&[], &[&large, &small], usize::MAX), Ok((1, 50_000)));
    assert_eq!(load(&[], &[&large, &small], room), Err(Some(1)));
    assert_eq!(load(&[], &[&small, &large], room), Err(Some(2)));
    assert_eq!(
        load(std::slice::from_ref(&large), &[&small], room),
        Err(Some(1)),
        "운영자의 영역이 들어갈 때까지 구독을 큰 것부터 빼야 합니다"
    );
}

#[test]
fn a_list_read_only_in_part_can_still_be_the_largest() {
    let files = ListFiles::new();
    let names = |count: usize| -> String {
        let names = (0..count).map(|i| format!("||name{i}.example^\n"));
        names.collect()
    };
    let list = files.write("list.txt", &names(40_000));
    let huge = files.write("huge.txt", &names(400_000));
    let held = |path: &std::path::Path| {
        let list = load_list(path, false, "blocklist", usize::MAX, &mut None).unwrap();
        list.unwrap().held()
    };
    let sources = FilterSources {
        subscriptions: &[subscription("list", &list), subscription("huge", &huge)],
        ..FilterSources::default()
    };
    let room = held(&list) * 3 / 2;
    assert!(held(&huge) > room);
    let error = load_parts(&sources, room, None, &|| false).unwrap_err();
    assert_eq!(error.subscription, Some(1));
}

#[test]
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
