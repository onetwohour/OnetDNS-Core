use std::collections::BTreeSet;

use onetdns_core::fuzz::Rng;
use onetdns_core::test_alloc::{allocations, kept};

use super::*;

fn set(patterns: &[impl AsRef<str>]) -> (RegexSet, BTreeSet<u32>) {
    let mut refused = BTreeSet::new();
    let numbered = patterns.iter().map(AsRef::as_ref).zip(0..).collect();
    let set = RegexSet::new(numbered, 1 << 30, |_, number, _| {
        refused.insert(number);
    });
    (set, refused)
}

fn m(pattern: &str, text: &str) -> bool {
    let (set, refused) = set(&[pattern]);
    assert!(refused.is_empty(), "{pattern}");
    !set.matches(text).is_empty()
}

#[test]
fn literal_unanchored() {
    assert!(m("ads", "x.ads.example.com"));
    assert!(m("ads", "ads"));
    assert!(!m("ads", "ad.example.com"));
}

#[test]
fn anchors() {
    assert!(m("^ads", "ads.example.com"));
    assert!(!m("^ads", "x.ads.example.com"));
    assert!(m("com$", "example.com"));
    assert!(!m("com$", "com.example"));
    assert!(m("^example\\.com$", "example.com"));
    assert!(!m("^example\\.com$", "www.example.com"));
}

#[test]
fn dot_and_escape() {
    assert!(m("a.c", "abc"));
    assert!(m("a.c", "axc"));
    assert!(!m("a\\.c", "abc"));
    assert!(m("a\\.c", "a.c"));
}

#[test]
fn a_newline_in_a_name_does_not_get_it_past_a_rule() {
    for pattern in [
        "^ads.*\\.test$",
        "(?s)^ads.*\\.test$",
        "(?s:^ads.*)\\.test$",
    ] {
        assert!(m(pattern, "ads\nx.test"), "{pattern}");
    }
}

#[test]
fn alternation_and_groups() {
    assert!(m("ads|trackers", "foo.trackers.net"));
    assert!(m("(ads|trk)\\.", "trk.example.com"));
    assert!(m("(?:ads|trk)\\.net", "trk.net"));
    assert!(!m("(ads|trk)\\.", "safe.example.com"));
    assert!(m("^(|x)ads", "xads"));
    assert!(m("^(|x)ads", "ads"));
}

#[test]
fn quantifiers() {
    assert!(m("a+", "baaa"));
    assert!(m("ab*c", "ac"));
    assert!(m("ab*c", "abbbc"));
    assert!(m("ab?c", "ac"));
    assert!(m("ab?c", "abc"));
    assert!(!m("ab?c", "abbc"));
    assert!(m("^ab*?c$", "abbc"));
}

#[test]
fn bounded_repeat() {
    assert!(m("^a{3}$", "aaa"));
    assert!(!m("^a{3}$", "aa"));
    assert!(m("^a{2,4}$", "aaa"));
    assert!(!m("^a{2,4}$", "a"));
    assert!(!m("^a{2,4}$", "aaaaa"));
    assert!(m("^a{2,}$", "aaaaa"));
    assert!(!m("^a{2,}$", "a"));
    assert!(m("^ba{0}c$", "bc"));
    for literal in ["a{x}", "a{2/}", "a{2:}"] {
        assert!(m(&format!("^{literal}$"), literal), "{literal}");
    }
}

#[test]
fn char_classes() {
    assert!(m("[0-9]+", "host123"));
    assert!(m("^[a-z]+$", "abc"));
    assert!(!m("^[a-z]+$", "abc1"));
    assert!(m("[^.]+", "abc"));
    assert!(m("\\d{3}", "ad987.net"));
    assert!(m("[a-z0-9-]+\\.example", "my-host1.example"));
    assert!(m("^[]a]+$", "a]"));
}

#[test]
fn word_class_and_boundary() {
    assert!(m("\\w+", "abc_123"));
    assert!(m("\\bads\\b", "the ads here"));
    assert!(!m("\\bads\\b", "downloads here"));
    assert!(m("\\Bads\\b", "downloads here"));
    for inside_a_word in [r"^a\w", r"^a\B."] {
        let words: String = (0..=127)
            .map(char::from)
            .filter(|c| m(inside_a_word, &format!("a{c}")))
            .collect();
        assert_eq!(
            words,
            "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz"
        );
    }
}

#[test]
fn case_insensitive_flag() {
    assert!(m("(?i)ADS", "ads.example.com"));
    assert!(m("(?i)Tracker", "x.tracker.net"));
    assert!(m("(?i)^[A-C]+$", "abc"));
    assert!(!m("(?i)^[^A]+$", "a"));
}

#[test]
fn a_flag_holds_for_its_group() {
    assert!(m("(?i:ADS)\\.net", "ads.net"));
    assert!(m("foo(?i:BAR)baz", "foobarbaz"));
    assert!(!m("(?i:ADS)X", "adsx"));
    assert!(m("(?i:ADS)X", "adsX"));
    assert!(m("((?i)ADS)X", "adsX"));
    assert!(!m("((?i)ADS)X", "adsx"));
    assert!(m("(?i)A(?-i:B)", "aB"));
    assert!(!m("(?i)A(?-i:B)", "ab"));
}

#[test]
fn multiline_flag() {
    assert!(!m("^bar$", "foo\nbar\nbaz"));
    assert!(m("(?m)^bar$", "foo\nbar\nbaz"));
    assert!(m("(?m)^foo$", "foo\nbar"));
    assert!(m("(?ims)^A.B$", "x\na\nb\ny"));
}

#[test]
fn extended_flag() {
    assert!(m("(?x) a b c # comment\n", "abc"));
    assert!(m("(?x) a b # comment\n c", "abc"));
    assert!(m("(?x:a b c)", "abc"));
    assert!(m("(?x)a \\ b", "a b"));
    assert!(m("(?x)^a {2} $", "aa"));
}

#[test]
fn negated_class_escapes() {
    assert!(m("^[\\D]+$", "abc-xyz"));
    assert!(!m("^[\\D]+$", "ab9"));
    assert!(m("[\\W]", "a!b"));
    assert!(!m("^[\\W]+$", "abc"));
    assert!(m("^[\\S]+$", "nowhitespace"));
    assert!(!m("[\\S]", "   "));
    assert!(m("[\\d\\D]", "x"));
}

#[test]
fn realistic_domain_patterns() {
    assert!(m("^(.+\\.)?doubleclick\\.net$", "ad.doubleclick.net"));
    assert!(m("^(.+\\.)?doubleclick\\.net$", "doubleclick.net"));
    assert!(!m(
        "^(.+\\.)?doubleclick\\.net$",
        "notdoubleclick.net.evil.com"
    ));
    assert!(m("analytics?", "google-analytics.com"));
}

#[test]
fn an_empty_pattern_matches() {
    assert!(m("", "anything"));
    assert!(m("", ""));
}

#[test]
fn invalid_patterns_are_errors() {
    for pattern in [
        "(unclosed",
        "[unclosed",
        "*nostart",
        "a|*b",
        "{2}a",
        "(?i)+a",
        "a{2}{3}",
        "a{2,1}",
        "extra)paren",
        "(?z)a",
        "(?=a)",
        "a\\",
        "[b-a]",
    ] {
        assert!(RegexSet::check(pattern).is_err(), "{pattern}");
    }
}

#[test]
fn escapes_this_engine_lacks_are_rejected_not_read_as_letters() {
    for pattern in [
        r"(a)\1", r"\Aads", r"ads\z", r"\p{L}", r"\k<a>", r"[\1]", r"\x4", r"\xzz",
    ] {
        assert!(
            RegexSet::check(pattern).is_err(),
            "{pattern} 를 글자로 읽으면 다른 이름과 맞습니다"
        );
    }
    assert!(m(r"^\x61ds\.", "ads.example.com"));
    assert!(m(r"[\x30-\x39]", "a1.example.com"));
    for mark in r##"!"#$%&'()*+,-./:;<=>?@[\]^_`{|}~"##.chars() {
        assert!(m(&format!(r"^\{mark}$"), &mark.to_string()), "{mark}");
    }
}

#[test]
fn a_set_tells_which_rules_match_and_which_it_refused() {
    let (set, refused) = set(&["tracker$", "(bad", "ads", "^trk", "a"]);
    assert_eq!(refused, BTreeSet::from([1]));
    assert_eq!(set.matches("x.ads.tracker"), [0, 2, 4]);
    assert_eq!(set.matches("trk.example"), [3, 4]);
    assert!(set.matches("so.quiet").is_empty());
    assert!(RegexSet::default().matches("ads").is_empty());
}

#[test]
fn rules_share_one_automaton_however_many_there_are() {
    let patterns: Vec<String> = (0..300).map(|n| format!("^ad{n}[0-9a-f]*\\.")).collect();
    let (set, refused) = set(&patterns);
    assert!(refused.is_empty());
    assert_eq!((set.always.len(), set.hinted.len()), (1, 0));
    assert_eq!(set.matches("ad299ff.example"), [2, 29, 299]);

    let before = allocations();
    assert!(set.matches("www.example.com").is_empty());
    assert_eq!(
        allocations(),
        before,
        "맞는 규칙이 없는 이름에 할당했습니다"
    );
}

#[test]
fn a_rule_that_ends_in_anything_is_done_where_that_begins() {
    let (set, refused) = set(&["^ads.*", "trk.*$"]);
    assert!(refused.is_empty());
    assert_eq!((set.always.len(), set.hinted.len()), (1, 0));
    assert_eq!(set.matches("ads.trk.example"), [0, 1]);
    assert_eq!(set.matches("x.ads.trk"), [1]);
}

#[test]
fn a_repeat_keeps_only_the_start_with_the_most_left() {
    let (set, refused) = set(&["a[a-z]{0,40}7", "b[a-z]{3,40}8"]);
    assert!(refused.is_empty());
    assert_eq!(set.matches(&("a".repeat(60) + "7")), [0]);
    assert_eq!(set.matches("babc8"), [1]);
    assert!(set.matches("bab8").is_empty());
}

#[test]
fn all_that_the_rules_may_keep_fits_in_memory() {
    let patterns: Vec<(&str, u32)> = ["ads", "^trk[0-9]+", ""].into_iter().zip(0..).collect();
    for memory in [1 << 16, SPARE_WORK, usize::MAX] {
        let shares = Shares::new(&patterns, memory);
        let sum: usize = patterns.iter().map(|(pattern, _)| shares.of(pattern)).sum();
        let most = BUILDS_KEPT * sum;
        assert!(
            most <= memory,
            "{most} 바이트를 {memory} 바이트에서 나눴습니다"
        );
        assert!(sum > (memory / BUILDS_KEPT).min(SPARE_WORK) / 2);
    }
}

#[test]
fn a_set_counts_what_it_holds_and_stays_within_its_memory() {
    let patterns: Vec<String> = (0..300)
        .map(|n| match n % 3 {
            0 => format!("^ad{n}\\."),
            1 => format!("^trk.*[0-9]x{n}$"),
            _ => format!("(a|b){{{}}}c{n}", n % 7),
        })
        .collect();
    let built = |memory| {
        let numbered = patterns.iter().map(String::as_str).zip(0..).collect();
        RegexSet::new(numbered, memory, |_, _, _| {})
    };
    assert_eq!(built(0).held(), 0);
    for shift in 12..28 {
        let memory = 1usize << shift;
        let (held, kept) = (built(memory).held(), kept(|| built(memory)));
        assert!(
            kept <= held && held <= memory && held <= kept + kept / 4,
            "{memory} 바이트에 {held} 바이트로 센 {kept} 바이트를 쥡니다"
        );
    }
}

#[test]
fn a_build_spends_at_least_what_its_automaton_holds() {
    for pattern in [".*", "ads", "^trk[0-9]+\\.", "(a|b){40}c", "a.{12}b"] {
        let mut program = Program::default();
        let code = program.add(pattern, 0, usize::MAX).unwrap();
        let rule = Rule {
            number: 0,
            code,
            share: 0,
            hint: None,
        };
        let mut left = usize::MAX;
        let built = Automaton::build(&program, &[rule], usize::MAX, &mut left).unwrap();
        let (spent, held) = (usize::MAX - left, built.held());
        assert!(held <= spent, "{pattern}: {held} > {spent}");
    }
}

#[test]
fn a_rule_gets_less_work_the_more_rules_there_are() {
    let costly = "a.{12}b";
    assert!(RegexSet::check(costly).is_ok());
    let mut patterns: Vec<String> = (0..2_000).map(|n| format!("^ad{n}\\.")).collect();
    patterns.push(costly.into());
    let (set, refused) = set(&patterns);
    assert_eq!(refused, BTreeSet::from([2_000]));
    assert_eq!(set.matches("ad1999.example"), [1_999]);
}

#[test]
fn a_refused_rule_leaves_no_code() {
    let mut program = Program::default();
    let kept = program.add("a{2,3}", 0, 100).unwrap();
    for refused in ["b{2,3}(", "b{100}", "b{2,3}|c)"] {
        assert!(program.add(refused, 1, 50).is_err());
        assert_eq!(program.code.len(), kept.end, "{refused}");
        assert_eq!(program.copy_before.len(), kept.end, "{refused}");
    }
}

#[test]
fn a_rule_that_cannot_share_walks_only_the_names_it_may_match() {
    let patterns = [
        "^ads.*[0-9]x$",
        "^trk.*[a-f]y$",
        "^plain\\.",
        "^.*pix.*[0-9]w$",
    ];
    let (set, refused) = set(&patterns);
    assert!(refused.is_empty());
    assert_eq!(set.always.len(), 1);
    assert!(!set.hinted.is_empty());
    for (name, matched) in [
        ("ads.example7x", vec![0]),
        ("ads.example7y", vec![]),
        ("trk.0by", vec![1]),
        ("trk", vec![]),
        ("plain.7x", vec![2]),
        ("a.pixel.7w", vec![3]),
        ("a.pix.w", vec![]),
    ] {
        assert_eq!(set.matches(name), matched, "{name}");
    }
}

#[test]
fn a_name_walks_a_fixed_number_of_automata_at_most() {
    let letters = || b'a'..=b'k';
    let pairs = letters().flat_map(|a| letters().map(move |b| [a, b].map(char::from)));
    let pairs: Vec<_> = pairs.collect();
    let patterns: Vec<String> = pairs
        .iter()
        .map(|[a, b]| format!("{a}{b}.{{4}}z"))
        .collect();
    let (set, refused) = set(&patterns);
    assert!(!refused.is_empty());
    assert_eq!(set.always.len() + set.hinted.len(), MAX_WALKS);
    for ([a, b], number) in pairs.iter().zip(0..) {
        let matched = set.matches(&format!("0{a}{b}0000z"));
        let expected = (!refused.contains(&number)).then_some(number);
        assert_eq!(matched, Vec::from_iter(expected));
    }
}

#[test]
fn one_rule_with_too_many_states_is_refused_alone() {
    let mut patterns: Vec<String> = (0..200).map(|n| format!("^ad{n}\\.")).collect();
    patterns.push("a.{20}b".into());
    patterns.push("a{100000000}".into());
    patterns.push("((a{1000}){1000}){1000}".into());
    let (set, refused) = set(&patterns);
    assert_eq!(refused, BTreeSet::from([200, 201, 202]));
    assert_eq!(set.matches("ad7.example"), [7]);
}

#[test]
fn nesting_costs_no_stack() {
    let nested = |depth: usize| "(".repeat(depth) + "a" + &")".repeat(depth);
    assert!(RegexSet::check(&"(".repeat(100_000)).is_err());
    assert!(RegexSet::check(&nested(50_000)).is_ok());
    assert!(m(&nested(50), "xax"));
}

const ALPHABET: &[u8] = b"ab1.-_\n";

enum Node {
    Set { bytes: Vec<u8>, negated: bool },
    Any,
    Look(&'static str),
    Both(Box<[Node; 2]>),
    Either(Box<[Node; 2]>),
    Repeat(Box<Node>, usize, Option<usize>),
}

impl Node {
    fn random(rng: &mut Rng, depth: usize) -> Self {
        let kind = rng.below(if depth == 0 { 10 } else { 24 });
        let pair = |rng: &mut Rng| [(); 2].map(|()| Self::random(rng, depth - 1)).into();
        match kind {
            0 => Self::Any,
            1 => Self::Look(["^", "$", "\\b", "\\B", "(?m:^)", "(?m:$)"][rng.below(6)]),
            2..=8 => Self::Set {
                bytes: (0..=rng.below(3))
                    .map(|_| ALPHABET[rng.below(ALPHABET.len())])
                    .collect(),
                negated: rng.below(4) == 0,
            },
            9 => Self::Repeat(Self::Any.into(), 0, None),
            10..=17 => Self::Both(pair(rng)),
            18..=20 => Self::Either(pair(rng)),
            _ => {
                let min = rng.below(3);
                let max = (rng.below(2) == 0).then(|| min + rng.below(3));
                Self::Repeat(Self::random(rng, depth - 1).into(), min, max)
            }
        }
    }

    fn write(&self, out: &mut String) {
        match self {
            Self::Set { bytes, negated } => {
                out.push_str(if *negated { "[^" } else { "[" });
                for &byte in bytes {
                    out.push('\\');
                    match byte {
                        b'\n' => out.push('n'),
                        byte if byte.is_ascii_alphanumeric() => {
                            out.push_str(&format!("x{byte:02x}"));
                        }
                        byte => out.push(char::from(byte)),
                    }
                }
                out.push(']');
            }
            Self::Any => out.push('.'),
            Self::Look(look) => out.push_str(look),
            Self::Both(nodes) => nodes.iter().for_each(|node| node.write(out)),
            Self::Either(nodes) => {
                out.push_str("(?:");
                nodes[0].write(out);
                out.push('|');
                nodes[1].write(out);
                out.push(')');
            }
            Self::Repeat(node, min, max) => {
                out.push_str("(?:");
                node.write(out);
                let max = max.map(|max| max.to_string()).unwrap_or_default();
                out.push_str(&format!("){{{min},{max}}}"));
            }
        }
    }

    fn ends(&self, text: &[u8], from: &BTreeSet<usize>) -> BTreeSet<usize> {
        let word = |at: Option<usize>| {
            let byte = at.and_then(|at| text.get(at));
            byte.is_some_and(|&byte| byte.is_ascii_alphanumeric() || byte == b'_')
        };
        let step = |takes: &dyn Fn(u8) -> bool| {
            let taken = from
                .iter()
                .filter(|&&at| text.get(at).is_some_and(|&b| takes(b)));
            taken.map(|at| at + 1).collect()
        };
        match self {
            Self::Set { bytes, negated } => step(&|byte| bytes.contains(&byte) != *negated),
            Self::Any => step(&|_| true),
            Self::Look(look) => {
                let holds = |&at: &usize| match *look {
                    "^" => at == 0,
                    "$" => at == text.len(),
                    "(?m:^)" => at == 0 || text[at - 1] == b'\n',
                    "(?m:$)" => at == text.len() || text[at] == b'\n',
                    look => (word(at.checked_sub(1)) != word(Some(at))) == (look == "\\b"),
                };
                from.iter().copied().filter(holds).collect()
            }
            Self::Both(nodes) => nodes[1].ends(text, &nodes[0].ends(text, from)),
            Self::Either(nodes) => &nodes[0].ends(text, from) | &nodes[1].ends(text, from),
            Self::Repeat(node, min, max) => {
                let mut last = from.clone();
                for _ in 0..*min {
                    last = node.ends(text, &last);
                }
                let mut all = last.clone();
                for _ in 0..max.map_or(text.len() + 1, |max| max - min) {
                    last = node.ends(text, &last);
                    all.append(&mut last.clone());
                }
                all
            }
        }
    }
}

#[test]
fn random_sets_agree_with_the_definition() {
    let mut rng = Rng::new(0x5eed);
    let (mut matches, mut hinted) = (0, 0);
    for round in 0..400 {
        let nodes: Vec<Node> = (0..=rng.below(8))
            .map(|_| Node::random(&mut rng, 4))
            .collect();
        let patterns: Vec<String> = nodes
            .iter()
            .map(|node| {
                let mut pattern = String::new();
                node.write(&mut pattern);
                pattern
            })
            .collect();
        let (set, refused) = set(&patterns);
        assert!(refused.is_empty(), "{round}: {patterns:?} {refused:?}");
        hinted += set.hinted.len();
        for _ in 0..12 {
            let text: Vec<u8> = (0..rng.below(12))
                .map(|_| ALPHABET[rng.below(ALPHABET.len())])
                .collect();
            let everywhere = (0..=text.len()).collect();
            let expected: Vec<u32> = nodes
                .iter()
                .zip(0..)
                .filter(|(node, _)| !node.ends(&text, &everywhere).is_empty())
                .map(|(_, number)| number)
                .collect();
            let text = String::from_utf8(text).unwrap();
            assert_eq!(
                set.matches(&text),
                expected,
                "{round}: {patterns:?} {text:?}"
            );
            matches += expected.len();
        }
    }
    assert!(matches > 1000 && hinted > 50, "{matches} {hinted}");
}
