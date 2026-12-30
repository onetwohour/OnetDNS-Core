use super::*;

fn m(pat: &str, hay: &str) -> bool {
    Regex::new(pat).unwrap().is_match(hay)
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
fn alternation_and_groups() {
    assert!(m("ads|trackers", "foo.trackers.net"));
    assert!(m("(ads|trk)\\.", "trk.example.com"));
    assert!(m("(?:ads|trk)\\.net", "trk.net"));
    assert!(!m("(ads|trk)\\.", "safe.example.com"));
}

#[test]
fn quantifiers() {
    assert!(m("a+", "baaa"));
    assert!(m("ab*c", "ac"));
    assert!(m("ab*c", "abbbc"));
    assert!(m("ab?c", "ac"));
    assert!(m("ab?c", "abc"));
    assert!(!m("ab?c", "abbc"));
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
}

#[test]
fn char_classes() {
    assert!(m("[0-9]+", "host123"));
    assert!(m("^[a-z]+$", "abc"));
    assert!(!m("^[a-z]+$", "abc1"));
    assert!(m("[^.]+", "abc"));
    assert!(m("\\d{3}", "ad987.net"));
    assert!(m("[a-z0-9-]+\\.example", "my-host1.example"));
}

#[test]
fn word_class_and_boundary() {
    assert!(m("\\w+", "abc_123"));
    assert!(m("\\bads\\b", "the ads here"));
    assert!(!m("\\bads\\b", "downloads here"));
}

#[test]
fn case_insensitive_flag() {
    assert!(m("(?i)ADS", "ads.example.com"));
    assert!(m("(?i)Tracker", "x.tracker.net"));
}

#[test]
fn scoped_flag_group() {
    assert!(m("(?i:ADS)\\.net", "ads.net"));
    assert!(m("foo(?i:BAR)baz", "foobarbaz"));
    assert!(!m("(?i:ADS)X", "adsx"));
    assert!(m("(?i:ADS)X", "adsX"));
}

#[test]
fn negated_flag() {
    assert!(m("(?i)A(?-i:B)", "aB"));
    assert!(!m("(?i)A(?-i:B)", "ab"));
}

#[test]
fn dotall_flag() {
    assert!(!m("a.b", "a\nb"));
    assert!(m("(?s)a.b", "a\nb"));
    assert!(m("(?s:a.b)", "a\nb"));
}

#[test]
fn multiline_flag() {
    assert!(!m("^bar$", "foo\nbar\nbaz"));
    assert!(m("(?m)^bar$", "foo\nbar\nbaz"));
    assert!(m("(?m)^foo$", "foo\nbar"));
}

#[test]
fn extended_flag() {
    assert!(m("(?x) a b c # comment\n", "abc"));
    assert!(m("(?x:a b c)", "abc"));
    assert!(m("(?x)a \\ b", "a b"));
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
fn combined_flags() {
    assert!(m("(?is)A.B", "a\nb"));
    assert!(m("(?ims)^A.B$", "x\na\nb\ny"));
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
fn invalid_patterns_error() {
    assert!(Regex::new("(unclosed").is_err());
    assert!(Regex::new("[unclosed").is_err());
    assert!(Regex::new("*nostart").is_err());
    assert!(Regex::new("a{2,1}").is_err());
    assert!(Regex::new("extra)paren").is_err());
}

#[test]
fn escapes_this_engine_lacks_are_rejected_not_read_as_letters() {
    for pattern in [
        r"(a)\1", r"\Aads", r"ads\z", r"\p{L}", r"\k<a>", r"[\1]", r"\x4", r"\xzz",
    ] {
        assert!(
            Regex::new(pattern).is_err(),
            "{pattern} 를 글자로 읽으면 다른 이름과 맞습니다"
        );
    }
    assert!(m(r"^\x61ds\.", "ads.example.com"));
    assert!(m(r"[\x30-\x39]", "a1.example.com"));
    assert!(m(r"^a\-b\/c\_d$", "a-b/c_d"));
}

#[test]
fn regex_set_any_match() {
    let set = RegexSet::new(["ads", "^trk", "tracker$"]).unwrap();
    assert!(set.is_match("x.ads.com"));
    assert!(set.is_match("trk.example.com"));
    assert!(set.is_match("foo.tracker"));
    assert!(!set.is_match("safe.example.com"));
}

#[test]
fn anchored_programs_start_only_at_the_beginning() {
    let anchored = Regex::new("^(ads|tracker)[0-9]+\\.").unwrap();
    assert!(anchored.prog.start_anchored);
    assert!(anchored.is_match("ads12.example"));
    assert!(!anchored.is_match("x.ads12.example"));

    let set = RegexSet::new(["^ads", "^tracker"]).unwrap();
    assert!(set.prog.as_ref().unwrap().start_anchored);
    assert!(set.is_match("tracker.example"));
    assert!(!set.is_match("x.tracker.example"));

    let mixed = RegexSet::new(["^ads", "tracker"]).unwrap();
    assert!(!mixed.prog.as_ref().unwrap().start_anchored);
    assert!(mixed.is_match("x.tracker.example"));

    let multiline = Regex::new("(?m)^ads").unwrap();
    assert!(!multiline.prog.start_anchored);
    assert!(multiline.is_match("safe\nads"));
}

#[test]
fn regex_set_new_fails_on_bad_pattern() {
    assert!(RegexSet::new(["good", "(bad"]).is_err());
}

#[test]
/// A pattern that takes exponential time in a backtracking engine.
fn no_redos_blowup() {
    let re = Regex::new("(a+)+$").unwrap();
    let hay = "a".repeat(40) + "!";
    assert!(!re.is_match(&hay));
}

#[test]
fn deeply_nested_groups_error_not_overflow() {
    let pat = "(".repeat(100_000);
    assert!(Regex::new(&pat).is_err());
    let balanced = "(".repeat(50_000) + &")".repeat(50_000);
    assert!(Regex::new(&balanced).is_err());

    let ok = "(".repeat(50) + "a" + &")".repeat(50);
    assert!(Regex::new(&ok).is_ok());
}

#[test]
fn empty_pattern_matches() {
    assert!(m("", "anything"));
    assert!(m("", ""));
}
