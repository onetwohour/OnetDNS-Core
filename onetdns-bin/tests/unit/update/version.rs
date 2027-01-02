use super::*;

fn v(text: &str) -> Version {
    Version::parse(text).unwrap_or_else(|| panic!("{text} 를 읽지 못했습니다"))
}

#[test]
fn precedence_follows_semver() {
    let ordered = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
        "1.0.1",
        "1.1.0",
        "2.0.0",
        "10.0.0",
    ];
    for pair in ordered.windows(2) {
        assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
    }
    assert!(v("0.1.0-alpha.10") > v("0.1.0-alpha.9"));
}

#[test]
fn malformed_versions_are_rejected() {
    for text in [
        "",
        "1",
        "1.0",
        "1.0.0.0",
        "01.0.0",
        "1.00.0",
        "1.0.0-",
        "1.0.0-alpha..1",
        "1.0.0-alpha.01",
        "1.0.+0",
        "1.0.0+build",
        "1.0.0-alpha+build",
        "v1.0.0",
        " 1.0.0",
        "1.0.0-al_pha",
        "1.0.0-a/b",
        "1.0.0-a:b",
        "1.0.0-a@b",
        "1.0.0-a[b",
        "1.0.0-a`b",
        "1.0.0-a{b",
        "1.0.0-é",
        "18446744073709551616.0.0",
    ] {
        assert!(Version::parse(text).is_none(), "{text:?}");
    }
    assert!(Version::parse("1.0.0-x-y.0").is_some());
}

#[test]
fn display_round_trips() {
    for text in ["0.1.0-alpha.5", "1.2.3", "1.0.0-rc.1.x-y", "0.0.0"] {
        assert_eq!(v(text).to_string(), text);
    }
    assert_eq!(
        Version::from_tag("v0.1.0-alpha.6"),
        Some(v("0.1.0-alpha.6"))
    );
    assert_eq!(Version::from_tag("0.1.0"), None);
    assert_eq!(Version::from_tag("release-1"), None);
}

#[test]
fn candidates_must_be_newer_and_match_the_channel() {
    use UpdateChannel::{Alpha, Stable};
    let stable = v("1.0.0");
    assert!(stable.accepts(&v("1.0.1"), Stable));
    assert!(!stable.accepts(&v("1.1.0-alpha.1"), Stable));
    assert!(stable.accepts(&v("1.1.0-alpha.1"), Alpha));
    for channel in [Stable, Alpha] {
        assert!(!stable.accepts(&v("1.0.0"), channel));
        assert!(!stable.accepts(&v("0.9.9"), channel));
        assert!(!stable.accepts(&v("1.0.0-rc.1"), channel));
    }

    let alpha = v("0.1.0-alpha.5");
    assert!(alpha.accepts(&v("0.1.0-alpha.6"), Alpha));
    assert!(alpha.accepts(&v("0.2.0-beta.1"), Alpha));
    assert!(!alpha.accepts(&v("0.1.0-alpha.6"), Stable));
    assert!(alpha.accepts(&v("0.1.0"), Stable));
    assert!(!alpha.accepts(&v("0.1.0-alpha.5"), Alpha));
    assert!(!alpha.accepts(&v("0.1.0-alpha.4"), Alpha));
    assert!(!alpha.accepts(&v("0.0.9"), Stable));
}
